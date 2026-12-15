from __future__ import annotations

import json
import os
import threading
from urllib.parse import urlsplit

COMPACT_MIN = 4 << 20
NET_FAIL_MAX = 2


def dom_key(d):
    sc = d.get("script")
    if not sc:
        return None
    try:
        host = (urlsplit(str(d.get("url") or "")).hostname or "").lower()
    except ValueError:
        host = ""
    return (host, str(sc), tuple(str(x) for x in d.get("sources") or []),
            tuple(str(x) for x in d.get("sinks") or []))


def compact_dom(dom):
    seen = set()
    out = []
    for d in dom or []:
        if not isinstance(d, dict):
            continue
        k = dom_key(d)
        if k is not None:
            if k in seen:
                continue
            seen.add(k)
        out.append(d)
    return out


_DP = '{"t": "dompass", "d": ['
_WS = " \t\r\n"


def _skip_ws(s, i):
    n = len(s)
    while i < n and s[i] in _WS:
        i += 1
    return i


def load_dompass(line):
    if not line.startswith(_DP):
        rec = json.loads(line)
        raw = rec.get("d") or []
        return compact_dom(raw), rec.get("p") or [], len(raw)
    dec = json.JSONDecoder()
    seen = set()
    dom = []
    n = 0
    i = _skip_ws(line, len(_DP))
    while line[i] != "]":
        d, i = dec.raw_decode(line, i)
        n += 1
        if isinstance(d, dict):
            k = dom_key(d)
            if k is None or k not in seen:
                if k is not None:
                    seen.add(k)
                dom.append(d)
        i = _skip_ws(line, i)
        if line[i] == ",":
            i = _skip_ws(line, i + 1)
    rest = json.loads("{" + line[i + 1:].lstrip().lstrip(","))
    return dom, rest.get("p") or [], n


def job_key(kind, item):
    if kind == "GET":
        return "GET " + str(item)
    if kind == "GQL":
        return "GQL " + str(item.get("url")) + " " + str(item.get("query"))[:200]
    if kind == "JSONT":
        return "JSONT " + str(item.get("action")) + " " + json.dumps(
            item.get("template"), sort_keys=True, default=str)[:400]
    fields = ",".join(sorted(str(f) for f in item.get("fields") or []))
    return "%s %s %s" % (kind, item.get("action"), fields)


class State:

    def __init__(self, path, resume=False):
        self.path = path
        self.done = set()
        self.findings = []
        self.confirmed = {}
        self.tainted = {}
        self.stalled = []
        self.retry = set()
        self.waf_retry = {}
        self.waf_t = {}
        self.dompass = None
        self.netfail = {}
        self.compacted = None
        self.wafs = None
        started_t = set()
        started_c = set()
        retried = set()
        bloat = 0
        dom_before = 0
        self.lock = threading.Lock()
        if resume and os.path.exists(path):
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if not line or line.isspace():
                        continue
                    if line.lstrip().startswith('{"t": "dompass"'):
                        try:
                            dom, pages, n_raw = load_dompass(line.lstrip())
                        except Exception:
                            line = None
                            continue
                        if len(dom) < n_raw:
                            bloat = max(bloat, len(line))
                        dom_before = n_raw
                        self.dompass = (dom, pages)
                        dom = pages = line = None
                        continue
                    try:
                        rec = json.loads(line)
                    except Exception:
                        continue
                    if not isinstance(rec, dict):
                        continue
                    if rec.get("t") == "job":
                        self.done.add(rec.get("k"))
                    elif rec.get("t") == "wafs" and isinstance(rec.get("w"), list):
                        self.wafs = rec["w"]
                    elif rec.get("t") == "netfail":
                        k = rec.get("k")
                        self.netfail[k] = self.netfail.get(k, 0) + 1
                    elif rec.get("t") == "finding" and isinstance(rec.get("f"), dict):
                        self.findings.append(rec["f"])
                    elif rec.get("t") == "confirm" and isinstance(rec.get("f"), dict):
                        self.confirmed[rec.get("k")] = rec["f"]
                    elif rec.get("t") == "taint" and isinstance(rec.get("l"), list):
                        self.tainted[rec.get("k")] = rec["l"]
                    elif rec.get("t") == "dompass":
                        raw = rec.get("d") or []
                        dom_before = len(raw)
                        self.dompass = (compact_dom(raw), rec.get("p") or [])
                        raw = None
                    elif rec.get("t") == "taint-start":
                        started_t.add(rec.get("k"))
                    elif rec.get("t") == "confirm-start":
                        started_c.add(rec.get("k"))
                    elif rec.get("t") == "retry-start":
                        retried.add(rec.get("k"))
                    elif rec.get("t") == "waf-retry" and isinstance(rec.get("p"), list):
                        self.waf_retry[rec.get("k")] = rec["p"]
                        if isinstance(rec.get("w"), (int, float)):
                            self.waf_t[rec.get("k")] = rec["w"]
            for k in started_t:
                if k not in self.tainted:
                    self.tainted[k] = []
                    self.stalled.append(k)
            for k in started_c:
                if k not in self.confirmed:
                    self.confirmed[k] = {"verified": False,
                                         "verify_skip": "onceki kosuda tarayici takildi"}
                    self.stalled.append(k)
            self.retry = {k for k in self.stalled if k not in retried}
            self.waf_retry = {k: v for k, v in self.waf_retry.items()
                              if "RETRY GET " + str(k) not in self.done}
            if bloat >= COMPACT_MIN and self.dompass is not None:
                self._rewrite(dom_before)
        mode = "a" if resume else "w"
        tail_nl = True
        if resume:
            try:
                with open(path, "rb") as fh:
                    fh.seek(-1, os.SEEK_END)
                    tail_nl = fh.read(1) == b"\n"
            except OSError:
                tail_nl = True
        self.fh = open(path, mode, encoding="utf-8")
        if not tail_nl:
            self.fh.write("\n")
            self.fh.flush()

    def _rewrite(self, dom_before):
        before = os.path.getsize(self.path)
        tmp = self.path + ".tmp"
        try:
            with open(self.path, "rb") as src, open(tmp, "wb") as dst:
                for line in src:
                    if line.lstrip().startswith(b'{"t": "dompass"'):
                        continue
                    if line.strip():
                        dst.write(line if line.endswith(b"\n") else line + b"\n")
                dst.write(json.dumps({"t": "dompass", "d": self.dompass[0],
                                      "p": self.dompass[1]},
                                     default=str).encode("utf-8") + b"\n")
                dst.flush()
                os.fsync(dst.fileno())
            backup = self.path + ".eski"
            if not os.path.exists(backup):
                try:
                    os.link(self.path, backup)
                except OSError:
                    pass
            os.replace(tmp, self.path)
        except OSError:
            try:
                os.remove(tmp)
            except OSError:
                pass
            return
        self.compacted = (dom_before, len(self.dompass[0]), before,
                          os.path.getsize(self.path))

    def mark(self, key, finds):
        with self.lock:
            for f in finds or []:
                self.fh.write(json.dumps({"t": "finding", "f": f}, default=str) + "\n")
            self.fh.write(json.dumps({"t": "job", "k": key}) + "\n")
            self.fh.flush()
            try:
                os.fsync(self.fh.fileno())
            except Exception:
                pass
            self.done.add(key)

    def _write(self, obj):
        with self.lock:
            self.fh.write(json.dumps(obj, default=str) + "\n")
            self.fh.flush()
            try:
                os.fsync(self.fh.fileno())
            except Exception:
                pass

    def mark_confirm(self, key, fields):
        self.confirmed[key] = fields
        self._write({"t": "confirm", "k": key, "f": fields})

    def mark_dompass(self, dom, pages):
        self.dompass = (list(dom), list(pages))
        self._write({"t": "dompass", "d": dom, "p": pages})

    def mark_wafs(self, wafs):
        self.wafs = list(wafs)
        self._write({"t": "wafs", "w": self.wafs})

    def mark_netfail(self, key):
        self.netfail[key] = self.netfail.get(key, 0) + 1
        self._write({"t": "netfail", "k": key})
        return self.netfail[key]

    def mark_taint_start(self, key):
        self._write({"t": "taint-start", "k": key})

    def mark_confirm_start(self, key):
        self._write({"t": "confirm-start", "k": key})

    def mark_retry_start(self, key):
        self._write({"t": "retry-start", "k": key})

    def mark_waf_retry(self, url, names, when=None):
        self.waf_retry[url] = list(names)
        rec = {"t": "waf-retry", "k": url, "p": list(names)}
        if when:
            self.waf_t[url] = when
            rec["w"] = when
        self._write(rec)

    def mark_taint(self, key, leads):
        self.tainted[key] = leads
        self._write({"t": "taint", "k": key, "l": leads})

    def close(self):
        try:
            self.fh.close()
        except Exception:
            pass

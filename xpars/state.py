from __future__ import annotations

import json
import os
import threading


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
        started_t = set()
        started_c = set()
        retried = set()
        self.lock = threading.Lock()
        if resume and os.path.exists(path):
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except Exception:
                        continue
                    if rec.get("t") == "job":
                        self.done.add(rec.get("k"))
                    elif rec.get("t") == "finding" and isinstance(rec.get("f"), dict):
                        self.findings.append(rec["f"])
                    elif rec.get("t") == "confirm" and isinstance(rec.get("f"), dict):
                        self.confirmed[rec.get("k")] = rec["f"]
                    elif rec.get("t") == "taint" and isinstance(rec.get("l"), list):
                        self.tainted[rec.get("k")] = rec["l"]
                    elif rec.get("t") == "dompass":
                        self.dompass = (rec.get("d") or [], rec.get("p") or [])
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
        mode = "a" if resume else "w"
        self.fh = open(path, mode, encoding="utf-8")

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

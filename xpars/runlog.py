import json
import os
import platform
import re
import sys
import threading
import time
import traceback
from collections import Counter
from urllib.parse import unquote, urlsplit

from . import pulse

ENV_ROOT = "XPARS_RUNS"
ENV_OFF = "XPARS_NO_RUNLOG"
LIST_CAP = 60

_SENS = re.compile(
    r"(?i)(^|[_\-.\[])(access_?token|refresh_?token|id_?token|token|session(id)?|sess|sid|"
    r"auth|apikey|api_?key|key|password|passwd|pass|pwd|secret|jwt|csrf(token)?|xsrf|"
    r"signature|sig|ticket|otp|code)($|[_\-.\]])")
_PAYLOADISH = re.compile(r"(?i)xq[0-9a-f]{6,}qx|[<>\"'`]|%3c|%22|%27|alert|confirm|prompt|"
                         r"javascript")
_QV = re.compile(r"([?&;])([^=&#?;]+)=([^&#;]*)")
_USERINFO = re.compile(r"(//[^/@:\s]+):([^/@\s]+)@")
_SENS_HDR = re.compile(r"(?i)^(cookie|set-cookie|authorization|proxy-authorization|"
                       r"x-api-key|x-auth[\w-]*|x-csrf[\w-]*|x-xsrf[\w-]*|[\w-]*token[\w-]*|"
                       r"[\w-]*secret[\w-]*|[\w-]*session[\w-]*)$")
_JSON_KV = re.compile(r'("([^"]+)"\s*:\s*)"([^"]*)"')
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def mask_url(u):
    if not isinstance(u, str) or not u:
        return u
    u = _USERINFO.sub(r"\1:***@", u)

    def rep(m):
        name, val = m.group(2), m.group(3)
        if val and _SENS.search(unquote(name)) and not _PAYLOADISH.search(unquote(val)):
            return "%s%s=***" % (m.group(1), name)
        return m.group(0)
    return _QV.sub(rep, u)


def mask_header(h):
    if not isinstance(h, str) or ":" not in h:
        return h
    k, _, v = h.partition(":")
    if _SENS_HDR.match(k.strip()):
        return "%s: ***" % k.strip()
    return h


def mask_body(s):
    if not isinstance(s, str):
        return s

    def rep(m):
        if _SENS.search(m.group(2)):
            return '%s"***"' % m.group(1)
        return m.group(0)
    s = _JSON_KV.sub(rep, s)
    return mask_url("?" + s)[1:]


_VALUE_FLAGS = {"--cookie": "all", "-H": "hdr", "--header": "hdr", "--data": "body",
                "--json-data": "body", "--proxy": "url"}


def mask_argv(argv):
    out = []
    pending = None
    for a in argv:
        if pending:
            out.append(_mask_val(pending, a))
            pending = None
            continue
        flag, eq, val = a.partition("=")
        if a.startswith("-") and eq and flag in _VALUE_FLAGS:
            out.append(flag + "=" + _mask_val(_VALUE_FLAGS[flag], val))
            continue
        if a in _VALUE_FLAGS:
            out.append(a)
            pending = _VALUE_FLAGS[a]
            continue
        out.append(mask_url(a) if "://" in a else a)
    return out


def _mask_val(kind, v):
    if kind == "all":
        return "***"
    if kind == "hdr":
        return mask_header(v)
    if kind == "body":
        return mask_body(v)
    return mask_url(v)


def _git_commit():
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    gd = os.path.join(here, ".git")
    try:
        with open(os.path.join(gd, "HEAD"), encoding="utf-8") as f:
            head = f.read().strip()
        if head.startswith("ref:"):
            ref = head[4:].strip()
            p = os.path.join(gd, *ref.split("/"))
            if os.path.exists(p):
                with open(p, encoding="utf-8") as f:
                    return f.read().strip()[:12]
            with open(os.path.join(gd, "packed-refs"), encoding="utf-8") as f:
                for line in f:
                    if line.strip().endswith(ref):
                        return line.split()[0][:12]
            return None
        return head[:12]
    except Exception:
        return None


def _versions():
    out = {"python": platform.python_version(), "platform": platform.platform()}
    try:
        from importlib import metadata
        for pkg in ("requests", "playwright"):
            try:
                out[pkg] = metadata.version(pkg)
            except Exception:
                out[pkg] = None
    except Exception:
        pass
    return out


def _code_digest(here=None):
    import hashlib
    here = here or os.path.dirname(os.path.abspath(__file__))
    h = hashlib.sha1()
    try:
        for name in sorted(os.listdir(here)):
            if name.endswith(".py"):
                with open(os.path.join(here, name), "rb") as f:
                    h.update(name.encode() + b"\0" + f.read().replace(b"\r\n", b"\n"))
        return h.hexdigest()[:12]
    except Exception:
        return None


def _slug(text):
    s = re.sub(r"[^A-Za-z0-9.\-]+", "_", text or "")
    return s.strip("_")[:40] or "tarama"


def default_root():
    return os.environ.get(ENV_ROOT) or os.path.join(os.path.expanduser("~"), ".xpars", "runs")


class _Tee:
    def __init__(self, stream, fh, lock):
        self._s = stream
        self._fh = fh
        self._lock = lock

    def write(self, s):
        n = self._s.write(s)
        if s and "\r" not in s:
            try:
                with self._lock:
                    self._fh.write(_ANSI.sub("", s))
            except Exception:
                pass
        return n

    def flush(self):
        try:
            self._s.flush()
        except Exception:
            pass

    def __getattr__(self, name):
        return getattr(self._s, name)


class _Null:
    active = False
    path = None

    def event(self, kind, **kw):
        pass

    def request(self, *a, **kw):
        pass

    def error(self, *a, **kw):
        pass

    def note(self, *a, **kw):
        pass

    def watch_page(self, page):
        pass


NULL = _Null()
_CURRENT = NULL


def get():
    return _CURRENT


class RunLog:
    active = True

    def __init__(self, root, argv, label=""):
        stamp = time.strftime("%Y%m%d-%H%M%S")
        base = os.path.join(root, "%s_%s" % (stamp, _slug(label)))
        path = base
        i = 1
        while os.path.exists(path):
            i += 1
            path = "%s-%d" % (base, i)
        os.makedirs(path)
        self.path = path
        self.t0 = time.time()
        self._lock = threading.Lock()
        self._ev = open(os.path.join(path, "olaylar.jsonl"), "a", encoding="utf-8",
                        buffering=1)
        self._rq = open(os.path.join(path, "istekler.jsonl"), "a", encoding="utf-8",
                        buffering=1)
        self._con = open(os.path.join(path, "konsol.txt"), "a", encoding="utf-8",
                         buffering=1)
        self._err = None
        self.n_req = 0
        self.n_browser = 0
        self.codes = Counter()
        self.hosts = Counter()
        self.kinds = Counter()
        self.verdicts = Counter()
        self.near = {"kirilma": [], "butce": [], "waf": [], "dogrulanmadi": [],
                     "dom": [], "prob": []}
        self.errors = []
        self.meta = {
            "komut": mask_argv(list(argv)),
            "commit": _git_commit(),
            "kod_ozeti": _code_digest(),
            "surum": _versions(),
            "baslangic": time.strftime("%Y-%m-%d %H:%M:%S"),
            "cwd": os.getcwd(),
            "pid": os.getpid(),
        }
        self._saved = None
        self._write_meta("calisiyor")
        try:
            with open(os.path.join(root, "SON.txt"), "w", encoding="utf-8") as f:
                f.write(path + "\n")
        except Exception:
            pass

    def tee(self):
        self._saved = (sys.stdout, sys.stderr)
        sys.stdout = _Tee(sys.stdout, self._con, self._lock)
        sys.stderr = _Tee(sys.stderr, self._con, self._lock)

    def untee(self):
        if self._saved:
            sys.stdout, sys.stderr = self._saved
            self._saved = None

    def _write_meta(self, status, extra=None):
        m = dict(self.meta)
        m["durum"] = status
        m["sure_sn"] = round(time.time() - self.t0, 1)
        m["istek"] = self.n_req
        m["tarayici_yaniti"] = self.n_browser
        m["durum_kodlari"] = dict(self.codes.most_common())
        if extra:
            m.update(extra)
        try:
            with open(os.path.join(self.path, "calisma.json"), "w", encoding="utf-8") as f:
                json.dump(m, f, ensure_ascii=False, indent=1, default=str)
        except Exception:
            pass

    def _put(self, fh, obj):
        line = json.dumps(obj, ensure_ascii=False, default=str)
        with self._lock:
            fh.write(line + "\n")

    def event(self, kind, **kw):
        pulse.beat()
        for k in ("u", "url", "poc"):
            if k in kw:
                kw[k] = mask_url(kw[k])
        obj = {"t": kind, "ts": round(time.time() - self.t0, 2)}
        obj.update(kw)
        self.kinds[kind] += 1
        try:
            self._put(self._ev, obj)
        except Exception:
            pass
        try:
            self._near(kind, kw)
        except Exception:
            pass

    def _near(self, kind, kw):
        def add(key, item):
            lst = self.near[key]
            if len(lst) < LIST_CAP:
                lst.append(item)
        if kind == "param":
            v = kw.get("karar")
            self.verdicts[v] += 1
            where = "%s %s %s" % (kw.get("m"), kw.get("u"), kw.get("p"))
            ham = kw.get("ham") or ""
            ctxs = " ".join(kw.get("ctx") or [])
            if v == "yansidi-kirilma-yok" and (set(ham) & set("<>\"'") or
                                                ("`" in ham and "script" in ctxs)):
                add("kirilma", "%s ctx=%s ham=%s" % (where, kw.get("ctx"), kw.get("ham")))
            if kw.get("butce_bitti") and v != "bulgu":
                add("butce", "%s ctx=%s" % (where, kw.get("ctx")))
            if v == "waf-taban-engeli" or kw.get("conf") == "behind-waf":
                add("waf", "%s kod=%s" % (where, kw.get("kod")))
            elif kw.get("waf_kesildi"):
                add("waf", "%s yuk engeli, %s ardisik 403 sonrasi birakildi ctx=%s ham=%s" % (
                    where, kw.get("waf_kesildi"), kw.get("ctx"), kw.get("ham")))
            if v == "prob-yansimadi":
                add("prob", where)
        elif kind == "dogrulama" and not kw.get("verified"):
            add("dogrulanmadi", "%s %s %s ctx=%s neden=%s" % (
                kw.get("m"), kw.get("u"), kw.get("p"), kw.get("ctx"),
                kw.get("verify_skip") or "tarayicida tetiklenmedi"))
        elif kind == "dom":
            for h in (kw.get("iz") or {}).get("akislar", []):
                if h.get("sonuc") != "dogrulandi":
                    add("dom", "%s %s -> %s kacis=%s sonuc=%s" % (
                        kw.get("u"), h.get("kaynak"), h.get("sink"), h.get("kacis"),
                        h.get("sonuc")))

    def request(self, method, url, status, ms=None, size=None):
        if method.startswith("B-"):
            self.n_browser += 1
        else:
            self.n_req += 1
            self.codes[str(status)] += 1
        try:
            self.hosts[urlsplit(url).hostname or ""] += 1
        except Exception:
            pass
        try:
            self._put(self._rq, {"ts": round(time.time() - self.t0, 2), "m": method,
                                 "u": mask_url(url), "s": status, "ms": ms, "b": size})
        except Exception:
            pass

    def watch_page(self, page):
        def on_resp(r):
            try:
                if getattr(r.request, "_xpars_cache", False):
                    self.n_cached = getattr(self, "n_cached", 0) + 1
                    return
                if r.url.startswith("http"):
                    self.request("B-" + r.request.method, r.url, r.status)
            except Exception:
                pass
        try:
            page.on("response", on_resp)
        except Exception:
            pass

    def error(self, where, exc=None, **kw):
        tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__)) \
            if exc is not None else ""
        head = "%s %s" % (where, type(exc).__name__ if exc is not None else "")
        if len(self.errors) < LIST_CAP:
            self.errors.append("%s: %s" % (head.strip(), str(exc)[:160] if exc else ""))
        try:
            with self._lock:
                if self._err is None:
                    self._err = open(os.path.join(self.path, "hatalar.log"), "a",
                                     encoding="utf-8", buffering=1)
                self._err.write("[%s] %s %s\n%s\n" % (
                    time.strftime("%H:%M:%S"), head,
                    json.dumps({k: mask_url(v) if isinstance(v, str) else v
                                for k, v in kw.items()}, ensure_ascii=False,
                               default=str), tb))
        except Exception:
            pass
        self.event("hata", yer=where, tur=type(exc).__name__ if exc else None,
                   mesaj=str(exc)[:300] if exc else None)

    def save_result(self, text):
        try:
            with open(os.path.join(self.path, "sonuc.json"), "w", encoding="utf-8") as f:
                f.write(text)
        except Exception:
            pass

    def finish(self, status, summary=None):
        self.untee()
        extra = {"bitis": time.strftime("%Y-%m-%d %H:%M:%S"),
                 "parametre_kararlari": dict(self.verdicts.most_common()),
                 "olay_sayilari": dict(self.kinds.most_common()),
                 "hata_sayisi": len(self.errors)}
        if summary:
            extra["ozet"] = summary
        self._write_meta(status, extra)
        try:
            self._write_digest(status, summary or {})
        except Exception:
            pass
        for fh in (self._ev, self._rq, self._con, self._err):
            try:
                if fh is not None:
                    fh.close()
            except Exception:
                pass

    def _write_digest(self, status, summary):
        L = []
        L.append("# xpars kosu ozeti")
        L.append("")
        L.append("- komut: `%s`" % " ".join(self.meta["komut"]))
        L.append("- commit: %s (kod ozeti %s), python %s, playwright %s" % (
            self.meta.get("commit") or "bilinmiyor", self.meta.get("kod_ozeti"),
            self.meta["surum"].get("python"),
            self.meta["surum"].get("playwright") or "yok"))
        L.append("- baslangic %s, sure %.0f sn, bitis durumu: **%s**" % (
            self.meta["baslangic"], time.time() - self.t0, status))
        L.append("- HTTP istek: %d, tarayici yaniti: %d; HTTP durum kodlari: %s" % (
            self.n_req, self.n_browser, ", ".join("%s=%d" % kv for kv in self.codes.most_common(8)) or "-"))
        L.append("- en cok istek alan hostlar: %s" % (
            ", ".join("%s=%d" % kv for kv in self.hosts.most_common(8)) or "-"))
        if summary:
            L.append("- ozet: %s" % json.dumps(summary, ensure_ascii=False, default=str))
        L.append("")
        L.append("## Parametre kararlari")
        for k, v in self.verdicts.most_common():
            L.append("- %s: %d" % (k, v))
        titles = [
            ("kirilma", "Yansidi, ham < > ya da tirnak var ama bulgu yok (payload/baglam eksigi olabilir)"),
            ("butce", "Istek butcesi bitti, bulgu yok"),
            ("waf", "WAF engeli (taban istekte ya da payloadda)"),
            ("prob", "Taban istekte yansidi, prob degeri yansimadi (filtre ya da bicim)"),
            ("dogrulanmadi", "Tespit edildi, tarayicida dogrulanmadi"),
            ("dom", "DOM akisi goruldu, dogrulanmadi"),
        ]
        L.append("")
        L.append("## Yakin kaciklar (gelistirme icin once buraya bak)")
        for key, title in titles:
            lst = self.near[key]
            L.append("")
            L.append("### %s (%d%s)" % (title, len(lst), "+" if len(lst) >= LIST_CAP else ""))
            for item in lst:
                L.append("- %s" % item)
        L.append("")
        L.append("## Hatalar (%d)" % len(self.errors))
        for e in self.errors[:20]:
            L.append("- %s" % e)
        L.append("")
        L.append("## Dosyalar")
        L.append("- olaylar.jsonl: her parametre karari (t=param), dogrulama (t=dogrulama), "
                 "DOM izleme (t=dom, t=dom-statik), hata (t=hata)")
        L.append("- istekler.jsonl: gonderilen her HTTP istegi (yontem, url, durum, ms, bayt); "
                 "B- onekli satirlar tarayicinin (dogrulama/render) aldigi yanitlar")
        L.append("- konsol.txt: ekrana basilan her sey; sonuc.json: tam sonuc; "
                 "hatalar.log: yakalanan istisnalar ve iz")
        L.append("- gizli degerler (cookie, Authorization, token/sifre adli parametreler) *** "
                 "ile maskelenir")
        with open(os.path.join(self.path, "ozet.md"), "w", encoding="utf-8") as f:
            f.write("\n".join(L) + "\n")


def start(root, argv, label=""):
    global _CURRENT
    _CURRENT = RunLog(root, argv, label)
    return _CURRENT


def stop(status, summary=None):
    global _CURRENT
    rl = _CURRENT
    _CURRENT = NULL
    if rl is not NULL:
        rl.finish(status, summary)
    return rl


def snippet(body, mk, width=150):
    if not body or not mk:
        return None
    i = body.find(mk)
    if i < 0:
        i = body.lower().find(mk.lower())
    if i < 0:
        return None
    return body[max(0, i - width): i + len(mk) + width]

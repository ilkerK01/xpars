from __future__ import annotations

import functools
import html
import json
import os
import re
import threading
import time

ENABLED = True
HOST_DEAD = 3
RECHECK = 2
WALL_MIN = 6
WALL_FULL = 3
SCOUT_BLOCKS = 12
CANARY_AFTER = 6
HOST_WINDOW = 600.0
HOST_WINDOW_BLOCKS = 40
SCOUT_BUDGET = 80
SCOUT_DEPTH = 4
SCOUT_POOL = 1500
SETS_CAP = 200
PROBE_MAX = 8
PROBE_SHARE = 0.4
PASS_WEIGHT = 3.0
MATERIALIZE = 20000
SAVE_EVERY = 200

_LOCK = threading.Lock()
_SAVE_LOCK = threading.Lock()
_LEDGER = {}
_PATH = None
_DIRTY = 0
_ROT = {}
_SCOUT_LOG = {}
_WALL = {}
_TOKS = {}
_SETS = {}
_VER = {}
_MODEL = {}

_HANDLER = re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE)
_SCHEME = re.compile(r"(?:javascript|data)\s*:", re.IGNORECASE)
_ENT = re.compile(r"&(?:#[0-9]+|#x[0-9a-f]+|[a-z]{2,8});", re.IGNORECASE)
_PCT = re.compile(r"%(?:25)*[0-9a-f]{2}", re.IGNORECASE)
_JSESC = re.compile(r"\\u[0-9a-f]{4}|\\x[0-9a-f]{2}", re.IGNORECASE)
_TAG = re.compile(r"<\s*/?\s*([A-Za-z][A-Za-z0-9]*)")
_WS = re.compile(r"[\t\n\r\x00\x01\x0b\x0c]")
_COMMON_TAGS = ("script", "svg", "img", "iframe", "body")
_COMMON_HANDLERS = ("onload", "onerror", "onmouseover", "onclick", "onfocus")
_HANDLER_NAME = re.compile(r"\b(on[a-z]+)\s*=", re.IGNORECASE)
_WORD = re.compile(r"[a-z]{3,}")
_NEXT_TOK = re.compile(r"([a-z]{3,})([(`&?%\[.\\:;])")
_TOK_CHARS = "<>\"'`()=&%\\{:\uff1c"


def _handler_group(p):
    names = [m.group(1).lower() for m in _HANDLER_NAME.finditer(p)]
    if names and all(n not in _COMMON_HANDLERS for n in names):
        return ":rare"
    return ""


def _plain(p):
    return _WS.sub("", html.unescape(p))


def _tag_group(p):
    names = [m.group(1).lower() for m in _TAG.finditer(p)]
    for n in names:
        if n in _COMMON_TAGS:
            return n
    return "other"


@functools.lru_cache(maxsize=65536)
def shape(p):
    low = p.lower()
    plain = _plain(p)
    if "<" in p:
        if "<script" in low:
            return "tag-script"
        if _HANDLER.search(p):
            return "tag-handler:" + _tag_group(p) + _handler_group(p)
        if _SCHEME.search(plain):
            return "tag-scheme:" + _tag_group(p)
        return "tag:" + _tag_group(p)
    if "%3c" in low or "%253c" in low:
        return "enc-tag"
    if _SCHEME.search(plain):
        return "scheme"
    if _HANDLER.search(p):
        return "attr-handler" + _handler_group(p)
    if "${" in p or "{{" in p:
        return "template"
    if any(c in p for c in "'\"`;"):
        return "js-break"
    return "other"


def dress(p):
    low = p.lower()
    if "(" in p:
        call = "paren"
    elif "`" in p:
        call = "tick"
    elif "%28" in low:
        call = "pct-paren"
    elif "&#40;" in low or "&lpar;" in low:
        call = "ent-paren"
    else:
        call = "none"
    extra = ""
    if _ENT.search(p):
        extra += "+e"
    if _PCT.search(p):
        extra += "+p"
    if _JSESC.search(p):
        extra += "+u"
    if _WS.search(p):
        extra += "+w"
    return call + extra


@functools.lru_cache(maxsize=65536)
def family(p):
    return shape(p) + "/" + dress(p)


def note(host, fam, kind):
    global _DIRTY
    if not host or kind not in ("block", "pass", "land"):
        return
    flush = False
    with _LOCK:
        d = _LEDGER.setdefault(host, {}).setdefault(fam, {"block": 0, "pass": 0, "land": 0})
        d[kind] += 1
        _DIRTY += 1
        if _PATH and _DIRTY >= SAVE_EVERY:
            _DIRTY = 0
            flush = True
    if flush:
        save()


def scout_blocked(host, now=None):
    if not host:
        return
    now = time.time() if now is None else now
    with _LOCK:
        _SCOUT_LOG.setdefault(host, []).append(now)


def scout_allowed(host, now=None):
    now = time.time() if now is None else now
    with _LOCK:
        log = _SCOUT_LOG.get(host)
        if not log:
            return True
        log[:] = [t for t in log if now - t < HOST_WINDOW]
        return len(log) < HOST_WINDOW_BLOCKS


def scout_result(host, blocks, landed, passes=0):
    if not host:
        return
    with _LOCK:
        if landed:
            _WALL.pop(host, None)
        elif blocks >= WALL_MIN and not passes:
            _WALL[host] = WALL_FULL
        elif blocks:
            _WALL[host] = min(WALL_FULL, _WALL.get(host, 0) + 1)


def walled(host):
    with _LOCK:
        return _WALL.get(host, 0) >= WALL_FULL


def block_cap(host):
    with _LOCK:
        w = _WALL.get(host, 0)
    return max(RECHECK, SCOUT_BLOCKS >> w)


def forgive(host, fams):
    with _LOCK:
        d = _LEDGER.get(host)
        if not d:
            return
        for f in fams:
            v = d.get(f)
            if v and v["block"] > 0:
                v["block"] -= 1


def hot(host):
    with _LOCK:
        d = _LEDGER.get(host)
        if not d:
            return False
        return any(v["block"] for v in d.values())


def score(host, fam):
    with _LOCK:
        v = (_LEDGER.get(host) or {}).get(fam)
        if not v:
            return 0
        if v["block"] >= HOST_DEAD and not v["pass"] and not v["land"]:
            return -1000 - v["block"]
        return v["land"] * 5 + v["pass"] - v["block"] * 2


def families(items):
    out = []
    for _ctx, p in items:
        f = family(p)
        if f not in out:
            out.append(f)
    return out


def host_dead(host, fam):
    with _LOCK:
        v = (_LEDGER.get(host) or {}).get(fam)
        if not v or v["pass"] or v["land"]:
            return False
        return v["block"] >= HOST_DEAD


@functools.lru_cache(maxsize=65536)
def tokens(p):
    low = p.lower()
    out = set()
    for c in _TOK_CHARS:
        if c in low:
            out.add("c" + c)
    for w in _WORD.findall(low):
        out.add("w" + w)
    for m in _TAG.finditer(low):
        out.add("t" + m.group(1))
        out.add("g<x")
    for m in _HANDLER_NAME.finditer(low):
        out.add("h" + m.group(1))
        out.add("gon=")
    for m in _NEXT_TOK.finditer(low):
        out.add("n" + m.group(1) + m.group(2))
        if m.group(2) in "(`":
            out.add("gcall")
    if _SCHEME.search(low):
        out.add("gscheme")
    if _WS.search(p):
        out.add("g:ws")
    return frozenset(out)


def learn(host, p, blocked):
    if not host:
        return
    ts = tokens(p)
    if not ts:
        return
    with _LOCK:
        d = _TOKS.setdefault(host, {})
        i = 0 if blocked else 1
        for t in ts:
            v = d.get(t)
            if v is None:
                v = d[t] = [0, 0]
            v[i] += 1
        if blocked:
            sets = _SETS.setdefault(host, [])
            if ts not in sets:
                sets.append(ts)
                if len(sets) > SETS_CAP:
                    del sets[0]
        _VER[host] = _VER.get(host, 0) + 1


def unlearn(host, items):
    if not host or not items:
        return
    with _LOCK:
        d = _TOKS.get(host)
        sets = _SETS.get(host)
        if d is None:
            return
        for p in items:
            ts = tokens(p)
            for t in ts:
                v = d.get(t)
                if v and v[0] > 0:
                    v[0] -= 1
            if sets and ts in sets:
                sets.remove(ts)
        _VER[host] = _VER.get(host, 0) + 1


def model(host):
    with _LOCK:
        ver = _VER.get(host, 0)
        m = _MODEL.get(host)
        if m is not None and m[0] == ver:
            return m
        d = {t: list(v) for t, v in (_TOKS.get(host) or {}).items()}
        clean = frozenset(t for t, v in d.items() if v[1] > 0)
        seen = frozenset(d)
        raw = list(_SETS.get(host) or ())
    cands = set()
    for ts in raw:
        u = ts - clean
        cands.add(u if u else ts)
    minimal = []
    for u in sorted(cands, key=len):
        if not any(k <= u for k in minimal):
            minimal.append(u)
    single = {next(iter(u)) for u in minimal if len(u) == 1}
    susp = {}
    for ts in raw:
        if ts & single:
            continue
        for t in ts - clean:
            susp[t] = susp.get(t, 0.0) + 1.0
    top = max(susp.values()) if susp else 1.0
    for t in susp:
        susp[t] = susp[t] / top
    risk = {t: v[0] / (v[0] + PASS_WEIGHT * v[1] + 1.0) for t, v in d.items() if v[0]}
    m = (ver, clean, seen, minimal, susp, risk)
    with _LOCK:
        _MODEL[host] = m
    return m


def rules(host, limit=12):
    return [sorted(u) for u in model(host)[3] if len(u) <= 3][:limit]


def learned_hosts():
    with _LOCK:
        return [h for h, v in _SETS.items() if v]


def predicted_block(host, p):
    ts = tokens(p)
    return any(u <= ts for u in model(host)[3])


_PROBE_CHARS = {"c(": "(1)", "c)": "(1)", "c<": "<", "c>": ">", 'c"': '"', "c'": "'",
                "c`": "`1`", "c=": "=1", "c&": "&#49;", "c%": "%31", "c\\": "\\u0031",
                "c{": "{{1}}", "c:": "x:1", "c\uff1c": "\uff1c"}
_PROBE_GENERIC = {"g<x": "<xqz>", "gon=": "onxqz=1", "gcall": "xqz(1)",
                  "gscheme": "javascript:1"}
_PROBE_ORDER = "wnthgc"


def probe_text(tok):
    kind, name = tok[0], tok[1:]
    if tok in _PROBE_GENERIC:
        return _PROBE_GENERIC[tok]
    if kind == "w":
        return name
    if kind == "n":
        return name + "1)" if name.endswith("(") else name + "1"
    if kind == "t":
        return "<" + name + ">"
    if kind == "h":
        return name + "=1"
    if kind == "c":
        return _PROBE_CHARS.get(tok)
    return None


def next_probe(host, done):
    _ver, clean, _seen, minimal, susp, _risk = model(host)
    settled = {next(iter(u)) for u in minimal if len(u) == 1}
    order = sorted((t for t in susp if t not in settled and susp[t] >= PROBE_SHARE),
                   key=lambda t: (-susp[t], _PROBE_ORDER.find(t[0]) % 9, t))
    for t in order:
        text = probe_text(t)
        if not text or text in done:
            continue
        ts = tokens(text)
        if t not in ts or not (ts - clean) or any(u <= ts for u in minimal):
            continue
        return text
    return None


class Scout:
    def __init__(self, items, host):
        self.host = host
        self.items = []
        seen = set()
        fams = set()
        for it in items:
            if it[1] in seen:
                continue
            seen.add(it[1])
            fams.add(family(it[1]))
            if len(self.items) < SCOUT_POOL:
                self.items.append(it)
        self.nfam = len(fams)
        self.left = list(range(len(self.items)))
        self.cap = block_cap(host)
        self.miss = {}
        self.landed = set()
        self.landed_any = False
        self.passes = 0
        self.blocks = 0
        self.sent = 0
        self.rechecked = 0
        self.probed = set()
        self.last = None
        self.last_predicted = False
        minimal = model(host)[3]
        self.skipped_dead = [it[1] for it in self.items
                             if any(u <= tokens(it[1]) for u in minimal)]

    def families(self):
        return self.nfam

    def _pick(self):
        _ver, _clean, _seen, minimal, _susp, risk = model(self.host)
        best = None
        best_key = None
        blocked = []
        for i in self.left:
            p = self.items[i][1]
            fam = shape(p)
            if fam not in self.landed and self.miss.get(fam, 0) >= SCOUT_DEPTH:
                continue
            ts = tokens(p)
            if any(u <= ts for u in minimal):
                blocked.append(i)
                continue
            cost = 0.0
            for t in ts:
                cost += risk.get(t, 0.0)
            key = (round(cost * 2), self.miss.get(fam, 0), i)
            if best_key is None or key < best_key:
                best_key = key
                best = i
        return best, blocked

    def probe(self):
        if len(self.probed) >= PROBE_MAX or self.blocks >= self.cap \
                or self.sent >= SCOUT_BUDGET:
            return None
        text = next_probe(self.host, self.probed)
        if text is not None:
            self.probed.add(text)
        return text

    def probe_feedback(self, blocked):
        self.sent += 1
        if blocked:
            self.blocks += 1

    def next(self):
        if self.sent >= SCOUT_BUDGET or self.blocks >= self.cap or not self.left:
            return None
        best, blocked = self._pick()
        self.last_predicted = False
        if best is None:
            if not blocked or self.rechecked >= RECHECK:
                return None
            with _LOCK:
                start = _ROT.get(self.host, 0)
                _ROT[self.host] = start + 1
            best = blocked[start % len(blocked)]
            self.rechecked += 1
            self.last_predicted = True
        self.left.remove(best)
        self.last = self.items[best]
        return self.last

    def feedback(self, verdict, fresh_send):
        if self.last is None or verdict == "skip":
            return
        fam = shape(self.last[1])
        if fresh_send:
            self.sent += 1
        if verdict == "block":
            if fresh_send:
                self.blocks += 1
            return
        if fresh_send:
            self.passes += 1
            self.cap = max(self.cap, SCOUT_BLOCKS)
        if verdict == "land":
            self.landed.add(fam)
            self.landed_any = True
        else:
            self.miss[fam] = self.miss.get(fam, 0) + 1


def snapshot():
    with _LOCK:
        return {h: {f: dict(v) for f, v in d.items()} for h, d in _LEDGER.items()}


def reset():
    global _PATH, _DIRTY
    with _LOCK:
        _LEDGER.clear()
        _ROT.clear()
        _SCOUT_LOG.clear()
        _WALL.clear()
        _TOKS.clear()
        _SETS.clear()
        _VER.clear()
        _MODEL.clear()
        _PATH = None
        _DIRTY = 0


def bind(path, resume=False):
    global _PATH
    if not path:
        return 0
    loaded = 0
    if resume and os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
            fams = data.get("fam") if "fam" in data and "tok" in data else data
            with _LOCK:
                if fams is not data:
                    for h, d in (data.get("tok") or {}).items():
                        _TOKS[h] = {t: [int(v[0]), int(v[1])] for t, v in d.items()}
                        _VER[h] = _VER.get(h, 0) + 1
                    for h, sets in (data.get("sets") or {}).items():
                        _SETS[h] = [frozenset(x) for x in sets if x][-SETS_CAP:]
                for h, d in (fams or {}).items():
                    tgt = _LEDGER.setdefault(h, {})
                    for f, v in (d or {}).items():
                        tgt[f] = {"block": int(v.get("block", 0)),
                                  "pass": int(v.get("pass", 0)),
                                  "land": int(v.get("land", 0))}
                        loaded += 1
        except (OSError, ValueError, AttributeError, TypeError, IndexError, KeyError):
            loaded = 0
    elif not resume and os.path.exists(path):
        try:
            os.remove(path)
        except OSError:
            pass
    with _LOCK:
        _PATH = path
    return loaded


def save():
    with _LOCK:
        path = _PATH
        data = {"fam": {h: {f: dict(v) for f, v in d.items()} for h, d in _LEDGER.items()},
                "tok": {h: {t: list(v) for t, v in d.items()} for h, d in _TOKS.items()},
                "sets": {h: [sorted(x) for x in v] for h, v in _SETS.items()}}
    if not path:
        return False
    tmp = path + ".tmp"
    with _SAVE_LOCK:
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False)
            os.replace(tmp, path)
            return True
        except OSError:
            return False

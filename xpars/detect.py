from __future__ import annotations

import html
import re

_ASCII_LOWER_MAP = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}


def _ascii_lower(s):
    return s.translate(_ASCII_LOWER_MAP)


PROBE_TAIL = "<>'\"`();/{}=\\"

SINKS = ("innerhtml", "outerhtml", "document.write", "insertadjacenthtml",
         "eval(", "settimeout(", "setinterval(", ".html(", "document.writeln",
         "setattribute", ".src", ".href", "location.assign", "location.replace",
         "location.href", "window.open", "range.createcontextualfragment",
         "jquery", "$(", ".after(", ".before(", ".append(", ".prepend(",
         "domparser", "srcdoc", "new function", "dangerouslysetinnerhtml",
         "bypasssecuritytrust", "v-html", "ng-bind-html", "trustashtml",
         ".attr(", ".replacewith(")
SOURCES = ("location.hash", "location.search", "location.href", "document.url",
           "document.documenturi", "window.name", "document.referrer",
           "location.pathname", "location)", "document.location",
           "url.searchparams", "new urlsearchparams", "postmessage", "onmessage",
           "localstorage", "sessionstorage", "document.cookie", "document.baseuri",
           "history.state", "event.data", "usesearchparams", "useparams",
           "$route.query", "$route.params", "$route.hash", "this.$route",
           "$location.search", "$location.hash", "router.query", "route.query",
           "searchparams.get")

SCRIPT_RE = re.compile(r"<script[^>]*>(.*?)</script>", re.IGNORECASE | re.DOTALL)
ATTR_UNQUOTED = re.compile(r"=\s*[^\s\"'<>]*$")
TAG_RE = re.compile(r"<\s*[A-Za-z][A-Za-z0-9]*")
PAYLOAD_TAG_RE = re.compile(r"<\s*([A-Za-z][A-Za-z0-9]*)")
PAYLOAD_HANDLER_RE = re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE)
PAYLOAD_SCHEME_RE = re.compile(r"javascript:", re.IGNORECASE)

CONTEXT_SCORE = {
    ("html", True): 100,
    ("script", True): 96,
    ("attribute", True): 92,
    ("attribute_unquoted", True): 88,
    ("uri", True): 84,
    ("rcdata", False): 70,
    ("style", False): 64,
    ("comment", False): 58,
    ("script", False): 52,
    ("uri", False): 48,
    ("json_reflection", False): 44,
    ("attribute", False): 40,
    ("encoded", False): 12,
    ("none", False): 0,
}


def probe_value(marker):
    return marker + PROBE_TAIL


SPECIAL = (
    ("<!--", "-->", "comment"),
    ("<script", "</script", "script"),
    ("<style", "</style", "style"),
    ("<textarea", "</textarea", "rcdata"),
    ("<title", "</title", "rcdata"),
    ("<noscript", "</noscript", "rcdata"),
    ("<xmp", "</xmp", "rcdata"),
    ("<noembed", "</noembed", "rcdata"),
    ("<noframes", "</noframes", "rcdata"),
)


def _enclosing_special(low, idx):
    best = None
    best_pos = -1
    for opener, closer, kind in SPECIAL:
        start = low.rfind(opener, 0, idx)
        if start < 0:
            continue
        close = low.find(closer, start + len(opener))
        if close != -1 and close < idx:
            continue
        if start > best_pos:
            best_pos = start
            best = kind
    return best


URI_ATTRS = ("href", "src", "action", "formaction", "data", "poster",
             "background", "cite", "longdesc", "xlink:href")

_EXEC_TOKENS = (r"(?:alert|confirm|prompt|eval|Function|setTimeout|setInterval"
                r"|fromCharCode|\[\s*[\"'/]|`)")

JS_SCRIPT_TYPES = ("", "text/javascript", "application/javascript", "module",
                   "text/ecmascript", "application/ecmascript", "text/jscript",
                   "text/babel", "text/jsx")

SCRIPT_TYPE_RE = re.compile(r'type\s*=\s*["\']?([^"\'>\s]+)', re.IGNORECASE)


def _script_executable(low, idx):
    tstart = low.rfind("<script", 0, idx)
    if tstart < 0:
        return True
    tend = low.find(">", tstart)
    if tend < 0 or tend >= idx:
        return True
    m = SCRIPT_TYPE_RE.search(low[tstart:tend])
    if not m:
        return True
    return m.group(1).strip() in JS_SCRIPT_TYPES


def _script_content_start(low, idx):
    tstart = low.rfind("<script", 0, idx)
    if tstart < 0:
        return 0
    tend = low.find(">", tstart)
    if tend < 0 or tend >= idx:
        return tstart
    return tend + 1


def _js_string_quote(s):
    q = None
    i = 0
    n = len(s)
    while i < n:
        c = s[i]
        if q is not None:
            if c == "\\":
                i += 2
                continue
            if c == q:
                q = None
            i += 1
            continue
        if c == "/" and i + 1 < n and s[i + 1] == "/":
            nl = s.find("\n", i)
            if nl < 0:
                return None
            i = nl + 1
            continue
        if c == "/" and i + 1 < n and s[i + 1] == "*":
            end = s.find("*/", i + 2)
            if end < 0:
                return None
            i = end + 2
            continue
        if c in "\"'`":
            q = c
        i += 1
    return q


def _attr_breaks(tail, quote):
    i = tail.find(quote)
    if i < 0:
        return False
    nxt = tail[i + 1:i + 2]
    if nxt == "" or nxt == ">" or nxt.isspace() or nxt.isalnum():
        return False
    return True


def _js_breaks(tail, quote):
    i = 0
    n = len(tail)
    while i < n:
        j = tail.find(quote, i)
        if j < 0:
            return False
        if j > 0 and tail[j - 1] == "\\":
            i = j + 1
            continue
        nxt = tail[j + 1:j + 2]
        if nxt == "" or nxt.isspace() or nxt.isalnum():
            i = j + 1
            continue
        return True
    return False


def _context_at(body, low, idx, marker, nonhtml_doc):
    tail = body[idx + len(marker):idx + len(marker) + 12]
    raw_lt = "<" in tail
    raw_gt = ">" in tail
    raw_dq = '"' in tail
    raw_sq = "'" in tail
    special = _enclosing_special(low, idx)
    if special == "comment":
        return ("comment", False)
    if special == "rcdata":
        return ("rcdata", False)
    if special == "style":
        return ("style", False)
    if special == "script":
        if not _script_executable(low, idx):
            return ("rcdata", False)
        sq = _js_string_quote(body[_script_content_start(low, idx):idx])
        if sq is not None:
            return ("script", _js_breaks(tail, sq))
        return ("script", raw_dq or raw_sq)
    pre = body[max(0, idx - 200):idx]
    in_tag = pre.rfind("<") > pre.rfind(">")
    tag_seg = pre[pre.rfind("<"):] if in_tag else ""
    inside_dq = tag_seg.count('"') % 2 == 1
    inside_sq = tag_seg.count("'") % 2 == 1
    attr_name = ""
    m = re.findall(r"([A-Za-z:-]+)\s*=\s*[\"']?[^\"'=<>]*$", tag_seg)
    if m:
        attr_name = m[-1].lower()
    in_uri_attr = attr_name in URI_ATTRS
    if raw_lt and raw_gt and not nonhtml_doc:
        return ("html", True)
    if inside_dq and raw_dq and _attr_breaks(tail, '"'):
        return ("attribute", True)
    if inside_sq and raw_sq and _attr_breaks(tail, "'"):
        return ("attribute", True)
    if in_uri_attr and (inside_dq or inside_sq or in_tag):
        low_pre = (tag_seg + body[idx:idx + len(marker) + 2]).lower()
        return ("uri", not (raw_lt or raw_gt))
    if in_tag and not inside_dq and not inside_sq and ATTR_UNQUOTED.search(pre) \
            and not (raw_lt and raw_gt):
        return ("attribute_unquoted", True)
    if raw_lt and raw_gt and nonhtml_doc:
        return ("json_reflection", False)
    return ("encoded", False)


def _all_indices(body, marker, cap=50, ci=False):
    hay = _ascii_lower(body) if ci else body
    ndl = _ascii_lower(marker) if ci else marker
    out = []
    start = 0
    while True:
        i = hay.find(ndl, start)
        if i < 0:
            break
        out.append(i)
        start = i + len(ndl)
        if len(out) >= cap:
            break
    return out


def reflections(body, marker, content_type="", recall=False):
    out = []
    low = _ascii_lower(body)
    ct = (content_type or "").lower()
    is_json = "json" in ct and "html" not in ct
    ct_main = ct.split(";", 1)[0].strip()
    is_svg = "svg" in ct
    nonhtml_doc = "html" not in ct and not is_svg and (
        is_json or "/xml" in ct or "+xml" in ct or ct_main == "text/plain")
    is_js_doc = ("javascript" in ct or "ecmascript" in ct) and "html" not in ct
    cap = 400 if recall else 50
    for idx in _all_indices(body, marker, cap, ci=True):
        if is_js_doc:
            if recall:
                tail = body[idx + len(marker):idx + len(marker) + 12]
                conf = ('"' in tail) or ("'" in tail) or ("`" in tail)
                out.append({"context": "script", "confirmed": conf,
                            "index": idx,
                            "score": CONTEXT_SCORE[("script", conf)]})
            else:
                out.append({"context": "encoded", "confirmed": False,
                            "index": idx,
                            "score": CONTEXT_SCORE[("encoded", False)]})
            continue
        context, confirmed = _context_at(body, low, idx, marker, nonhtml_doc)
        score = CONTEXT_SCORE.get((context, confirmed), 20 if confirmed else 8)
        out.append({"context": context, "confirmed": confirmed,
                    "index": idx, "score": score})
    out.sort(key=lambda r: r["score"], reverse=True)
    return out


def reflection(body, marker, content_type=""):
    refs = reflections(body, marker, content_type)
    if not refs:
        return (False, "none", False)
    best = refs[0]
    return (True, best["context"], best["confirmed"])


_ENTITY = {
    "<": ("&lt;", "&#x3c;", "&#60;"),
    ">": ("&gt;", "&#x3e;", "&#62;"),
    '"': ("&quot;", "&#x22;", "&#34;"),
    "'": ("&#x27;", "&#39;", "&apos;"),
    "&": ("&amp;",),
}


_SURVIVE_WINDOW = 10


def char_survival(body, marker, window=None, ci=False):
    w = window if window is not None else _SURVIVE_WINDOW
    survived = {ch: False for ch in PROBE_TAIL}
    for idx in _all_indices(body, marker, ci=ci):
        seg = body[idx + len(marker):idx + len(marker) + w]
        for ch in PROBE_TAIL:
            if not survived[ch] and ch in seg:
                survived[ch] = True
    return survived


def breaks_survive(payload, char_map):
    p = payload.strip()
    if "<" in p:
        return bool(char_map.get("<", False))
    if '"' in p or "'" in p:
        return bool(char_map.get('"', False) or char_map.get("'", False))
    return True


def _payload_signature(payload):
    tag = PAYLOAD_TAG_RE.search(payload)
    tag_name = tag.group(1).lower() if tag else ""
    handler = PAYLOAD_HANDLER_RE.search(payload)
    handler_txt = handler.group(0).lower().rstrip("= ") if handler else ""
    scheme = bool(PAYLOAD_SCHEME_RE.search(payload))
    if not scheme:
        decoded = html.unescape(payload)
        decoded = re.sub(r"[\t\n\r\x00\x0b\x0c]", "", decoded)
        scheme = bool(PAYLOAD_SCHEME_RE.search(decoded))
    return tag_name, handler_txt, scheme


NEEDS_BREAKOUT = ("rcdata", "comment", "style")


def _unescaped_quote(body, i, p, q):
    off = p.find(q)
    if off < 0:
        return False
    pos = i + off
    bs = 0
    k = pos - 1
    while k >= 0 and body[k] == "\\":
        bs += 1
        k -= 1
    return bs % 2 == 0


def _script_quote_breaks(body, p):
    low = _ascii_lower(body)
    start = 0
    while True:
        i = body.find(p, start)
        if i < 0:
            return False
        if _enclosing_special(low, i) == "script" and _script_executable(low, i):
            q = _js_string_quote(body[_script_content_start(low, i):i])
            if q is None or (q == "`" and "${" in p):
                return True
            if q in p and _unescaped_quote(body, i, p, q):
                return True
        start = i + len(p)


def payload_lands(body, payload, context=None):
    p = payload.strip()
    if len(p) < 4:
        return False
    has_tag = bool(TAG_RE.search(p))
    breaks = any(c in p for c in "<>\"'`") if context is None else ("<" in p)
    strict = context in NEEDS_BREAKOUT
    has_breakout = "</" in p or "-->" in p or "--!>" in p
    land_tag = has_breakout if strict else has_tag
    if context == "script" and p in body and _script_quote_breaks(body, p):
        return True
    if p in body and (land_tag or (breaks and not strict)):
        if context == "script":
            if _script_quote_breaks(body, p):
                return True
        else:
            return True
    tag_name, handler_txt, scheme = _payload_signature(p)
    if handler_txt and not tag_name and p in body \
            and context in ("attribute", "attribute_unquoted", None):
        rx = re.compile(r"<[^<>]*" + re.escape(handler_txt) + r"\s*=", re.IGNORECASE)
        if rx.search(body):
            return True
    if tag_name and handler_txt and not strict:
        rx = re.compile("<" + re.escape(tag_name) + r"[^<>]*?" + re.escape(handler_txt)
                        + r"\s*=\s*[\"'`]?[^<>]*?" + _EXEC_TOKENS, re.IGNORECASE)
        if rx.search(body):
            return True
    if tag_name and scheme and not strict:
        rx = re.compile("<" + re.escape(tag_name) + r"[^<>\"'&]*javascript:", re.IGNORECASE)
        if rx.search(body):
            return True
    if scheme and not tag_name and context in ("uri", None):
        uri = "|".join(re.escape(a) for a in URI_ATTRS)
        if re.search(r"(?:" + uri + r")\s*=\s*[\"']?\s*" + re.escape(p),
                     body, re.IGNORECASE):
            return True
    return False


def evidence(body, marker, span=50):
    idx = body.find(marker)
    if idx < 0:
        return ""
    start = max(0, idx - 20)
    return body[start:idx + len(marker) + span].replace("\n", " ")


def dom_findings(body):
    hits = []
    for block in SCRIPT_RE.findall(body):
        low = block.lower()
        srcs = [s for s in SOURCES if s in low]
        snks = [s for s in SINKS if s in low]
        if srcs and snks:
            hits.append({"sources": sorted(set(srcs)), "sinks": sorted(set(snks))})
    return hits


def dom_findings_js(text):
    low = text.lower()
    srcs = [s for s in SOURCES if s in low]
    snks = [s for s in SINKS if s in low]
    if srcs and snks:
        return [{"sources": sorted(set(srcs)), "sinks": sorted(set(snks))}]
    return []


def dom_findings_combined(body):
    blocks = SCRIPT_RE.findall(body)
    if len(blocks) < 2:
        return []
    low = " ".join(blocks).lower()
    srcs = [s for s in SOURCES if s in low]
    snks = [s for s in SINKS if s in low]
    if srcs and snks:
        return [{"sources": sorted(set(srcs)), "sinks": sorted(set(snks))}]
    return []


INLINE_HANDLER_RE = re.compile(
    r"\son([a-z]+)\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s>]+)", re.IGNORECASE)
URI_ATTR_RE = re.compile(
    r"\s(href|src|formaction|action|data|xlink:href|poster)\s*=\s*"
    r"(\"[^\"]*\"|'[^']*'|[^\s>]+)", re.IGNORECASE)
VAR_ASSIGN_RE = re.compile(r"(?:var|let|const)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)")


def _source_tokens(text):
    low = text.lower()
    return sorted({s for s in SOURCES if s in low})


def dom_inline_findings(body):
    hits = []
    for m in INLINE_HANDLER_RE.finditer(body):
        srcs = _source_tokens(m.group(2).strip("\"'"))
        if srcs:
            hits.append({"sources": srcs, "sinks": ["inline:on" + m.group(1).lower()],
                         "how": "dom-inline"})
    for m in URI_ATTR_RE.finditer(body):
        val = m.group(2).strip("\"'")
        if "javascript:" in val.lower():
            srcs = _source_tokens(val)
            if srcs:
                hits.append({"sources": srcs,
                             "sinks": ["javascript-uri:" + m.group(1).lower()],
                             "how": "dom-inline"})
    return hits


def dom_taint_findings(text):
    tainted = {}
    for m in VAR_ASSIGN_RE.finditer(text):
        rhs = m.group(2).lower()
        srcs = [s for s in SOURCES if s in rhs]
        if srcs:
            tainted[m.group(1).lower()] = sorted(set(srcs))
    hits = []
    seen = set()
    for stmt in re.split(r"[;\n]", text):
        sl = stmt.lower()
        snks = sorted({s for s in SINKS if s in sl})
        if not snks:
            continue
        flow = set(s for s in SOURCES if s in sl)
        for var, vsrcs in tainted.items():
            if re.search(r"\b" + re.escape(var) + r"\b", sl):
                flow.update(vsrcs)
        if not flow:
            continue
        key = (tuple(sorted(flow)), tuple(snks))
        if key in seen:
            continue
        seen.add(key)
        hits.append({"sources": sorted(flow), "sinks": snks,
                     "how": "dom-taint-linked"})
    return hits


SCRIPT_SRC_RE = re.compile(r"<script[^>]+src\s*=\s*[\"']?([^\"'> ]+)", re.IGNORECASE)


def script_srcs(body):
    return SCRIPT_SRC_RE.findall(body)

from __future__ import annotations

import html
import re

_ASCII_LOWER_MAP = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}


def _ascii_lower(s):
    return s.translate(_ASCII_LOWER_MAP)


PROBE_TAIL = "<>'\"`();/{}=&\\"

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
    ("event_handler", True): 94,
    ("attribute", True): 92,
    ("attribute_unquoted", True): 88,
    ("srcdoc", True): 90,
    ("uri", True): 84,
    ("rcdata", False): 70,
    ("style", False): 64,
    ("comment", False): 58,
    ("script", False): 52,
    ("uri", False): 48,
    ("json_reflection", False): 44,
    ("attribute", False): 40,
    ("srcdoc", False): 38,
    ("event_handler", False): 36,
    ("encoded", False): 12,
    ("none", False): 0,
}


def end_mark(marker):
    core = marker[2:-2] if len(marker) > 4 else marker
    return "ze" + core[::-1] + "ez"


def probe_value(marker):
    return marker + PROBE_TAIL + end_mark(marker)


_TOKEN_RE = re.compile(
    r"&(?:amp;)*(?:#[xX][0-9a-fA-F]{1,6}|#[0-9]{1,7}|[A-Za-z][A-Za-z0-9]{1,30});"
    r"|\\u00[0-9a-fA-F]{2}|\\x[0-9a-fA-F]{2}|\\[\s\S]|%(?:25)*[0-9a-fA-F]{2}|[\s\S]")


def _tokens(seg):
    out = []
    for m in _TOKEN_RE.finditer(seg):
        t = m.group(0)
        if len(t) == 1:
            out.append((t, "raw"))
        elif t[0] == "&":
            core = t
            while core.lower().startswith("&amp;") and len(core) > 5 and core != "&amp;":
                core = "&" + core[5:]
            dec = html.unescape(core)
            out.append((dec if len(dec) == 1 else t, "entity"))
        elif t.startswith("\\u") or t.startswith("\\x"):
            try:
                out.append((chr(int(t[2:], 16)), "jsesc"))
            except ValueError:
                out.append((t, "raw"))
        elif t[0] == "\\":
            out.append((t[1], "escaped"))
        elif t[0] == "%":
            dec = t
            while dec.startswith("%25") and len(dec) > 3:
                dec = "%" + dec[3:]
            try:
                out.append((chr(int(dec[1:3], 16)), "url"))
            except ValueError:
                out.append((t, "raw"))
        else:
            out.append((t, "raw"))
    return out


def align_kinds(seg, tail=None):
    probe = tail if tail is not None else PROBE_TAIL
    toks = _tokens(seg)
    n, m = len(probe), len(toks)
    dp = [[0] * (m + 1) for _ in range(n + 1)]
    for i in range(1, n + 1):
        for j in range(1, m + 1):
            best = max(dp[i - 1][j], dp[i][j - 1])
            if toks[j - 1][0] == probe[i - 1]:
                best = max(best, dp[i - 1][j - 1] + 1)
            dp[i][j] = best
    kinds = {c: None for c in probe}
    i, j = n, m
    while i > 0 and j > 0:
        if toks[j - 1][0] == probe[i - 1] and dp[i][j] == dp[i - 1][j - 1] + 1:
            kinds[probe[i - 1]] = toks[j - 1][1]
            i -= 1
            j -= 1
        elif dp[i - 1][j] >= dp[i][j - 1]:
            i -= 1
        else:
            j -= 1
    return kinds


def reflected_segment(body, idx, marker, low=None):
    hay = low if low is not None else _ascii_lower(body)
    start = idx + len(marker)
    end = hay.find(end_mark(marker).lower(), start, start + 400)
    if end < 0:
        return None
    return body[start:end]


def _aligned_at(body, low, idx, marker):
    seg = reflected_segment(body, idx, marker, low)
    if seg is None:
        return None
    return align_kinds(seg)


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


def _tag_end(text, start, limit):
    n = min(len(text), limit)
    i = start + 1
    quote = None
    while i < n:
        c = text[i]
        if quote:
            if c == quote:
                quote = None
        elif c in "\"'":
            j = i - 1
            while j > start and text[j].isspace():
                j -= 1
            if text[j] == "=":
                quote = c
        elif c == ">":
            return i
        i += 1
    return -1


def _tag_open_at(text, start, idx):
    return _tag_end(text, start, idx) < 0


_TAG_SCAN = 4000


def _open_tag_start(text, idx):
    i = max(0, idx - _TAG_SCAN)
    low = text[i:idx].lower()
    if low.rfind("<!--") > low.rfind("-->"):
        return -1
    for opener, closer in (("<script", "</script"), ("<style", "</style")):
        j = low.rfind(opener)
        if j > low.rfind(closer):
            return -1 if _tag_end(text, i + j, idx) >= 0 else i + j
    for closer in ("-->", "</script", "</style"):
        j = low.rfind(closer)
        if j >= 0:
            i = max(i, idx - len(low) + j + len(closer))
    while True:
        i = text.find("<", i, idx)
        if i < 0:
            return -1
        nxt = text[i + 1:i + 2]
        if not (nxt.isalpha() and nxt.isascii()):
            i += 1
            continue
        end = _tag_end(text, i, idx)
        if end < 0:
            return i
        i = end + 1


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
        if kind != "comment" and _tag_open_at(low, start, idx):
            continue
        if start > best_pos:
            best_pos = start
            best = kind
    return best


URI_ATTRS = ("href", "src", "action", "formaction", "data", "poster",
             "background", "cite", "longdesc", "xlink:href")

_EXEC_TOKENS = (r"(?:(?:alert|confirm|prompt|eval|Function|setTimeout|setInterval"
                r"|fromCharCode)(?![A-Za-z0-9_])|\[\s*[\"'/]|`)")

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
            nl = min([k for k in (s.find(ch, i) for ch in "\n\r\u2028\u2029") if k >= 0],
                     default=-1)
            if nl < 0:
                return "//"
            i = nl + 1
            continue
        if c == "/" and i + 1 < n and s[i + 1] == "*":
            end = s.find("*/", i + 2)
            if end < 0:
                return "/*"
            i = end + 2
            continue
        if c in "\"'`":
            q = c
        elif c == "/" and _regex_can_start(s, i):
            end = _regex_end(s, i)
            if end < 0:
                return JS_REGEX
            i = end + 1
            continue
        i += 1
    return q


JS_REGEX = "/re"
_RE_PREV = "(,=:[!&|?{};+-*%<>~^"
_RE_WORDS = ("return", "typeof", "case", "in", "of", "void", "delete", "throw", "new",
             "do", "else", "yield", "await")


def _regex_can_start(s, i):
    j = i - 1
    while j >= 0 and s[j] in " \t\r\n":
        j -= 1
    if j < 0:
        return True
    if s[j] in _RE_PREV:
        return True
    if s[j].isalpha():
        k = j
        while k >= 0 and (s[k].isalnum() or s[k] in "_$"):
            k -= 1
        return s[k + 1:j + 1] in _RE_WORDS
    return False


def _regex_end(s, i):
    n = len(s)
    k = i + 1
    cls = False
    while k < n:
        c = s[k]
        if c == "\\":
            k += 2
            continue
        if c in "\n\r":
            return k
        if c == "[":
            cls = True
        elif c == "]":
            cls = False
        elif c == "/" and not cls:
            return k
        k += 1
    return -1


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


def _attr_state(seg):
    n = len(seg)
    i = 1
    while i < n and not seg[i].isspace() and seg[i] not in "/>":
        i += 1
    while i < n:
        c = seg[i]
        if c.isspace() or c == "/":
            i += 1
            continue
        j = i
        while j < n and not seg[j].isspace() and seg[j] not in "=/>":
            j += 1
        name = seg[i:j].lower()
        k = j
        while k < n and seg[k].isspace():
            k += 1
        if k >= n:
            return name, None, None, False
        if seg[k] != "=":
            i = k
            continue
        k += 1
        while k < n and seg[k].isspace():
            k += 1
        if k >= n:
            return name, "", "", True
        q = seg[k]
        if q in "\"'":
            e = seg.find(q, k + 1)
            if e < 0:
                return name, q, seg[k + 1:], True
            i = e + 1
            continue
        e = k
        while e < n and not seg[e].isspace() and seg[e] != ">":
            e += 1
        if e >= n:
            return name, "", seg[k:], True
        i = e
    return "", None, None, False


def _handler_confirmed(kinds, tail, value_prefix):
    q = _js_string_quote(value_prefix)
    if q in JS_COMMENT:
        return False
    if kinds is not None:
        if q is None:
            return kinds.get("(") == "raw" and kinds.get(")") == "raw"
        if kinds.get(q) in ("raw", "entity"):
            return True
        return kinds.get("&") == "raw"
    dec = html.unescape(tail)
    if q is None:
        return "(" in dec and ")" in dec
    return _js_breaks(dec, q)


def _context_at(body, low, idx, marker, nonhtml_doc):
    kinds = _aligned_at(body, low, idx, marker)
    if kinds is not None:
        seg = reflected_segment(body, idx, marker, low) or ""
        tail = seg[:12]
        raw_lt = kinds.get("<") == "raw"
        raw_gt = kinds.get(">") == "raw"
        raw_dq = kinds.get('"') == "raw"
        raw_sq = kinds.get("'") == "raw"
        raw_sl = kinds.get("/") == "raw"
    else:
        tail = body[idx + len(marker):idx + len(marker) + 12]
        raw_lt = "<" in tail
        raw_gt = ">" in tail
        raw_dq = '"' in tail
        raw_sq = "'" in tail
        raw_sl = "/" in tail
    special = _enclosing_special(low, idx)
    if special == "comment":
        return ("comment", False)
    if special == "rcdata":
        return ("rcdata", False)
    if special == "style":
        return ("style", False)
    if special == "script":
        ts = low.rfind("<script", 0, idx)
        te = low.find(">", ts) if ts >= 0 else -1
        if ts >= 0 and (te < 0 or te >= idx):
            special = None
    if special == "script":
        if not _script_executable(low, idx):
            return ("rcdata", False)
        sq = _js_string_quote(body[_script_content_start(low, idx):idx])
        if sq in JS_COMMENT:
            return ("script", False)
        if kinds is not None:
            closes = raw_lt and raw_sl and raw_gt
            if sq is not None:
                return ("script", kinds.get(sq) == "raw" or closes)
            return ("script", raw_dq or raw_sq or closes
                    or (kinds.get("(") == "raw" and kinds.get(")") == "raw"))
        if sq is not None:
            return ("script", _js_breaks(tail, sq))
        return ("script", raw_dq or raw_sq)
    pre = body[max(0, idx - 200):idx]
    in_tag = pre.rfind("<") > pre.rfind(">")
    tag_seg = pre[pre.rfind("<"):] if in_tag else ""
    if not in_tag:
        ts = _open_tag_start(body, idx)
        if ts >= 0:
            in_tag = True
            tag_seg = body[ts:idx]
    if in_tag:
        attr_name, aq, vprefix, in_value = _attr_state(tag_seg)
    else:
        attr_name, aq, vprefix, in_value = "", None, None, False
    inside_dq = aq == '"'
    inside_sq = aq == "'"
    in_uri_attr = attr_name in URI_ATTRS and in_value
    if raw_lt and raw_gt and not nonhtml_doc and not in_tag:
        return ("html", True)
    if in_tag and in_value and attr_name.startswith("on") and not nonhtml_doc:
        if (aq == '"' and raw_dq) or (aq == "'" and raw_sq):
            return ("event_handler", True)
        return ("event_handler", _handler_confirmed(kinds, tail, html.unescape(vprefix or "")))
    if kinds is not None:
        if inside_dq and raw_dq:
            return ("attribute", True)
        if inside_sq and raw_sq:
            return ("attribute", True)
    else:
        if inside_dq and raw_dq and _attr_breaks(tail, '"'):
            return ("attribute", True)
        if inside_sq and raw_sq and _attr_breaks(tail, "'"):
            return ("attribute", True)
    if in_tag and in_value and attr_name == "srcdoc" and not nonhtml_doc:
        if kinds is not None:
            lt_ok = kinds.get("<") in ("raw", "entity") and kinds.get(">") in ("raw", "entity")
        else:
            lt_ok = ("<" in tail or "&lt;" in tail.lower())
        return ("srcdoc", lt_ok)
    if in_uri_attr and not (vprefix or "").strip():
        return ("uri", True)
    if (inside_dq or inside_sq) and in_tag:
        return ("encoded", False)
    if in_tag and not inside_dq and not inside_sq and not (raw_lt and raw_gt) \
            and (aq == "" or not in_value or ATTR_UNQUOTED.search(pre)):
        return ("attribute_unquoted", True)
    if raw_lt and raw_gt and not nonhtml_doc:
        return ("html", True)
    if raw_lt and raw_gt and nonhtml_doc:
        return ("json_reflection", False)
    if raw_lt and not nonhtml_doc and not in_tag:
        return ("html", True)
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


def char_kinds(body, marker, ci=False):
    low = _ascii_lower(body)
    merged = {ch: None for ch in PROBE_TAIL}
    found = False
    rank = {"raw": 4, "entity": 3, "escaped": 2, "jsesc": 1, "url": 1}
    for idx in _all_indices(body, marker, ci=ci):
        seg = reflected_segment(body, idx, marker, low)
        if seg is None:
            continue
        found = True
        for ch, k in align_kinds(seg).items():
            if k and rank.get(k, 0) > rank.get(merged.get(ch), 0):
                merged[ch] = k
    return merged if found else None


def align_kinds_for(body, marker, tail):
    low = _ascii_lower(body)
    out = {c: None for c in tail}
    rank = {"raw": 4, "entity": 3, "escaped": 2, "jsesc": 1, "url": 1}
    for idx in _all_indices(body, marker, ci=True):
        seg = reflected_segment(body, idx, marker, low)
        if seg is None:
            continue
        for ch, k in align_kinds(seg, tail).items():
            if k and rank.get(k, 0) > rank.get(out.get(ch), 0):
                out[ch] = k
    return out


def char_survival(body, marker, window=None, ci=False):
    survived = {ch: False for ch in PROBE_TAIL}
    if window is None:
        kinds = char_kinds(body, marker, ci=ci)
        if kinds is not None:
            for ch, k in kinds.items():
                survived[ch] = k == "raw"
            return survived
    w = window if window is not None else _SURVIVE_WINDOW
    for idx in _all_indices(body, marker, ci=ci):
        seg = body[idx + len(marker):idx + len(marker) + w]
        for ch in PROBE_TAIL:
            if not survived[ch] and ch in seg:
                survived[ch] = True
    return survived


def breaks_survive(payload, char_map):
    p = payload.strip()
    if "<" in p:
        if not char_map.get("<", False):
            return False
        if ">" in p and not char_map.get(">", False):
            return False
        return True
    q0 = next((c for c in p if c in "\"'"), None)
    if q0 is not None:
        if char_map.get(q0, False):
            return True
        return p[:1] == "\\" and bool(char_map.get("\\", False))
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


JS_COMMENT = ("//", "/*")
_JS_NL = "\n\r\u2028\u2029"


def _in_script_body(low, idx):
    ts = low.rfind("<script", 0, idx)
    if ts < 0:
        return False
    te = low.find(">", ts)
    return 0 <= te < idx


def _script_quote_breaks(body, p):
    low = _ascii_lower(body)
    start = 0
    while True:
        i = body.find(p, start)
        if i < 0:
            return False
        if _enclosing_special(low, i) == "script" and _in_script_body(low, i) \
                and _script_executable(low, i):
            q = _js_string_quote(body[_script_content_start(low, i):i])
            if q == "//":
                k = min([j for j in (p.find(ch) for ch in _JS_NL) if j >= 0], default=-1)
                if k >= 0 and _EXEC_RE.search(p[k:]):
                    return True
                start = i + len(p)
                continue
            if q == "/*":
                k = p.find("*/")
                if k >= 0 and _EXEC_RE.search(p[k:]):
                    return True
                start = i + len(p)
                continue
            if q == JS_REGEX:
                k = p.find("/")
                while k > 0 and p[k - 1] == "\\":
                    k = p.find("/", k + 1)
                if k >= 0 and _EXEC_RE.search(p[k:]):
                    return True
                start = i + len(p)
                continue
            if q is None or (q == "`" and "${" in p and _EXEC_RE.search(p)):
                return True
            if q in p and _unescaped_quote(body, i, p, q):
                return True
        start = i + len(p)


_ON_ATTR_RE = re.compile(
    r"""\son[a-z]+\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.IGNORECASE)
_EXEC_RE = re.compile(_EXEC_TOKENS, re.IGNORECASE)


_ENTITY_IN_RE = re.compile(r"&(?:#[0-9]+|#[xX][0-9a-fA-F]+|[A-Za-z]{2,8});")


def _handler_lands(body, p):
    dp = html.unescape(p)
    if not _EXEC_RE.search(dp) or "<" in dp or ">" in dp:
        return False
    for m in _ON_ATTR_RE.finditer(body):
        raw_val = next((g for g in m.groups() if g is not None), "")
        val = html.unescape(raw_val)
        k = val.find(dp)
        if k < 0:
            continue
        q = _js_string_quote(val[:k])
        if q in JS_COMMENT:
            continue
        if q is None:
            return True
        j = dp.find(q)
        if j < 0:
            continue
        pos = k + j
        bs = 0
        t = pos - 1
        while t >= 0 and val[t] == "\\":
            bs += 1
            t -= 1
        if bs % 2 == 0:
            return True
    return False


def _handler_attr_real(body, p, handler_txt):
    hoff = p.lower().find(handler_txt)
    if hoff < 0:
        return False
    start = 0
    while True:
        i = body.find(p, start)
        if i < 0:
            return False
        h = i + hoff
        lt = body.rfind("<", 0, h)
        gt = body.rfind(">", 0, h)
        if lt > gt:
            seg = body[lt:h]
            if seg.count('"') % 2 == 0 and seg.count("'") % 2 == 0 \
                    and (h == 0 or body[h - 1] in " \t\n\r\f/\"'"):
                return True
        start = i + 1


_OPEN_TAG_IN = re.compile(r"<[A-Za-z]")
_CALL_HINT_RE = re.compile(r"\(|`|\bthrow\b|javascript:|location\s*=|&#0*40;|&#x0*28;|&lpar;"
                           r"|\\x28|\\u0028|%28", re.IGNORECASE)


def _breaks_out(body, p):
    low = _ascii_lower(body)
    m = _OPEN_TAG_IN.search(p)
    k = m.start() if m else len(p)
    start = 0
    while True:
        i = body.find(p, start)
        if i < 0:
            return False
        if _enclosing_special(low, i + k) is None:
            return True
        start = i + 1


def enclosing_element(body, marker):
    low = _ascii_lower(body)
    idx = low.find(marker.lower())
    best = None
    best_pos = -1
    while idx >= 0:
        for opener, closer, kind in SPECIAL:
            if kind == "comment":
                continue
            start = low.rfind(opener, 0, idx)
            if start < 0:
                continue
            close = low.find(closer, start + len(opener))
            if close != -1 and close < idx:
                continue
            if start > best_pos:
                best_pos = start
                best = opener[1:]
        if best:
            return best
        idx = low.find(marker.lower(), idx + 1)
    return best


def payload_lands(body, payload, context=None):
    p = payload.strip()
    if len(p) < 4:
        return False
    if context == "event_handler":
        if _handler_lands(body, p):
            return True
        if not (p.startswith('"') or p.startswith("'")):
            return False
    has_tag = bool(TAG_RE.search(p))
    breaks = any(c in p for c in "<>\"'`") if context is None else ("<" in p)
    strict = context in NEEDS_BREAKOUT
    has_breakout = "</" in p or "-->" in p or "--!>" in p
    land_tag = has_breakout if strict else has_tag
    if context == "script" and p in body:
        if has_tag:
            if "</script" in p.lower() and _breaks_out(body, p):
                return True
        elif _script_quote_breaks(body, p):
            return True
    if strict:
        return has_breakout and _breaks_out(body, p)
    if context != "script" and p in body and (land_tag or (breaks and not strict)):
        if not has_tag or _breaks_out(body, p):
            return True
    tag_name, handler_txt, scheme = _payload_signature(p)
    if handler_txt and not tag_name and p in body \
            and context in ("attribute", "attribute_unquoted", "event_handler", None):
        if _handler_attr_real(body, p, handler_txt):
            return True
    if tag_name and handler_txt and not strict:
        rx = re.compile("<" + re.escape(tag_name) + r"(?:[\s/][^<>]*?)?(?<=[\s/\"'])"
                        + re.escape(handler_txt)
                        + r"\s*=\s*[\"'`]?[^<>]*?" + _EXEC_TOKENS, re.IGNORECASE)
        low_body = _ascii_lower(body)
        for mm in rx.finditer(body):
            if _ENTITY_IN_RE.search(mm.group(0)):
                continue
            if _enclosing_special(low_body, mm.start()) is not None:
                continue
            te = body.find(">", mm.end())
            seg = body[mm.start():te if te >= 0 else mm.end() + 200]
            if not _CALL_HINT_RE.search(seg):
                continue
            if any(ch in p and ch not in seg for ch in "()`"):
                continue
            hp = mm.group(0).lower().find(handler_txt)
            st = _attr_state(mm.group(0)[:hp]) if hp > 0 else ("", None, None, False)
            if st[3] and st[1] in ('"', "'"):
                continue
            return True
    if tag_name and scheme and not strict:
        rx = re.compile("<" + re.escape(tag_name) + r"[\s/][^<>\"'&]*javascript:",
                        re.IGNORECASE)
        low_body = _ascii_lower(body)
        for mm in rx.finditer(body):
            te = body.find(">", mm.end())
            seg = body[mm.start():te if te >= 0 else mm.end() + 200]
            if any(ch in p and ch not in seg for ch in "()`"):
                continue
            if _enclosing_special(low_body, mm.start()) is None:
                return True
    if scheme and not tag_name and context in ("uri", None):
        uri = "|".join(re.escape(a) for a in URI_ATTRS)
        rx = re.compile(r"<([a-zA-Z][\w:-]*)[^<>]*?(" + uri + r")\s*=\s*[\"']?\s*"
                        + re.escape(p), re.IGNORECASE)
        for mm in rx.finditer(body):
            if (mm.group(1).lower(), mm.group(2).lower()) not in _JS_URI_DEAD:
                return True
    if context in ("uri", None) and p.lower().startswith("data:text/javascript") \
            and not tag_name:
        if re.search(r"<script\b[^<>]*?\bsrc\s*=\s*[\"']?\s*" + re.escape(p),
                     body, re.IGNORECASE):
            return True
    if context == "srcdoc" and tag_name:
        for mm in _SRCDOC_RE.finditer(body):
            val = html.unescape(next((g for g in mm.groups() if g is not None), ""))
            if p in val and payload_lands(val, p, "html"):
                return True
    return False


_JS_URI_DEAD = {("script", "src"), ("img", "src"), ("link", "href"), ("input", "src"),
                ("video", "src"), ("audio", "src"), ("source", "src"), ("track", "src"),
                ("video", "poster"), ("blockquote", "cite"), ("q", "cite"),
                ("img", "longdesc"), ("body", "background"), ("table", "background"),
                ("td", "background")}
_SRCDOC_RE = re.compile(r"""\ssrcdoc\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.IGNORECASE)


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

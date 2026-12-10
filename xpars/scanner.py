from __future__ import annotations

import concurrent.futures as cf
import sys
import threading
from urllib.parse import parse_qsl, quote, unquote, urljoin, urlsplit

from . import crlf as crlf_mod
from . import detect, harvest, params, payloads, refine, waf

DOM_HASH_SOURCES = ("location.hash", "location.href", "document.url",
                    "document.documenturi")


def _contexts_from(refs):
    out = []
    for r in refs:
        c = r["context"]
        if c != "none" and c not in out:
            out.append(c)
    return out


NON_EXECUTABLE_CONTEXTS = ("json_reflection", "encoded", "none")


def _finding(method, url, param, refs, char_map, working, status, body, mk):
    best = refs[0]["context"] if refs else "none"
    best_confirmed = refs[0]["confirmed"] if refs else False
    executable = best not in NON_EXECUTABLE_CONTEXTS
    if best == "json_reflection":
        severity = "medium"
    elif best == "encoded":
        severity = "low"
    else:
        severity = "high"
    if working and executable:
        confidence = "confirmed"
    elif best == "json_reflection":
        confidence = "non-executable"
    else:
        confidence = "reflected"
    return {
        "url": url,
        "param": param,
        "method": method,
        "context": best,
        "contexts": _contexts_from(refs),
        "char_map": "".join(c for c, ok in char_map.items() if ok),
        "status": status,
        "payload": (working[0] if working else payloads.CONTEXT_PAYLOAD.get(best)),
        "working_payloads": working[:20],
        "evidence": detect.evidence(body, mk),
        "severity": severity,
        "confidence": confidence,
        "how": "raw-injection" if working else "reflected-context",
        "verified": False,
    }


ALL_PAYLOAD_CONTEXTS = ("html", "attribute", "attribute_unquoted", "script",
                        "uri", "rcdata", "style", "comment", "json_reflection")


def _raw_breakout(char_map):
    return any(char_map.get(c, False) for c in "<>\"'`")


def _payload_stream(contexts, payloads_list, char_map, evade, recall, broaden):
    primary = list(contexts)
    added = []
    if recall or broaden:
        added = [c for c in ALL_PAYLOAD_CONTEXTS if c not in primary]
    for ctx in primary:
        for p in payloads.for_context(ctx, payloads_list, char_map=char_map, evade=evade):
            yield ctx, p
    for ctx in added:
        for p in payloads.for_context(ctx, base=[], char_map=char_map, evade=evade):
            yield ctx, p


def _probe_payloads(client, send, payloads_list, contexts, char_map, evade,
                    recall=False, broaden=False, prefix="", require_tag=False):
    working = []
    tried = set()
    blocked = 0
    if not payloads_list:
        return working, blocked
    for ctx, p0 in _payload_stream(contexts, payloads_list, char_map, evade,
                                   recall, broaden):
        cands = [p0]
        if prefix and not p0.startswith(prefix) and ("<" in p0 or '"' in p0 or "'" in p0):
            cands.append(prefix + p0)
        for p in cands:
            if (ctx, p) in tried:
                continue
            tried.add((ctx, p))
            pr = send(p)
            if pr is None:
                continue
            if waf.blocked(pr):
                blocked += 1
                continue
            try:
                body = pr.text
            except Exception:
                continue
            ct = pr.headers.get("Content-Type", "")
            if _payload_landed(body, p, ctx, require_tag=require_tag, ct=ct):
                working.append(p)
            if len(working) >= 20:
                return working, blocked
    return working, blocked


def _payload_landed(body, p, ctx, require_tag=False, ct=""):
    if require_tag:
        ctl = ct.lower()
        if ctl and not ("html" in ctl or "svg" in ctl or "xml" in ctl):
            return False
    forms = [p]
    if "%" in p:
        d1 = unquote(p)
        if d1 != p:
            forms.append(d1)
            d2 = unquote(d1)
            if d2 != d1:
                forms.append(d2)
    for f in forms:
        if not detect.payload_lands(body, f, ctx):
            continue
        if require_tag and not detect.TAG_RE.search(f):
            continue
        return True
    return False


WAF_EVADE_CONTEXTS = ("html", "attribute", "script", "uri", "encoded")


def _synthetic_refs(contexts):
    return [{"context": c, "confirmed": False, "index": 0, "score": 0}
            for c in contexts]


def _seen_in(marker, txt):
    return (marker in txt) or (marker.lower() in txt.lower())


def _reflecting_marker(send, mk, recall=False):
    shapes = payloads.marker_shapes(mk)
    if not recall:
        shapes = shapes[:1]
    for m in shapes:
        r = send(m)
        if r is None:
            continue
        try:
            rb = r.text
        except Exception:
            continue
        if _seen_in(m, rb):
            return m, r, rb
    return None


def _probe_reflection(send, mk, recall=False, allow_shape=True):
    base = send(mk)
    if base is None or (waf.blocked(base) and not recall):
        return None
    try:
        bbody = base.text
    except Exception:
        return None
    prefix = ""
    if allow_shape and not _seen_in(mk, bbody):
        alt = _reflecting_marker(send, mk, recall)
        if alt is not None:
            m = alt[0]
            pos = m.find(mk)
            if 0 < pos <= 3 and m[:pos].isalnum():
                prefix = m[:pos]
            mk, base, bbody = alt

    def _seen(txt):
        return (mk in txt) or (recall and mk.lower() in txt.lower())

    if waf.blocked(base) and recall and not _seen(bbody):
        return None
    reachable = _seen(bbody)
    win = 200 if recall else None
    presp = send(detect.probe_value(mk))
    waf_on_payload = presp is not None and waf.blocked(presp)
    if presp is not None and (not waf_on_payload or recall):
        try:
            body = presp.text
        except Exception:
            body = bbody
        ct = presp.headers.get("Content-Type", "")
        refs = detect.reflections(body, mk, ct, recall=recall)
        cmap = detect.char_survival(body, mk, window=win, ci=True)
        status = presp.status_code
        if recall and not refs and reachable:
            body = bbody
            ct = base.headers.get("Content-Type", "")
            refs = detect.reflections(body, mk, ct, recall=True)
            cmap = detect.char_survival(body, mk, window=win, ci=True)
            status = base.status_code
        return {"mode": "normal", "refs": refs,
                "char_map": cmap, "marker": mk, "prefix": prefix,
                "status": status, "body": body,
                "contexts": _contexts_from(refs),
                "case_exact": mk in body,
                "confirmed_any": any(r["confirmed"] for r in refs)}
    if reachable:
        contexts = list(WAF_EVADE_CONTEXTS)
        return {"mode": "waf", "refs": _synthetic_refs(contexts),
                "char_map": {c: False for c in detect.PROBE_TAIL}, "marker": mk,
                "prefix": prefix,
                "status": getattr(presp, "status_code", base.status_code),
                "body": bbody, "contexts": contexts, "confirmed_any": False}
    return {"mode": "dead"}


def _build_finding(pr, method, url, param, mk, payloads_list, send, client, evade,
                   recall=False):
    if not pr or pr.get("mode") == "dead":
        return None
    evade_eff = evade or pr["mode"] == "waf"
    broaden = (not recall) and pr["mode"] == "normal" and _raw_breakout(pr["char_map"])
    if pr["refs"]:
        working, blocked = _probe_payloads(client, send, payloads_list, pr["contexts"],
                                           pr["char_map"], evade_eff, recall,
                                           broaden=broaden,
                                           prefix=pr.get("prefix", ""),
                                           require_tag=pr["mode"] == "waf")
    else:
        working, blocked = [], 0
    if pr["mode"] == "normal":
        if not recall:
            working = [p for p in working if detect.breaks_survive(p, pr["char_map"])]
        if not (pr["confirmed_any"] or working or (recall and pr["refs"])):
            return None
        f = _finding(method, url, param, pr["refs"], pr["char_map"], working,
                     pr["status"], pr["body"], pr.get("marker", mk))
        if not pr.get("case_exact", True) and f["confidence"] == "confirmed":
            f["confidence"] = "reflected"
            f["how"] = "reflected-casefold"
        if recall and not working and not pr["confirmed_any"]:
            f["how"] = "recall-reflection"
        if blocked and not working:
            f["probe_blocked"] = blocked
        return f
    f = _finding(method, url, param, pr["refs"], pr["char_map"], working,
                 pr["status"], pr["body"], pr.get("marker", mk))
    f["waf"] = "payload-blocked"
    if working:
        f["how"] = "waf-evaded"
        f["severity"] = "high"
        f["confidence"] = "confirmed"
    else:
        f["how"] = "reflected-behind-waf"
        f["severity"] = "low"
        f["confidence"] = "behind-waf"
    return f


def _field_default(name, values):
    if values and values.get(name):
        return values[name]
    return "1"


def scan_url(client, url, payloads_list=None, blind=None, evade=False, recall=False):
    findings = []
    blind_sent = []
    for name in params.injectable(url):
        mk = payloads.marker()

        def send(p, _n=name):
            try:
                return client.get(params.set_param(url, _n, p))
            except Exception:
                return None

        f = _build_finding(_probe_reflection(send, mk, recall), "GET", url, name, mk,
                           payloads_list, send, client, evade, recall)
        if f is not None:
            findings.append(f)
        if blind and send(blind) is not None:
            blind_sent.append({"url": url, "param": name})
    return findings, blind_sent


def scan_form(client, action, fields, payloads_list=None, blind=None, evade=False,
              json_body=False, multipart=False, values=None, recall=False):
    findings = []
    blind_sent = []
    method = "POST-JSON" if json_body else "POST"
    for name in fields:
        mk = payloads.marker()

        def send(p, _n=name):
            payload_body = {f: (p if f == _n else _field_default(f, values))
                            for f in fields}
            try:
                if json_body:
                    return client.post_json(action, payload_body)
                return client.post(action, payload_body, multipart=multipart)
            except Exception:
                return None

        f = _build_finding(_probe_reflection(send, mk, recall), method, action, name, mk,
                           payloads_list, send, client, evade, recall)
        if f is not None:
            f["form_fields"] = list(fields)
            f["form_values"] = {n: _field_default(n, values) for n in fields}
            f["multipart"] = bool(multipart)
            findings.append(f)
        if blind and send(blind) is not None:
            blind_sent.append({"url": action, "param": name, "method": method})
    return findings, blind_sent


REFLECT_HEADERS = ("Referer", "User-Agent", "X-Forwarded-For", "X-Forwarded-Host",
                   "Origin", "True-Client-IP", "X-Real-IP", "X-Api-Version",
                   "From", "X-Wap-Profile")

COOKIE_NAMES = ("xpars", "lang", "language", "locale", "theme", "ref", "redirect",
                "returnurl", "next", "url", "view", "q", "search", "country",
                "currency", "sid", "user", "username")


def _session_cookie_map(client):
    jar = {}
    try:
        hdr = client.session.headers.get("Cookie")
    except Exception:
        hdr = None
    if hdr:
        for part in hdr.split(";"):
            if "=" in part:
                k, val = part.strip().split("=", 1)
                jar[k.strip()] = val.strip()
    try:
        for c in client.session.cookies:
            jar[c.name] = c.value
    except Exception:
        pass
    return jar


def _header_probe_value(hname, probe):
    low = hname.lower()
    if low in ("referer", "origin", "x-forwarded-host"):
        return "https://xpars.example/" + probe
    if "ip" in low or "forwarded-for" in low:
        return "127.0.0.1, " + probe
    return probe


def scan_headers(client, url, payloads_list=None, evade=False, cookie_probe=True,
                 recall=False):
    findings = []
    for hname in REFLECT_HEADERS:
        mk = payloads.marker()

        def send(p, _h=hname):
            try:
                return client.get(url, headers={_h: _header_probe_value(_h, p)})
            except Exception:
                return None

        f = _build_finding(_probe_reflection(send, mk, recall, allow_shape=False),
                           "HEADER", url, hname, mk,
                           payloads_list, send, client, evade, recall)
        if f is not None:
            findings.append(f)
    if cookie_probe:
        session_cookies = _session_cookie_map(client)
        for cname in COOKIE_NAMES:
            mk = payloads.marker()

            def csend(p, _c=cname):
                merged = dict(session_cookies)
                merged[_c] = p
                hdr = "; ".join("%s=%s" % (k, v) for k, v in merged.items())
                try:
                    return client.get(url, headers={"Cookie": hdr}, cookies=merged)
                except Exception:
                    return None

            f = _build_finding(_probe_reflection(csend, mk, recall, allow_shape=False),
                               "COOKIE", url,
                               "Cookie:" + cname, mk, payloads_list, csend, client,
                               evade, recall)
            if f is not None:
                findings.append(f)
    return findings


def scan_json_template(client, action, template, payloads_list=None, evade=False,
                       recall=False):
    from . import jsontpl
    findings = []
    for path in jsontpl.leaves(template):
        mk = payloads.marker()

        def send(p, _pp=path):
            try:
                return client.post_json(action, jsontpl.set_at(template, _pp, p))
            except Exception:
                return None

        pname = ".".join(str(k) for k in path) or "(root)"
        f = _build_finding(_probe_reflection(send, mk, recall), "POST-JSON", action, pname,
                           mk, payloads_list, send, client, evade, recall)
        if f is not None:
            f["json_template"] = template
            f["json_path"] = list(path)
            findings.append(f)
    return findings, []


def scan_path(client, url, payloads_list=None, evade=False, recall=False):
    findings = []
    for idx, seg in params.path_segments(url):
        mk = payloads.marker()

        def send(p, _i=idx):
            try:
                return client.get(params.set_path_segment(url, _i, quote(p, safe="")))
            except Exception:
                return None

        f = _build_finding(_probe_reflection(send, mk, recall), "PATH", url,
                           "path[%d]:%s" % (idx, seg), mk, payloads_list, send,
                           client, evade, recall)
        if f is not None:
            f["path_index"] = idx
            findings.append(f)
    return findings


GRAPHQL_JSON_CONTEXTS = ("json_reflection", "encoded")


def scan_graphql(client, action, query, variables=None, payloads_list=None, evade=False,
                 recall=False):
    from . import jsontpl
    variables = variables if variables is not None else {}
    template = {"query": query, "variables": variables}
    leaves = [p for p in jsontpl.leaves(template) if p and p[0] == "variables"]
    if not leaves:
        leaves = [("query",)]
    findings = []
    for path in leaves:
        mk = payloads.marker()

        def send(p, _pp=path):
            try:
                return client.post_json(action, jsontpl.set_at(template, _pp, p))
            except Exception:
                return None

        pname = ".".join(str(k) for k in path)
        f = _build_finding(_probe_reflection(send, mk, recall), "GRAPHQL", action, pname,
                           mk, payloads_list, send, client, evade, recall)
        if f is not None:
            f["json_template"] = template
            f["json_path"] = list(path)
            if f["context"] in GRAPHQL_JSON_CONTEXTS:
                f["severity"] = "medium"
                f["how"] = "reflected-json"
            findings.append(f)
    return findings, []


CSTI_PROBES = (("{{1337*1337}}", "1787569"), ("${1331*1333}", "1774223"))


def scan_csti(client, url):
    findings = []
    for name in params.injectable(url):
        mk = payloads.marker()
        for expr, res in CSTI_PROBES:
            val = mk + expr
            try:
                resp = client.get(params.set_param(url, name, val))
            except Exception:
                continue
            if waf.blocked(resp):
                continue
            try:
                body = resp.text
            except Exception:
                continue
            if (mk + res) in body and (mk + expr) not in body:
                findings.append({
                    "url": url, "param": name, "method": "CSTI-GET",
                    "context": "template", "contexts": ["template"],
                    "char_map": "", "status": resp.status_code,
                    "payload": expr, "working_payloads": [],
                    "evidence": detect.evidence(body, mk + res),
                    "severity": "high", "how": "template-eval",
                    "verified": False,
                })
                break
    return findings


def _dom_pass(client, urls):
    out = []
    seen_pages = set()
    seen_js = set()
    for u in urls:
      try:
        parts = refine.safe_split(u)
        key = (parts.hostname, parts.path)
        if key in seen_pages:
            continue
        seen_pages.add(key)
        try:
            mbody = client.get(u).text
        except Exception:
            continue
        hits = detect.dom_findings(mbody)
        if not hits:
            hits = detect.dom_findings_combined(mbody)
        hits = hits + detect.dom_inline_findings(mbody)
        hits = hits + detect.dom_taint_findings(" ; ".join(detect.SCRIPT_RE.findall(mbody)))
        for src in detect.script_srcs(mbody)[:12]:
            jsurl = refine.safe_join(u, src)
            if not jsurl or refine.safe_split(jsurl).hostname != parts.hostname:
                continue
            if jsurl in seen_js:
                continue
            seen_js.add(jsurl)
            try:
                js = client.get(jsurl).text
            except Exception:
                continue
            for h in detect.dom_findings_js(js) + detect.dom_taint_findings(js):
                h = dict(h)
                h["script"] = jsurl
                hits.append(h)
        best = {}
        order = []
        for h in hits:
            key = (tuple(h.get("sources", [])), tuple(h.get("sinks", [])),
                   h.get("script"))
            how = h.get("how") or "static-sink-lead"
            prev = best.get(key)
            if prev is None:
                best[key] = h
                order.append(key)
            elif (prev.get("how") or "static-sink-lead") == "static-sink-lead" \
                    and how != "static-sink-lead":
                best[key] = h
        for key in order:
            h = dict(best[key])
            h["url"] = u
            h["verified"] = False
            h["severity"] = "info"
            h["how"] = h.get("how") or "static-sink-lead"
            out.append(h)
      except Exception:
          continue
    return out


def _host(url):
    return (refine.safe_split(url).hostname or "").lower()


_PATH_FUTILE = {}
_PATH_FUTILE_LOCK = threading.Lock()
_STOP = threading.Event()


def _origin(url):
    p = refine.safe_split(url)
    return "%s://%s" % (p.scheme, p.netloc)


def _path_scan_futile(client, url):
    origin = _origin(url)
    with _PATH_FUTILE_LOCK:
        if origin in _PATH_FUTILE:
            return _PATH_FUTILE[origin]
    mk = payloads.marker()
    try:
        r = client.get(origin + "/" + quote(detect.probe_value(mk), safe=""))
    except Exception:
        r = None
    futile = False
    if r is not None:
        try:
            body = r.text
        except Exception:
            body = ""
        if mk in body:
            surv = detect.char_survival(body, mk)
            futile = not any(surv.get(c) for c in "<>\"'")
    with _PATH_FUTILE_LOCK:
        _PATH_FUTILE[origin] = futile
    return futile


def spray_order(urls):
    buckets = {}
    order = []
    for u in urls:
        h = _host(u)
        if h not in buckets:
            buckets[h] = []
            order.append(h)
        buckets[h].append(u)
    out = []
    idx = 0
    remaining = True
    while remaining:
        remaining = False
        for h in order:
            b = buckets[h]
            if idx < len(b):
                out.append(b[idx])
                remaining = True
        idx += 1
    return out


def cap_per_host(urls, n):
    if not n or n <= 0:
        return list(urls)
    by_host = {}
    order = []
    for u in urls:
        h = _host(u)
        if h not in by_host:
            by_host[h] = []
            order.append(h)
        by_host[h].append(u)
    keep = set()
    for h in order:
        lst = by_host[h]
        withq = [u for u in lst if "?" in u]
        without = [u for u in lst if "?" not in u]
        keep.update((withq + without)[:n])
    return [u for u in urls if u in keep]


def dedup_findings(findings):
    out = []
    seen = {}
    for f in findings:
        key = (f.get("method"), f["url"], f["param"], f["context"])
        if key in seen:
            ex = seen[key]
            merged = list(ex.get("working_payloads", []))
            for p in f.get("working_payloads", []):
                if p not in merged:
                    merged.append(p)
            ex["working_payloads"] = merged[:20]
            continue
        seen[key] = f
        out.append(f)
    return out


def harvest_pass(client, urls, cap=40):
    agg = {"secrets": [], "endpoints": [],
           "candidates": {"lfi": [], "rce": [], "sqli": [], "xss": []}}
    seen = set()
    count = 0
    for u in urls:
        if count >= cap:
            break
        try:
            parts = refine.safe_split(u)
            key = (parts.hostname, parts.path)
        except Exception:
            continue
        if key in seen:
            continue
        seen.add(key)
        count += 1
        try:
            body = client.get(u).text
        except Exception:
            continue
        harvest.merge(agg, harvest.scan(body))
        for src in detect.script_srcs(body)[:8]:
            jsurl = refine.safe_join(u, src)
            if not jsurl:
                continue
            try:
                js = client.get(jsurl).text
            except Exception:
                continue
            harvest.merge(agg, harvest.scan(js))
    return agg


def _has_params(u):
    try:
        q = refine.safe_split(u).query
    except Exception:
        return False
    if not q:
        return False
    try:
        return bool(parse_qsl(q, keep_blank_values=True))
    except Exception:
        return False


def harvest_collect(client, urls, permitted=None, cap=40):
    agg = {"secrets": [], "endpoints": [],
           "candidates": {"lfi": [], "rce": [], "sqli": [], "xss": []}}
    inject = []
    inj_seen = set()
    seen = set()
    count = 0

    def consider(base, raw):
        ju = refine.safe_join(base, raw)
        if not ju:
            return
        parts = refine.safe_split(ju)
        if (parts.scheme or "").lower() not in ("http", "https"):
            return
        if permitted is not None and not permitted(ju):
            return
        if not _has_params(ju):
            return
        k = (parts.hostname, parts.path, parts.query)
        if k in inj_seen:
            return
        inj_seen.add(k)
        inject.append(ju)

    for u in urls:
        if count >= cap:
            break
        try:
            parts = refine.safe_split(u)
            key = (parts.hostname, parts.path)
        except Exception:
            continue
        if key in seen:
            continue
        seen.add(key)
        count += 1
        try:
            body = client.get(u).text
        except Exception:
            continue
        sc = harvest.scan(body)
        harvest.merge(agg, sc)
        for e in sc.get("endpoints", []):
            consider(u, e)
        for src in detect.script_srcs(body)[:8]:
            jsurl = refine.safe_join(u, src)
            if not jsurl:
                continue
            try:
                js = client.get(jsurl).text
            except Exception:
                continue
            sj = harvest.scan(js)
            harvest.merge(agg, sj)
            for e in sj.get("endpoints", []):
                consider(u, e)
    return agg, inject


def scan(client, urls, threads=8, payloads_list=None, blind=None, post_forms=None,
         crlf=False, stop_on_confirm=False, evade=False, header_scan=False,
         json_forms=None, path_scan=False, multipart=False, json_templates=None,
         csti=False, graphql=None, dom_urls=None, prefilter=True, on_update=None,
         on_progress=None, do_harvest=False, recall=False):
    result = {"findings": [], "dom": [], "blind_sent": [], "interrupted": False}
    _STOP.clear()
    confirmed = set()
    lock = threading.Lock()
    stats = {"get_targets": 0, "net_fail": 0, "http_error": 0, "waf_blocked": 0,
             "worker_error": 0}

    def run_get(u):
        if _STOP.is_set():
            return [], []
        if stop_on_confirm:
            with lock:
                if _host(u) in confirmed:
                    return [], []
        if prefilter:
            try:
                base = client.get(u)
            except Exception:
                base = None
            if base is None:
                with lock:
                    stats["net_fail"] += 1
                return [], []
            code = getattr(base, "status_code", 0)
            if waf.blocked(base):
                with lock:
                    stats["waf_blocked"] += 1
            elif code >= 400:
                with lock:
                    stats["http_error"] += 1
        finds, blind_sent = scan_url(client, u, payloads_list, blind, evade, recall)
        if crlf and not _STOP.is_set():
            finds = finds + crlf_mod.scan_crlf(client, u)
        if path_scan and not _STOP.is_set() and (recall or not _path_scan_futile(client, u)):
            finds = finds + scan_path(client, u, payloads_list, evade, recall)
        if header_scan and not _STOP.is_set():
            finds = finds + scan_headers(client, u, payloads_list, evade, recall=recall)
        if csti and not _STOP.is_set():
            finds = finds + scan_csti(client, u)
        if stop_on_confirm and finds:
            with lock:
                confirmed.add(_host(u))
        return finds, blind_sent

    jobs = []
    for u in urls:
        jobs.append(("GET", u))
    stats["get_targets"] = len(urls)
    for form in post_forms or []:
        jobs.append(("POST", form))
    for form in json_forms or []:
        jobs.append(("JSON", form))
    for form in json_templates or []:
        jobs.append(("JSONT", form))
    if graphql:
        jobs.append(("GQL", graphql))
    pool = cf.ThreadPoolExecutor(max_workers=max(1, threads))
    futures = {}
    try:
        for kind, item in jobs:
            if kind == "GET":
                futures[pool.submit(run_get, item)] = ("GET", item)
            elif kind == "JSONT":
                futures[pool.submit(scan_json_template, client, item["action"],
                                    item["template"], payloads_list, evade,
                                    recall)] = ("JSONT", item)
            elif kind == "GQL":
                futures[pool.submit(scan_graphql, client, item["url"], item["query"],
                                    item.get("variables"), payloads_list, evade,
                                    recall)] = ("GQL", item)
            elif kind == "JSON":
                futures[pool.submit(scan_form, client, item["action"],
                                    item["fields"], payloads_list, blind, evade,
                                    True, False, item.get("values"), recall)] = ("JSON", item)
            else:
                futures[pool.submit(scan_form, client, item["action"],
                                    item["fields"], payloads_list, blind, evade,
                                    False, multipart, item.get("values"), recall)] = ("POST", item)
        total = len(futures)
        done = 0
        for fut in cf.as_completed(futures):
            done += 1
            try:
                finds, blind_sent = fut.result()
            except Exception:
                finds, blind_sent = [], []
                with lock:
                    stats["worker_error"] += 1
            result["findings"].extend(finds)
            result["blind_sent"].extend(blind_sent)
            if on_progress is not None:
                try:
                    on_progress(done, total, len(result["findings"]))
                except Exception:
                    pass
            if finds and on_update is not None:
                try:
                    on_update(result)
                except Exception:
                    pass
    except KeyboardInterrupt:
        result["interrupted"] = True
        _STOP.set()
        try:
            sys.stderr.write("\n[durduruldu] o ana kadarki sonuclar yaziliyor\n")
            sys.stderr.flush()
        except Exception:
            pass
    finally:
        try:
            pool.shutdown(wait=False, cancel_futures=True)
        except TypeError:
            pool.shutdown(wait=False)
    if not result["interrupted"]:
        try:
            result["dom"] = _dom_pass(client, dom_urls if dom_urls is not None else list(urls))
        except Exception:
            result["dom"] = []
    if do_harvest and not result["interrupted"]:
        try:
            result["harvest"] = harvest_pass(
                client, dom_urls if dom_urls is not None else list(urls))
        except Exception:
            result["harvest"] = {}
    result["findings"] = dedup_findings(result["findings"])
    result["coverage"] = stats
    return result

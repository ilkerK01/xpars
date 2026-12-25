from __future__ import annotations

import html as htmllib
import json
import shlex
import sys
from urllib.parse import quote

from . import params, transport

SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def to_json(result, indent=2):
    return json.dumps(result, indent=indent, ensure_ascii=False)


def _q(s):
    return shlex.quote(str(s))


def poc(f):
    method = f.get("method", "GET")
    payload = f.get("payload") or ""
    url = f.get("url", "")
    name = f.get("param", "")
    if method == "GET":
        try:
            target = transport.target(url, name, payload, f.get("transport"), f.get("hpp"))
        except Exception:
            target = url
        return "curl -gsk " + _q(target)
    if method == "PATH":
        idx = f.get("path_index")
        try:
            target = params.set_path_segment(url, idx, quote(payload, safe=""))
        except Exception:
            target = url
        return "curl -gsk " + _q(target)
    if method == "STORED":
        smethod = f.get("source_method", "GET")
        surl = f.get("source_url", url)
        if smethod == "POST":
            inj = "curl -sk -X POST " + _q(surl) + " --data-urlencode " + _q(name + "=" + payload)
        else:
            try:
                ex = params.set_param(surl, name, payload)
            except Exception:
                ex = surl
            inj = "curl -gsk " + _q(ex)
        return inj + "  ; sonra ac: " + url
    if method == "POST":
        fields = f.get("form_fields") or [name]
        vals = f.get("form_values") or {}
        flag = " -F " if f.get("multipart") else " --data-urlencode "
        parts = []
        try:
            sent = transport.field(f.get("transport"), payload)
        except Exception:
            sent = payload
        for fld in fields:
            v = sent if fld == name else str(vals.get(fld, "1"))
            parts.append(flag.strip() + " " + _q(fld + "=" + v))
        if name not in fields:
            parts.append(flag.strip() + " " + _q(name + "=" + sent))
        return "curl -sk -X POST " + _q(url) + " " + " ".join(parts)
    if method == "POST-JSON":
        tpl = f.get("json_template")
        jp = f.get("json_path")
        if tpl is not None and jp is not None:
            from . import jsontpl
            obj = jsontpl.set_at(tpl, tuple(jp), payload)
        else:
            vals = f.get("form_values") or {}
            obj = {fld: vals.get(fld, "1") for fld in (f.get("form_fields") or [])}
            obj[name] = payload
        body = json.dumps(obj, ensure_ascii=False)
        return ("curl -sk -X POST " + _q(url) + " -H 'Content-Type: application/json' -d "
                + _q(body))
    if method == "GRAPHQL":
        tpl = f.get("json_template")
        jp = f.get("json_path")
        if tpl is not None and jp is not None:
            from . import jsontpl
            body = json.dumps(jsontpl.set_at(tpl, tuple(jp), payload), ensure_ascii=False)
        else:
            body = json.dumps({"query": "", "variables": {name: payload}}, ensure_ascii=False)
        return ("curl -sk -X POST " + _q(url) + " -H 'Content-Type: application/json' -d "
                + _q(body))
    if method == "CSTI-GET":
        try:
            target = params.set_param(url, name, payload)
        except Exception:
            target = url
        return "curl -gsk " + _q(target)
    if method == "HEADER":
        return "curl -sk " + _q(url) + " -H " + _q(name + ": " + payload)
    if method == "COOKIE":
        cname = name.split(":", 1)[1] if name.lower().startswith("cookie:") else (name or "xpars")
        return "curl -sk " + _q(url) + " -H " + _q("Cookie: " + cname + "=" + payload)
    if method == "CRLF":
        return "curl -gski " + _q(url) + "   (param " + name + ")"
    return "curl -gsk " + _q(url)


def poc_url(f):
    method = f.get("method", "GET")
    payload = f.get("payload") or ""
    url = f.get("url", "")
    name = f.get("param", "")
    if method in ("GET", "CSTI-GET"):
        try:
            return transport.target(url, name, payload, f.get("transport"), f.get("hpp"))
        except Exception:
            return None
    if method == "PATH":
        idx = f.get("path_index")
        try:
            return params.set_path_segment(url, idx, quote(payload, safe=""))
        except Exception:
            return None
    return None


def _sorted_findings(result):
    return sorted(result.get("findings", []),
                  key=lambda f: SEV_RANK.get(f.get("severity", "high"), 1))


_SKIP_MARK = ("takildi", "atlandi", "coktu")


def skipped_targets(result):
    out = []
    for f in result.get("findings") or []:
        vs = f.get("verify_skip")
        if vs and any(m in vs for m in _SKIP_MARK):
            out.append({"tur": "bulgu", "url": f.get("url"),
                        "param": f.get("param"), "neden": vs})
        elif f.get("probe_blocked"):
            out.append({"tur": "bulgu", "url": f.get("url"),
                        "param": f.get("param"),
                        "neden": "payload WAF'a takildi, dogrulanamadi"})
    for d in result.get("dom") or []:
        vs = d.get("verify_skip")
        if vs and any(m in vs for m in _SKIP_MARK):
            out.append({"tur": "dom", "url": d.get("url"),
                        "param": ", ".join(d.get("sources") or []), "neden": vs})
    conf = result.get("confirm") or {}
    for u in conf.get("stalled_pages") or []:
        out.append({"tur": "dom-sayfa", "url": u, "param": None,
                    "neden": "DOM izleme tarayicida takildi ya da sayfa acilamadi, "
                             "sayfa izlenemedi"})
    cov = result.get("coverage") or {}
    for h in cov.get("net_given_up_hosts") or []:
        out.append({"tur": "host", "url": h, "param": None,
                    "neden": "ag hatasi, hic taranamadi"})
    for p in cov.get("waf_blocked_params") or []:
        out.append({"tur": "param", "url": p.get("url") if isinstance(p, dict) else p,
                    "param": p.get("param") if isinstance(p, dict) else None,
                    "neden": "WAF kalici engeli, dogrulanamadi"})
    seen = set()
    uniq = []
    for it in out:
        key = (it["tur"], it.get("url"), it.get("param"), it["neden"])
        if key in seen:
            continue
        seen.add(key)
        uniq.append(it)
    return uniq


def skipped_text(items):
    lines = ["# xpars TARANAMAYAN hedefler",
             "# liste bos degilse her satir elle incelenir (sessiz atlama yok)", ""]
    for it in items:
        p = (" param=%s" % it["param"]) if it.get("param") else ""
        lines.append("[%s] %s%s -> %s"
                     % (it["tur"], it.get("url") or "", p, it["neden"]))
    return "\n".join(lines) + "\n"


def _tty():
    try:
        return bool(sys.stdout.isatty())
    except Exception:
        return False


def _tick():
    return "\033[92m✓\033[0m" if _tty() else "✓"


def render(result):
    lines = ["xpars sonuc", "=" * 48]
    wafs = result.get("wafs") or []
    for w in wafs:
        names = ", ".join("%s (%s)" % (x["waf"], x["signal"]) for x in w.get("detected", []))
        flag = " [BLOKLU]" if w.get("blocked") else ""
        lines.append("[waf] %s -> %s%s" % (w.get("host", ""), names or "yok", flag))
        csp = w.get("csp") or {}
        if csp.get("present"):
            note = "inline script engelli" if csp.get("blocks_inline") else "var (inline serbest)"
            lines.append("[csp] %s -> %s" % (w.get("host", ""), note))
    v = result.get("verify")
    if v is not None:
        if v.get("supported"):
            lines.append("[dogrulama] tarayici ile %d/%d bulgu calisirken dogrulandi"
                         % (v.get("verified", 0), v.get("candidates", 0)))
            if v.get("dom_candidates"):
                lines.append("[dogrulama-dom] %d/%d DOM adayi tarayicida tetiklendi"
                             % (v.get("dom_verified", 0), v.get("dom_candidates", 0)))
        else:
            lines.append("[dogrulama] Playwright kurulu degil (atlandi, %d aday)"
                         % v.get("candidates", 0))
    c = result.get("confirm")
    if c is not None:
        if c.get("supported"):
            lines.append("[kesinlik] tarayicida yurutulerek %d/%d bulgu + %d/%d DOM "
                         "adayi DOGRULANDI (FP'siz, marker-atfi)"
                         % (c.get("confirmed", 0), c.get("candidates", 0),
                            c.get("dom_confirmed", 0), c.get("dom_candidates", 0)))
        else:
            lines.append("[kesinlik] Playwright yok - dogrulama atlandi; asagidaki "
                         "bulgular DOGRULANMAMIS adaylardir")
    disc = result.get("discovered") or []
    disc_params = sum(len(d.get("params", [])) for d in disc)
    nconf = len([f for f in result.get("findings", []) if f.get("verified")
                 and not f.get("precondition")])
    ncond = len([f for f in result.get("findings", []) if f.get("verified")
                 and f.get("precondition")])
    ndconf = len([d for d in result.get("dom", []) if d.get("verified")
                  and not d.get("precondition")])
    ndcond = len([d for d in result.get("dom", []) if d.get("verified")
                  and d.get("precondition")])
    summary = "bulgu: %d  dom: %d  blind: %d  kesif: %d" % (
        len(result["findings"]), len(result["dom"]),
        len(result["blind_sent"]), disc_params)
    if c is not None:
        summary += "  | DOGRULANDI -> bulgu: %d  dom: %d" % (nconf, ndconf)
        if ncond:
            summary += "  kosullu bulgu: %d" % ncond
        if ndcond:
            summary += "  kosullu dom: %d" % ndcond
    lines.append(summary)
    for d in disc:
        lines.append("")
        lines.append("[KESIF-PARAM] %s (%s)" % (d.get("url", ""), d.get("method", "GET")))
        lines.append("  parametre: %s" % ", ".join(d.get("params", [])))
    allf = _sorted_findings(result)
    confirmed = [f for f in allf if f.get("verified") and not f.get("precondition")]
    conditional = [f for f in allf if f.get("verified") and f.get("precondition")]
    candidates = [f for f in allf if not f.get("verified")]
    ran_confirm = result.get("confirm") is not None

    def emit_finding(item):
        lines.append("")
        tag = "[XSS-KOSULLU]" if item.get("verified") and item.get("precondition") \
            else (_tick() + " [XSS-DOGRULANDI]") if item.get("verified") else "[XSS]"
        lines.append("%s %s %s" % (tag, item.get("method", "GET"), item["url"]))
        lines.append("  severity: %s  (%s)" % (item.get("severity", "high"),
                                               item.get("how", "")))
        if item.get("waf"):
            lines.append("  waf     : %s" % item["waf"])
        lines.append("  param   : %s" % item["param"])
        ctxs = item.get("contexts") or [item.get("context")]
        lines.append("  baglam  : %s" % ", ".join(c for c in ctxs if c))
        if item.get("char_map"):
            lines.append("  ham-kar : %s" % item["char_map"])
        if item.get("csp"):
            lines.append("  csp     : %s (execution icin --confirm ile teyit et)" % item["csp"])
        lines.append("  payload : %s" % (item.get("payload") or ""))
        working = item.get("working_payloads") or []
        if working:
            lines.append("  calisan : %d payload" % len(working))
            for p in working[:5]:
                lines.append("    %s" % p)
        if item.get("verified") and item.get("precondition"):
            lines.append("  onkosul : %s" % item["precondition"])
        lines.append("  kanit   : %s" % (item.get("evidence", "")[:120]))
        lines.append("  poc     : %s" % poc(item))
        pu = poc_url(item)
        if pu:
            lines.append("  ac      : %s" % pu)

    if confirmed:
        lines.append("")
        lines.append("== DOGRULANDI: %d bulgu (tarayicida yurutuldu, FP'siz) =="
                     % len(confirmed))
        for item in confirmed:
            emit_finding(item)
    if conditional:
        lines.append("")
        lines.append("== KOSULLU: %d bulgu (tarayicida yurutuldu, tek basina somurulemez) =="
                     % len(conditional))
        for item in conditional:
            emit_finding(item)
    if candidates:
        if confirmed or ran_confirm:
            lines.append("")
            note = "dogrulanamadi" if ran_confirm else "DOGRULANMADI -> --confirm ile teyit et"
            lines.append("== ADAY: %d bulgu (%s) ==" % (len(candidates), note))
        for item in candidates:
            emit_finding(item)

    dom = result.get("dom", [])
    dom_conf = [d for d in dom if d.get("verified") and not d.get("precondition")]
    dom_cond = [d for d in dom if d.get("verified") and d.get("precondition")]
    dom_lead = [d for d in dom if not d.get("verified")]
    if dom_cond:
        lines.append("")
        lines.append("== DOM KOSULLU: %d (tarayicida yurutuldu, tek basina somurulemez) =="
                     % len(dom_cond))
        for d in dom_cond:
            lines.append("")
            lines.append("[DOM-KOSULLU] %s" % d["url"])
            lines.append("  kaynak  : %s" % ", ".join(d.get("sources", [])))
            lines.append("  sink    : %s" % ", ".join(d.get("sinks", [])))
            if d.get("payload"):
                lines.append("  payload : %s" % d["payload"])
            if d.get("note"):
                lines.append("  kosul   : %s" % d["note"])
    if dom_conf:
        lines.append("")
        lines.append("== DOM DOGRULANDI: %d (tarayicida yurutuldu) ==" % len(dom_conf))
        for d in dom_conf:
            lines.append("")
            lines.append("%s [DOM-DOGRULANDI] %s" % (_tick(), d["url"]))
            lines.append("  kaynak  : %s" % ", ".join(d.get("sources", [])))
            lines.append("  sink    : %s" % ", ".join(d.get("sinks", [])))
            if d.get("verified_via"):
                lines.append("  kanal   : %s" % d["verified_via"])
            if d.get("script"):
                lines.append("  script  : %s" % d["script"])
            if d.get("payload"):
                lines.append("  payload : %s" % d["payload"])
            if d.get("poc"):
                lines.append("  poc     : %s" % d["poc"])
    if dom_lead:
        lines.append("")
        lines.append("== DOM IPUCU: %d (kod ici kaynak->sink, DOGRULANMADI, FP "
                     "olabilir; --confirm ile teyit et) ==" % len(dom_lead))
        for d in dom_lead:
            lines.append("")
            lines.append("[DOM-IPUCU] %s" % d["url"])
            if d.get("how"):
                lines.append("  tur     : %s" % d["how"])
            lines.append("  kaynak  : %s" % ", ".join(d.get("sources", [])))
            lines.append("  sink    : %s" % ", ".join(d.get("sinks", [])))
            if d.get("script"):
                lines.append("  script  : %s" % d["script"])
    for b in result["blind_sent"]:
        lines.append("")
        lines.append("[BLIND gonderildi] %s param=%s" % (b["url"], b["param"]))
    blind = result.get("blind")
    if blind:
        lines.append("")
        lines.append("[BLIND-OOB] callback: %s" % (blind.get("callback") or ""))
        lines.append("  enjeksiyon: %d nokta, geri-arama: %d, dogrulanan: %d"
                     % (len(blind.get("log", [])), len(blind.get("hits", [])),
                        len(blind.get("confirmed", []))))
        for c in blind.get("confirmed", []):
            lines.append("  [TETIKLENDI] %s %s param=%s (mk=%s)"
                         % (c.get("method", ""), c.get("url", ""),
                            c.get("param", ""), c.get("marker", "")))
    hv = result.get("harvest") or {}
    secrets = hv.get("secrets") or []
    cands = hv.get("candidates") or {}
    if secrets or any(cands.values()):
        lines.append("")
        lines.append("== HASAT: %d sir, aday uc LFI:%d RCE:%d SQLi:%d XSS:%d ==" % (
            len(secrets), len(cands.get("lfi", [])), len(cands.get("rce", [])),
            len(cands.get("sqli", [])), len(cands.get("xss", []))))
        for s in secrets[:30]:
            lines.append("  [SIR] %s: %s" % (s.get("type"), s.get("value")))
        for k in ("lfi", "rce", "sqli", "xss"):
            for u in (cands.get(k) or [])[:15]:
                lines.append("  [%s] %s" % (k.upper(), u))
    return "\n".join(lines)


_CSS = """
:root{--bg:#0f1115;--card:#171a21;--line:#262b36;--fg:#e6e8ec;--mut:#9aa3b2;
--crit:#ff4d6d;--high:#ff9f43;--med:#ffd166;--low:#4dabf7;--ok:#2ecc71}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;padding:24px}
h1{font-size:20px;margin:0 0 4px}
.sub{color:var(--mut);margin:0 0 20px}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;
padding:12px 16px;min-width:110px}
.card b{display:block;font-size:22px}
.card span{color:var(--mut);font-size:12px}
table{width:100%;border-collapse:collapse;background:var(--card);
border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);
vertical-align:top;font-size:13px}
th{color:var(--mut);font-weight:600;background:#12151b}
tr:last-child td{border-bottom:none}
code{background:#0b0d11;border:1px solid var(--line);border-radius:6px;
padding:1px 6px;font-family:ui-monospace,Consolas,monospace;word-break:break-all}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;
font-weight:700;color:#0b0d11}
.b-critical{background:var(--crit)}.b-high{background:var(--high)}
.b-medium{background:var(--med)}.b-low{background:var(--low)}
.ver{color:var(--ok);font-weight:700}
.muted{color:var(--mut)}
.sec{margin:24px 0 8px;font-size:15px}
.toolbar{display:flex;gap:10px;margin:0 0 16px}
.btn{background:var(--card);border:1px solid var(--line);color:var(--fg);
border-radius:8px;padding:8px 14px;font-size:13px;cursor:pointer}
.btn:hover{border-color:var(--low)}
.charts{display:flex;gap:16px;flex-wrap:wrap;margin:0 0 20px}
.chart-box{background:var(--card);border:1px solid var(--line);border-radius:10px;
padding:12px 16px;flex:1;min-width:260px;max-width:460px}
.chart-box h3{margin:0 0 8px;font-size:13px;color:var(--mut);font-weight:600}
.shot{display:block;max-width:100%;border:1px solid var(--line);border-radius:8px;margin:8px 0}
@media print{body{background:#fff;color:#000}.toolbar{display:none}
.card,.chart-box,table{break-inside:avoid}}
"""


def _esc(x):
    return htmllib.escape(str(x if x is not None else ""))


def _bars(items):
    items = [(str(k), int(v or 0)) for k, v in items]
    top = max([v for _, v in items] + [1])
    out = []
    for k, v in items:
        w = int(round(100.0 * v / top))
        out.append("<div style='display:flex;align-items:center;gap:8px;margin:4px 0'>"
                   "<span style='width:110px;font-size:12px'>%s</span>"
                   "<span style='flex:1;background:var(--line);border-radius:4px;height:12px'>"
                   "<span style='display:block;width:%d%%;height:12px;border-radius:4px;"
                   "background:var(--acc,#4a7)'></span></span>"
                   "<b style='width:28px;text-align:right;font-size:12px'>%d</b></div>"
                   % (_esc(k), w, v))
    return "".join(out)


def to_html(result, target="scan"):
    findings = _sorted_findings(result)
    skipped = skipped_targets(result)
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f.get("severity", "high")] = counts.get(f.get("severity", "high"), 0) + 1
    ctx_counts = {}
    for f in findings:
        for c in (f.get("contexts") or [f.get("context")]):
            if c:
                ctx_counts[c] = ctx_counts.get(c, 0) + 1
    chart_data = {
        "sev": [counts.get("critical", 0), counts.get("high", 0),
                counts.get("medium", 0), counts.get("low", 0)],
        "ctxLabels": list(ctx_counts.keys()),
        "ctxValues": list(ctx_counts.values()),
    }
    rows = []
    for f in findings:
        sev = f.get("severity", "high")
        ver = ('<span class="ver">&#10003;</span>' if f.get("verified")
               else '<span class="muted">hayir</span>')
        rows.append(
            "<tr><td><span class='badge b-%s'>%s</span></td><td>%s</td>"
            "<td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td>"
            "<td><code>%s</code></td><td><code>%s</code></td></tr>" % (
                sev, _esc(sev), _esc(f.get("method", "GET")), _esc(f.get("url")),
                _esc(f.get("param")), _esc(", ".join(f.get("contexts") or [f.get("context")])),
                _esc(f.get("how")), ver, _esc(f.get("payload")), _esc(poc(f))))
    waf_rows = []
    for w in result.get("wafs") or []:
        names = ", ".join("%s" % x["waf"] for x in w.get("detected", [])) or "yok"
        waf_rows.append("<tr><td><code>%s</code></td><td>%s</td><td>%s</td></tr>" % (
            _esc(w.get("host")), _esc(names), "bloklu" if w.get("blocked") else "hayir"))
    dom_rows = []
    doms = sorted(result.get("dom", []), key=lambda d: (not d.get("verified"),
                                                        d.get("url") or ""))
    for d in doms:
        dver = ('<span class="muted">kosullu</span>' if d.get("verified")
                and d.get("precondition")
                else '<span class="ver">&#10003;</span>' if d.get("verified")
                else '<span class="muted">hayir</span>')
        dom_rows.append("<tr><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td>"
                        "<td><code>%s</code></td><td><code>%s</code></td><td>%s</td></tr>" % (
                            dver, _esc(d.get("url")), _esc(", ".join(d.get("sources", []))),
                            _esc(", ".join(d.get("sinks", []))), _esc(d.get("payload")),
                            _esc(d.get("poc") if d.get("verified") else ""),
                            _esc(d.get("note") or "")))
    dom_ver = [d for d in result.get("dom", []) if d.get("verified")
               and not d.get("precondition")]
    dom_cond = [d for d in result.get("dom", []) if d.get("verified")
                and d.get("precondition")]
    disc_rows = []
    for d in result.get("discovered", []):
        disc_rows.append("<tr><td><code>%s</code></td><td>%s</td><td>%s</td></tr>" % (
            _esc(d.get("url")), _esc(d.get("method", "GET")),
            _esc(", ".join(d.get("params", [])))))

    parts = []
    parts.append("<!doctype html><html lang='tr'><head><meta charset='utf-8'>")
    parts.append("<meta name='viewport' content='width=device-width, initial-scale=1'>")
    parts.append("<title>xpars raporu</title><style>%s</style></head><body>" % _CSS)
    parts.append("<h1>xpars XSS raporu</h1>")
    parts.append("<p class='sub'>hedef: <code>%s</code></p>" % _esc(target))
    parts.append("<div class='cards'>")
    for key, label in (("critical", "kritik"), ("high", "yuksek"),
                       ("medium", "orta"), ("low", "dusuk")):
        parts.append("<div class='card'><b>%d</b><span>%s</span></div>"
                     % (counts.get(key, 0), label))
    parts.append("<div class='card'><b>%d</b><span>toplam bulgu</span></div>"
                 % len(findings))
    parts.append("<div class='card'><b>%d</b><span>dogrulanmis DOM XSS</span></div>"
                 % len(dom_ver))
    if dom_cond:
        parts.append("<div class='card'><b>%d</b><span>kosullu DOM (on kosul gerekir)</span>"
                     "</div>" % len(dom_cond))
    if skipped:
        parts.append("<div class='card' style='border-color:#c0392b'>"
                     "<b style='color:#c0392b'>%d</b><span>TARANAMAYAN</span></div>"
                     % len(skipped))
    parts.append("</div>")
    if skipped:
        srows = []
        for it in skipped:
            p = _esc(it["param"]) if it.get("param") else ""
            srows.append("<tr><td>%s</td><td><code>%s</code></td><td>%s</td>"
                         "<td>%s</td></tr>"
                         % (_esc(it["tur"]), _esc(it.get("url") or ""), p,
                            _esc(it["neden"])))
        parts.append("<div class='sec' style='color:#c0392b'>"
                     "Taranamayan / dogrulanamayan hedefler (elle incele)</div>")
        parts.append("<p class='sub'>Bu satirlar sessizce atlanmadi: tarayici takilmasi, "
                     "ag hatasi ya da WAF yuzunden otomatik dogrulanamadi. Her biri elle "
                     "kontrol edilmeli.</p>")
        parts.append("<table><tr><th>tur</th><th>url</th><th>param</th>"
                     "<th>neden</th></tr>" + "".join(srows) + "</table>")
    parts.append("<div class='toolbar'>"
                 "<button class='btn' onclick='window.print()'>PDF olarak kaydet</button>"
                 "</div>")
    if findings:
        sev_items = list(zip(("kritik", "yuksek", "orta", "dusuk"), chart_data["sev"]))
        ctx_items = list(zip(chart_data["ctxLabels"], chart_data["ctxValues"]))
        parts.append("<div class='charts'>"
                     "<div class='chart-box' id='sevChart'><h3>Severite dagilimi</h3>%s</div>"
                     "<div class='chart-box' id='ctxChart'><h3>Baglam dagilimi</h3>%s</div>"
                     "</div>" % (_bars(sev_items), _bars(ctx_items)))
    if findings:
        parts.append("<div class='sec'>Bulgular</div>")
        parts.append("<table><tr><th>severity</th><th>method</th><th>url</th>"
                     "<th>param</th><th>baglam</th><th>how</th><th>dogrulandi</th>"
                     "<th>payload</th><th>poc</th></tr>" + "".join(rows) + "</table>")
        shots = [f for f in findings if f.get("screenshot")]
        if shots:
            parts.append("<div class='sec'>Ekran goruntuleri (dogrulanan)</div>")
            for f in shots:
                parts.append("<div class='muted'>%s %s param=%s</div>" % (
                    _esc(f.get("method", "GET")), _esc(f.get("url")), _esc(f.get("param"))))
                parts.append("<img class='shot' src='%s' alt='screenshot'>"
                             % _esc(f.get("screenshot")))
    if waf_rows:
        parts.append("<div class='sec'>WAF / CDN</div>")
        parts.append("<table><tr><th>host</th><th>tespit</th><th>bloklu</th></tr>"
                     + "".join(waf_rows) + "</table>")
    if dom_rows:
        parts.append("<div class='sec'>DOM kaynak / sink</div>")
        parts.append("<table><tr><th>dogrulandi</th><th>url</th><th>kaynak</th><th>sink</th>"
                     "<th>payload</th><th>poc</th><th>not</th></tr>"
                     + "".join(dom_rows) + "</table>")
    if disc_rows:
        parts.append("<div class='sec'>Kesfedilen gizli parametreler</div>")
        parts.append("<table><tr><th>url</th><th>method</th><th>parametre</th></tr>"
                     + "".join(disc_rows) + "</table>")
    hv = result.get("harvest") or {}
    sec_rows = []
    for s in (hv.get("secrets") or [])[:100]:
        sec_rows.append("<tr><td>%s</td><td><code>%s</code></td></tr>"
                        % (_esc(s.get("type")), _esc(s.get("value"))))
    cand_rows = []
    for k in ("lfi", "rce", "sqli", "xss"):
        for u in ((hv.get("candidates") or {}).get(k) or [])[:50]:
            cand_rows.append("<tr><td>%s</td><td><code>%s</code></td></tr>"
                             % (k.upper(), _esc(u)))
    if sec_rows:
        parts.append("<div class='sec'>Sizan sirlar / anahtarlar</div>")
        parts.append("<table><tr><th>tur</th><th>deger</th></tr>"
                     + "".join(sec_rows) + "</table>")
    if cand_rows:
        parts.append("<div class='sec'>Aday uclar (LFI/RCE/SQLi/XSS)</div>")
        parts.append("<table><tr><th>sinif</th><th>url</th></tr>"
                     + "".join(cand_rows) + "</table>")
    parts.append("<script type='application/json' id='xpars-data'>%s</script>"
                 % json.dumps(chart_data))
    parts.append("</body></html>")
    return "".join(parts)

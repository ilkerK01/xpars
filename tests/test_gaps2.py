from __future__ import annotations

import html
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

import pytest

from xpars import confirm, http, payloads, report, scanner

NEEDS_PW = pytest.mark.skipif(not confirm.available(), reason="playwright yok")


def _page(body):
    return "<!doctype html><html><head><title>t</title></head><body>%s</body></html>" % body


def _ltgt(v):
    return v.replace("<", "&lt;").replace(">", "&gt;")


DOM = {
    "/dhash": "<div id=o></div><script>var h=new URLSearchParams(location.hash.slice(1));"
              "var v=h.get('html');if(v){document.getElementById('o').innerHTML=v;}</script>",
    "/dref": "<div id=o></div><script>if(document.referrer){document.getElementById('o')"
             ".innerHTML=decodeURIComponent(document.referrer);}</script>",
    "/dlate": "<div id=o></div><script>setTimeout(function(){var v=new URLSearchParams("
              "location.search).get('msg');if(v){document.getElementById('o').innerHTML=v;}},"
              "3000);</script>",
    "/dclick": "<button id=b>Ara</button><div id=o></div><script>document.getElementById('b')"
               ".onclick=function(){var v=new URLSearchParams(location.search).get('q');"
               "if(v){document.getElementById('o').innerHTML=v;}};</script>",
    "/dregex": "<div id=o></div><script>var m=location.search.match(/[?&]returnPath=([^&]*)/);"
               "if(m){document.getElementById('o').innerHTML=decodeURIComponent(m[1]);}</script>",
    "/dmany": "<script>var p=new URLSearchParams(location.search);function e(s){return s"
              ".replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');}"
              "['f1','f2','f3','f4','f5'].forEach(function(n){var v=p.get(n);if(v){var d="
              "document.createElement('div');d.innerHTML='<b>'+e(v)+'</b>';document.body"
              ".appendChild(d);}});var z=p.get('f6');if(z){var d2=document.createElement('div');"
              "d2.innerHTML=z;document.body.appendChild(d2);}</script>",
    "/dmsgsrc": "<div id=o></div><script>window.addEventListener('message',function(e){"
                "e.source.postMessage('ack','*');document.getElementById('o').innerHTML=e.data;"
                "});</script>",
    "/dmsgweak": "<div id=o></div><script>window.addEventListener('message',function(e){"
                 "if(e.origin.indexOf(location.hostname)>-1){document.getElementById('o')"
                 ".innerHTML=e.data;}});</script>",
    "/devaltry": "<script>try{eval(new URLSearchParams(location.search).get('cb'));}"
                 "catch(e){}</script>",
    "/dsafe": "<div id=o></div><script>var v=new URLSearchParams(location.search).get('q');"
              "if(v){document.getElementById('o').textContent=v;}</script>",
}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, code=200, ctype="text/html; charset=utf-8"):
        b = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urlsplit(self.path)
        p = u.path
        qs = parse_qs(u.query, keep_blank_values=True)
        q = qs.get("q", [""])[0]
        if p == "/srcdoc":
            return self._send(_page('<iframe srcdoc="%s"></iframe>' % html.escape(q, quote=True)))
        if p == "/scriptsrc":
            return self._send(_page('<p>x</p><script src="%s"></script>'
                                    % html.escape(q, quote=True)))
        if p == "/jscomment":
            return self._send(_page("<script>// arama: %s\nvar a=1;</script>" % _ltgt(q)))
        if p == "/jscomment_safe":
            v = _ltgt(q)
            for ch in ("\n", "\r", " ", " "):
                v = v.replace(ch, " ")
            return self._send(_page("<script>// arama: %s\nvar a=1;</script>" % v))
        if p == "/r403":
            return self._send(_page("<p>Erisim reddedildi: %s</p>" % q), code=403)
        if p == "/dbldecode":
            if "<" in q or ">" in q:
                return self._send(_page("<p>gecersiz</p>"))
            return self._send(_page("<p>%s</p>" % unquote(q)))
        if p == "/alertwaf":
            if "alert" in q.lower():
                return self._send("<h1>Request blocked</h1>", code=403)
            return self._send(_page('<form><input name="q" value="%s"></form>' % _ltgt(q)))
        if p == "/trunc30":
            return self._send(_page("<p>%s</p>" % q[:30]))
        if p == "/strict":
            if any(k != "q" for k in qs):
                return self._send(_page("<h1>bilinmeyen parametre</h1>"), code=400)
            return self._send(_page("<div id=o></div><script>var v=new URLSearchParams("
                                    "location.search).get('q');if(v){document."
                                    "getElementById('o').innerHTML=v;}</script>"))
        if p.startswith("/dpath/"):
            return self._send(_page("<div id=o></div><script>document.getElementById('o')"
                                    ".innerHTML=decodeURIComponent(location.pathname"
                                    ".split('/').pop());</script>"))
        if p in DOM:
            return self._send(_page(DOM[p]))
        return self._send(_page("ok"))


@pytest.fixture(scope="module")
def srv():
    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    s.daemon_threads = True
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % s.server_address[1]
    s.shutdown()


ATT = "https://gt-attacker.invalid"


def _gt_fires(url, referer_payload=None, wait=4500):
    from playwright.sync_api import sync_playwright
    msgs = []
    with sync_playwright() as pw:
        br = pw.chromium.launch(headless=True)
        ctx = br.new_context()
        page = ctx.new_page()
        page.on("dialog", lambda d: (msgs.append(d.message), d.dismiss()))
        try:
            if referer_payload is not None:
                att = ATT + "/?" + quote(referer_payload, safe="()=/:,;")
                body = ("<meta name=referrer content=unsafe-url><script>location.href=%r;"
                        "</script>" % url)
                page.route(ATT + "/**", lambda r: r.fulfill(status=200, body=body,
                                                            content_type="text/html"))
                page.goto(att)
            else:
                page.goto(url)
        except Exception:
            pass
        page.wait_for_timeout(wait)
        try:
            for b in page.query_selector_all("button"):
                b.click(timeout=1000)
        except Exception:
            pass
        page.wait_for_timeout(500)
        br.close()
    return msgs


def _scan(url):
    return scanner.scan(http.Client(timeout=5), [url], threads=2,
                        payloads_list=payloads.DEFAULT)


def test_contexts_detected(srv):
    exp = {"/srcdoc": "srcdoc", "/scriptsrc": "uri"}
    for path, ctx in exp.items():
        fs = [f for f in _scan(srv + path + "?q=1")["findings"] if f["param"] == "q"]
        assert fs and fs[0]["context"] == ctx, (path, fs and fs[0]["context"])
        assert fs[0]["confidence"] == "confirmed", path
    fs = [f for f in _scan(srv + "/scriptsrc?q=1")["findings"] if f["param"] == "q"]
    assert any(p.startswith("data:text/javascript") for p in fs[0]["working_payloads"])
    assert not any(p.startswith("javascript:") for p in fs[0]["working_payloads"])


def test_js_line_comment_needs_newline(srv):
    fs = [f for f in _scan(srv + "/jscomment?q=1")["findings"] if f["param"] == "q"]
    assert fs and fs[0]["working_payloads"]
    assert all(any(c in p for c in "\n\r  ") for p in fs[0]["working_payloads"])
    safe = [f for f in _scan(srv + "/jscomment_safe?q=1")["findings"] if f["param"] == "q"]
    assert not safe or not safe[0]["working_payloads"]
    assert not safe or safe[0]["confidence"] != "confirmed"


def test_natural_403_reflection_scanned(srv):
    fs = [f for f in _scan(srv + "/r403?q=1")["findings"] if f["param"] == "q"]
    assert fs and fs[0]["context"] == "html" and fs[0]["confidence"] == "confirmed"


def test_marker_regex_inside_percent_encoding():
    v = confirm._marker_variants(["%3Csvg%20onload%3Dalert(1)%3E"], "xqm1")
    assert v and "%3Dalert(/xqm1/.source)" in v[0]


@NEEDS_PW
def test_reflected_cases_verified_and_poc_fires_independently(srv):
    vuln = ["/srcdoc", "/scriptsrc", "/jscomment", "/r403", "/dbldecode", "/alertwaf",
            "/trunc30"]
    findings = []
    for path in vuln + ["/jscomment_safe"]:
        findings += [f for f in _scan(srv + path + "?q=1")["findings"] if f["param"] == "q"]
    confirm.run(findings, [])
    by = {urlsplit(f["url"]).path: f for f in findings}
    for path in vuln:
        f = by.get(path)
        assert f is not None and f.get("verified"), (path, f and f.get("context"))
    assert not (by.get("/jscomment_safe") or {}).get("verified")
    for path in ("/srcdoc", "/scriptsrc", "/jscomment", "/r403", "/dbldecode", "/trunc30"):
        f = by[path]
        u = report.poc_url(f)
        assert u, path
        assert _gt_fires(u, wait=1500), (path, u)
    assert "alert(" not in by["/alertwaf"]["verified_payload"]
    assert by["/alertwaf"]["severity"] in ("critical", "high")


@NEEDS_PW
def test_runtime_taint_new_sources_and_independent_gt(srv):
    urls = [srv + p for p in ("/dhash", "/dpath/home", "/dref", "/dlate", "/dclick",
                              "/dregex", "/dmany", "/dmsgsrc", "/dmsgweak", "/devaltry",
                              "/strict?q=1", "/dsafe")]
    res = scanner.scan(http.Client(timeout=5), [], threads=2, dom_urls=urls)
    dom = res["dom"]
    confirm.run([], dom, pages=res["dom_pages"])
    ver = {}
    for d in dom:
        if d.get("verified"):
            ver.setdefault(urlsplit(d["url"]).path, d)
    expect = ["/dhash", "/dpath/home", "/dref", "/dlate", "/dclick", "/dregex", "/dmany",
              "/dmsgsrc", "/dmsgweak", "/devaltry", "/strict"]
    missing = [p for p in expect if p not in ver]
    assert not missing, missing
    assert "/dsafe" not in ver
    assert ver["/dclick"].get("trigger") == "interaction"
    assert ver["/dmany"]["sources"] == ["query:f6"]
    for p in ("/dhash", "/dpath/home", "/dlate", "/dregex", "/dmany", "/devaltry", "/strict"):
        poc = ver[p]["poc"]
        assert poc and (poc != ver[p]["url"].split("#")[0] or "#" in poc), p
        assert _gt_fires(poc), (p, poc)
    assert _gt_fires(srv + "/dref", referer_payload="<img src=x onerror=alert(1)>")
    assert any(re.search(r"xpars-origin", ver[p].get("note", "")) for p in ("/dmsgweak",))

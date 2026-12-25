from __future__ import annotations

import html
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from xpars import confirm, crawl, detect, domtaint, http, payloads, report, scanner, state

NEEDS_PW = pytest.mark.skipif(not confirm.available(), reason="playwright yok")
COUNTS = {}


def _page(body):
    return "<!doctype html><html><head><title>t</title></head><body>%s</body></html>" % body


class GapHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, ctype="text/html; charset=utf-8", code=200):
        b = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urlsplit(self.path)
        p = u.path
        COUNTS[p] = COUNTS.get(p, 0) + 1
        qs = parse_qs(u.query, keep_blank_values=True)
        q = qs.get("q", [""])[0]
        host = self.headers.get("Host", "")
        if p == "/rejectlt":
            if "<" in q or ">" in q:
                return self._send(_page("<p>Gecersiz</p>"))
            return self._send(_page('<form><input name="q" value="%s"></form>' % q))
        if p == "/trunc":
            v = q.split("<")[0]
            return self._send(_page('<form><input name="q" value="%s"></form>' % v))
        if p == "/handler":
            return self._send(_page('<img src="/nx.png" onerror="track(\'%s\')">'
                                    '<script>function track(x){}</script>'
                                    % html.escape(q, quote=True)))
        if p == "/gtenc":
            return self._send(_page("<p>Sonuc: %s</p>" % q.replace(">", "&gt;")))
        if p == "/strip":
            v = q
            for ch in "<>\"'`":
                v = v.replace(ch, "")
            return self._send(_page('<form><input name="q" value="%s"></form>' % v))
        if p == "/hidden":
            v = q.replace("<", "&lt;").replace(">", "&gt;")
            return self._send(_page('<form><input type="hidden" name="h" value="%s">'
                                    '<input name="x" value="1"></form>' % v))
        if p == "/jsonr":
            return self._send(json.dumps({"q": q}), "application/json")
        if p == "/cdnpage":
            port = host.split(":")[-1]
            return self._send(_page('<div id=o></div><script src="http://localhost:%s/lib/app.js">'
                                    '</script>' % port))
        if p == "/lib/app.js":
            return self._send("var v=new URLSearchParams(location.search).get('returnTo');"
                              "if(v){document.getElementById('o').innerHTML=v;}",
                              "application/javascript")
        if p == "/late":
            return self._send(_page("<div id=o></div><script>setTimeout(function(){"
                                    "var v=new URLSearchParams(location.search).get('msg');"
                                    "if(v){document.getElementById('o').innerHTML=v;}},900);"
                                    "</script>"))
        if p == "/redir":
            return self._send(_page("<script>var r=new URLSearchParams(location.search)"
                                    ".get('next');if(r){location.href=r;}</script>"))
        if p == "/safedom":
            return self._send(_page("<div id=o></div><script>var v=new URLSearchParams("
                                    "location.search).get('q');if(v){document."
                                    "getElementById('o').textContent=v;}</script>"))
        if p == "/msgorigin":
            return self._send(_page("<div id=o></div><script>window.addEventListener("
                                    "'message',function(e){if(e.origin!==location.origin)"
                                    "return;document.getElementById('o').innerHTML=e.data;});"
                                    "</script>"))
        if p == "/fakeng":
            return self._send(_page(
                "<div id=o></div><script>window.angular={};"
                "var v=new URLSearchParams(location.search).get('term')||'';"
                "var out=v.replace(/\\{\\{([\\s\\S]*?)\\}\\}/g,function(m,e){"
                "try{return String(Function('with(window){return ('+e+')}')());}"
                "catch(x){return ''}});"
                "document.getElementById('o').textContent=out;</script>"))
        if p == "/many":
            return self._send(_page("<div>%s</div>" % q.replace("<", "")))
        if p == "/links":
            return self._send(_page(
                '<iframe src="/framed.cfm?a=1"></iframe><map><area href="/area.shtml?b=2"></map>'
                '<meta http-equiv="refresh" content="0; url=/refresh.pl?c=3">'
                '<a href="/app/#/search?term=x">r</a>'
                '<form action="/find"><input name="kw" value="hello">'
                '<input type="hidden" name="tok" value="abc"></form>'))
        return self._send(_page("ok"))


@pytest.fixture(scope="module")
def gsrv():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), GapHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % srv.server_address[1]
    srv.shutdown()


def _client():
    return http.Client(timeout=5)


def _scan(url):
    return scanner.scan(_client(), [url], threads=2, payloads_list=payloads.DEFAULT)


def test_split_probe_finds_attribute_when_lt_rejected(gsrv):
    fs = [f for f in _scan(gsrv + "/rejectlt?q=1")["findings"] if f["param"] == "q"]
    assert fs
    assert fs[0]["context"] == "attribute"
    assert fs[0]["confidence"] == "confirmed"


def test_split_probe_when_truncated_at_lt(gsrv):
    fs = [f for f in _scan(gsrv + "/trunc?q=1")["findings"] if f["param"] == "q"]
    assert fs and fs[0]["context"] == "attribute" and fs[0]["confidence"] == "confirmed"


def test_event_handler_entity_quote(gsrv):
    fs = [f for f in _scan(gsrv + "/handler?q=1")["findings"] if f["param"] == "q"]
    assert fs and fs[0]["context"] == "event_handler"
    assert fs[0]["confidence"] == "confirmed"
    wp = fs[0]["working_payloads"]
    assert "'-alert(1)-'" in wp
    assert not any("<" in p for p in wp)


def test_gt_encoded_uses_slash_terminated_tag(gsrv):
    fs = [f for f in _scan(gsrv + "/gtenc?q=1")["findings"] if f["param"] == "q"]
    assert fs
    assert all(not p.rstrip().endswith(">") or "&gt;" in p for p in fs[0]["working_payloads"])
    assert any(p.endswith("//") for p in fs[0]["working_payloads"])


def test_deleting_sanitizer_no_finding(gsrv):
    assert [f for f in _scan(gsrv + "/strip?q=1")["findings"] if f["param"] == "q"] == []


def test_char_kinds_nested_entity():
    mk = "xqaa11bbqx"
    seg = "&amp;#60;&gt;&#39;&quot;`();/{}=&amp;\\\\"
    body = "<p>" + mk + seg + detect.end_mark(mk) + "</p>"
    k = detect.char_kinds(body, mk)
    assert k["<"] == "entity" and k[">"] == "entity"
    assert k["("] == "raw"
    assert detect.char_survival(body, mk)["<"] is False


def test_breaks_survive_requires_raw_gt_for_closing_tag():
    cm = {c: False for c in detect.PROBE_TAIL}
    cm["<"] = True
    assert detect.breaks_survive("<svg onload=alert(1)>", cm) is False
    assert detect.breaks_survive("<svg onload=alert(1)//", cm) is True


def test_param_budget_caps_requests(gsrv):
    from xpars import adapt
    old = scanner.PARAM_BUDGET
    scanner.PARAM_BUDGET = 40
    adapt.reset()
    scanner._WAF_CUTS.clear()
    scanner._WAF_T.clear()
    scanner._SCOUT_POOLS.clear()
    try:
        COUNTS.clear()
        scanner.scan(_client(), [gsrv + "/many?q=1"], threads=1,
                     payloads_list=payloads.load_full())
        assert COUNTS.get("/many", 0) <= 40 + len(scanner.SPLIT_GROUPS) + 6 + scanner.STRIP_MAX + 1 \
            + scanner.REPAIR_MAX + scanner.TRANSPORT_MAX * 3 + len(scanner.SANITIZER_SET) + 2
    finally:
        scanner.PARAM_BUDGET = old


def test_param_budget_on_a_host_with_learned_blocks_adds_only_the_scout_lane(gsrv):
    from xpars import adapt
    old = scanner.PARAM_BUDGET
    scanner.PARAM_BUDGET = 40
    adapt.reset()
    scanner._WAF_CUTS.clear()
    scanner._WAF_T.clear()
    scanner._SCOUT_POOLS.clear()
    adapt.note("127.0.0.1", adapt.family("<svg onload=alert(1)>"), "block")
    try:
        assert adapt.hot("127.0.0.1")
        COUNTS.clear()
        scanner.scan(_client(), [gsrv + "/many?q=1"], threads=1,
                     payloads_list=payloads.load_full())
        assert COUNTS.get("/many", 0) <= 40 + len(scanner.SPLIT_GROUPS) + 6 + scanner.STRIP_MAX + 1 \
            + scanner.REPAIR_MAX + scanner.TRANSPORT_MAX * 3 + len(scanner.SANITIZER_SET) + 2 \
            + adapt.SCOUT_BUDGET
    finally:
        scanner.PARAM_BUDGET = old
        adapt.reset()
        scanner._WAF_CUTS.clear()
        scanner._WAF_T.clear()
        scanner._SCOUT_POOLS.clear()


def test_state_resume_skips_done_jobs(gsrv, tmp_path):
    sp = str(tmp_path / "st.jsonl")
    st = state.State(sp)
    r1 = scanner.scan(_client(), [gsrv + "/rejectlt?q=1"], threads=1,
                      payloads_list=payloads.DEFAULT, state=st)
    st.close()
    assert r1["findings"]
    st2 = state.State(sp, resume=True)
    assert len(st2.done) == 1 and st2.findings
    COUNTS.clear()
    r2 = scanner.scan(_client(), [gsrv + "/rejectlt?q=1"], threads=1,
                      payloads_list=payloads.DEFAULT, state=st2)
    st2.close()
    assert COUNTS.get("/rejectlt", 0) <= 1
    assert r2["findings"]


def test_crawl_links_routes_and_form_values(gsrv):
    class AllowAll:
        def permitted(self, u):
            return True

    routes = []
    out = crawl.discover(_client(), [gsrv + "/links"], AllowAll(), depth=0,
                         robots=False, routes_out=routes)
    joined = " ".join(out)
    assert "/framed.cfm?a=1" in joined
    assert "/area.shtml?b=2" in joined
    assert "/refresh.pl?c=3" in joined
    assert "kw=hello" in joined and "tok=abc" in joined
    assert any("#/search?term=x" in r for r in routes)


def test_mine_param_names():
    js = ("var a=new URLSearchParams(location.search).get('returnTo');"
          "x=getParameterByName('lang2');u='/p?ref_id='+v;")
    names = domtaint.mine_param_names(js + '<input name="email">')
    for n in ("returnTo", "lang2", "ref_id", "email"):
        assert n in names


def test_poc_cookie_post_json():
    c = report.poc({"method": "COOKIE", "url": "http://h/", "param": "Cookie:sess",
                    "payload": "<x>"})
    assert "Cookie: sess=<x>" in c
    p = report.poc({"method": "POST", "url": "http://h/f", "param": "q", "payload": "<x>",
                    "form_fields": ["q", "csrf"], "form_values": {"csrf": "t0k"}})
    assert "csrf=t0k" in p and "q=<x>" in p
    j = report.poc({"method": "POST-JSON", "url": "http://h/j", "param": "q",
                    "payload": "<x>", "form_fields": ["q", "page"],
                    "form_values": {"page": "2"}})
    assert '"page": "2"' in j and '"q": "<x>"' in j


def test_mark_verified_severity_rules():
    f = {}
    confirm.Engine._mark_verified(f, "p", "m", None, "auto", "GET")
    assert f["severity"] == "critical"
    f = {}
    confirm.Engine._mark_verified(f, "p", "m", None, "interaction", "GET")
    assert f["severity"] == "high" and f["trigger"] == "interaction"
    f = {}
    confirm.Engine._mark_verified(f, "p", "m", None, "auto", "HEADER")
    assert f["severity"] == "medium"
    f = {}
    confirm.Engine._mark_verified(f, "p", "m", None, "auto", "POST-JSON")
    assert f["severity"] == "high"


@NEEDS_PW
def test_hidden_input_verified_without_interaction(gsrv):
    r = _scan(gsrv + "/hidden?q=1")
    fs = [f for f in r["findings"] if f["param"] == "q"]
    assert fs
    confirm.run(fs)
    assert fs[0].get("verified") and fs[0].get("trigger") == "auto"


@NEEDS_PW
def test_json_response_not_browser_confirmed(gsrv):
    f = {"method": "POST-JSON", "url": gsrv + "/jsonr", "param": "q", "payload": "x",
         "context": "json_reflection", "contexts": ["json_reflection"],
         "working_payloads": ["</script><svg onload=alert(1)>"]}
    confirm.run([f])
    assert not f.get("verified")


@NEEDS_PW
def test_runtime_taint_pages(gsrv):
    pages = [{"url": gsrv + "/cdnpage", "params": []},
             {"url": gsrv + "/late", "params": []},
             {"url": gsrv + "/redir", "params": []},
             {"url": gsrv + "/safedom", "params": []},
             {"url": gsrv + "/msgorigin", "params": []},
             {"url": gsrv + "/fakeng", "params": ["term"]}]
    dom = []
    t0 = time.time()
    summ = confirm.run([], dom, pages=pages, dom_wait=1500)
    by = {}
    for d in dom:
        by.setdefault(urlsplit(d["url"]).path, []).append(d)
    assert any(d.get("verified") for d in by.get("/cdnpage", []))
    assert any(d.get("verified") for d in by.get("/late", []))
    assert any(d.get("verified") and d["payload"].startswith("javascript:")
               for d in by.get("/redir", []))
    assert not any(d.get("verified") for d in by.get("/safedom", []))
    assert not any(d.get("verified") for d in by.get("/msgorigin", []))
    assert any(d.get("verified") and d.get("sinks") == ["template-expression"]
               for d in by.get("/fakeng", []))
    assert summ["taint_pages"] == 6
    assert time.time() - t0 < 120

from __future__ import annotations

import os
import re
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from xpars import confirm, detect, http, payloads, scanner

NEEDS_PW = pytest.mark.skipif(not confirm.available(), reason="playwright yok")
TAIL = "<>'\"`();/{}=&\\"
HITS = {}


def _page(body):
    return "<!doctype html><html><head><title>t</title></head><body>%s</body></html>" % body


def _sanitize(v, allowed):
    out = []
    for m in re.finditer(r"<([a-zA-Z]+)((?:\s+[^<>]*)?)>", v):
        tag = m.group(1).lower()
        if tag not in allowed:
            continue
        attrs = []
        for a in re.finditer(r"([a-zA-Z:]+)\s*=\s*(\"[^\"]*\"|'[^']*'|[^\s\"'>]+)", m.group(2)):
            attrs.append('%s="%s"' % (a.group(1), a.group(2).strip("\"'")))
        out.append("<%s%s></%s>" % (tag, (" " + " ".join(attrs)) if attrs else "", tag))
    return out


_HASH = "var p=location.hash.substr(1);"
_SRCH = "var p=location.search.substr(1);"
DOM_PAGES = {
    "ahref": "<script>%svar a=document.createElement('a');a.href=p;a.textContent='git';"
             "document.body.appendChild(a);</script>" % _HASH,
    "winopen": "<script>%swindow.open(p);</script>" % _HASH,
    "assign": "<script>%sif(p)location.assign(p);</script>" % _SRCH,
    "srcalan": "<script>%svar s=document.createElement('script');"
               "s.src='https://cdn'+p+'/lib.js';document.body.appendChild(s);</script>" % _HASH,
    "srcyol": "<script>%svar s=document.createElement('script');"
              "s.src='/'+p;document.body.appendChild(s);</script>" % _HASH,
    "fetch": "<div id=o></div><script>%sfetch(p).then(function(r){return r.text();})"
             ".then(function(b){document.getElementById('o').innerHTML=b;});</script>" % _HASH,
    "base": "<script>%svar b=document.createElement('base');b.href=p;"
            "document.head.appendChild(b);var s=document.createElement('script');"
            "s.src='exploit.js';document.body.appendChild(s);</script>" % _HASH,
    "svga": "<script>%svar n='http://www.w3.org/2000/svg';"
            "var g=document.createElementNS(n,'svg');g.setAttribute('width',300);"
            "g.setAttribute('height',80);var a=document.createElementNS(n,'a');"
            "a.setAttributeNS('http://www.w3.org/1999/xlink','xlink:href',p);"
            "var t=document.createElementNS(n,'text');t.textContent='baglanti';"
            "t.setAttribute('x',10);t.setAttribute('y',30);a.appendChild(t);g.appendChild(a);"
            "document.body.appendChild(g);</script>" % _SRCH,
    "msgsekil": "<script>window.addEventListener('message',function(e){"
                "if(e.data&&e.data.action==='exec'){eval(e.data.code);}});</script>",
    "msgjson": "<script>window.addEventListener('message',function(e){var c;"
               "try{c=JSON.parse(e.data);}catch(x){return;}"
               "document.write('<scr'+'ipt src=\"'+c.adres+'\"></scr'+'ipt>');});</script>",
    "msgorigin": "<script>var izin=/https?:\\/\\/portal.example.gov/;"
                 "window.addEventListener('message',function(e){"
                 "if(e.origin.match(izin)){eval(e.data);}});</script>",
    "msgsiki": "<script>window.addEventListener('message',function(e){"
               "if(e.origin!=='https://portal.example.gov')return;eval(e.data);});</script>",
    "depo": "<div id=o></div><script>var v=localStorage.tercih;"
            "if(v){document.getElementById('o').innerHTML=v;}</script>",
    "cerez": "<div id=o></div><script>function oku(n){var p=document.cookie.split(/;\\s*/);"
             "for(var i=0;i<p.length;i++){if(p[i].indexOf(n+'=')===0)"
             "return p[i].substr(n.length+1);}return '';}"
             "var t=oku('tema');if(t){document.getElementById('o').innerHTML=t;}</script>",
    "depoguvenli": "<div id=o></div><script>document.getElementById('o').textContent="
                   "sessionStorage.getItem('ad')||'';</script>",
    "secici": "<div id=o></div><script>function eskiJq(s){var m=/^(?:[^<]*(<[\\w\\W]+>)[^>]*$"
              "|#([\\w\\-]*)$)/.exec(s);if(m&&m[1]){document.getElementById('o').innerHTML=m[1];"
              "return;}if(!m){throw new Error('Syntax error, unrecognized expression: '+s);}}"
              "if(location.hash){eskiJq(decodeURIComponent(location.hash));}</script>",
    "icbag": "<a href='/detay'><span>Detay</span></a><div id=o></div><script>"
             "document.addEventListener('click',function(e){e.preventDefault();"
             "document.getElementById('o').innerHTML=decodeURIComponent(location.hash.slice(1));"
             "});</script>",
    "butce": "<script>window.addEventListener('message',function(e){var d=e.data||{};"
             "function t(x){return String(x).replace(/[<>&\"']/g,'');}var o=document.body;"
             "switch(d.type){case 'a1':o.title=t(d.v1);break;case 'a2':o.lang=t(d.v2);break;"
             "case 'a3':o.id=t(d.v3);break;case 'a4':o.dir=t(d.v4);break;"
             "case 'a5':o.className=t(d.v5);break;case 'a6':o.title=t(d.v6);break;"
             "case 'a7':o.lang=t(d.v7);break;case 'a8':o.id=t(d.v8);break;}});"
             "setTimeout(\"var z='\"+decodeURIComponent(location.hash.slice(1))+\"'\",0);</script>",
    "yazma": "<script>window.addEventListener('message',function(e){var d=e.data||{};"
             "if(d.action==='deleteAccount'){fetch('/api/sil',{method:'POST'});}"
             "if(d.action==='sync'){fetch('/api/es',{method:'POST'});}"
             "if(d.action==='goster'){document.body.innerHTML=d.icerik;}});</script>",
    "gizle": "<script>%svar a=document.createElement('a');a.href='/giris?don='+p;"
             "a.textContent='giris';document.body.appendChild(a);"
             "var s=document.createElement('script');s.src='https://cdn'+p+'/lib.js';"
             "document.body.appendChild(s);</script>" % _HASH,
    "apitaban": "<div id=o></div><script>%sfetch(p+'/api/v1').then(function(r){return r.text();})"
                ".then(function(b){document.getElementById('o').innerHTML=b;});</script>" % _HASH,
    "urlnesne": "<div id=o></div><script>%sfetch(new URL(p,location.href))"
                ".then(function(r){return r.text();})"
                ".then(function(b){document.getElementById('o').innerHTML=b;});</script>" % _HASH,
    "depojson": "<div id=o></div><script>var a=JSON.parse(localStorage.getItem('ayar')||'{}');"
                "var v=localStorage.tema;if(v){document.getElementById('o').innerHTML=v;}</script>",
    "depoalan": "<div id=o></div><script>var a=JSON.parse(localStorage.getItem('profil')||'{}');"
                "if(a.ad){document.getElementById('o').innerHTML=a.ad;}</script>",
    "guvenli": "<script>%svar a=document.createElement('a');"
               "a.href='/ara?q='+encodeURIComponent(p);a.textContent='git';"
               "document.body.appendChild(a);</script>" % _HASH,
}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, code=200):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        v = parse_qs(self.rfile.read(n).decode("utf-8", "replace"),
                     keep_blank_values=True).get("q", [""])[0]
        path = urlsplit(self.path).path
        HITS[path] = HITS.get(path, 0) + 1
        if path == "/tagpost":
            if "<" not in v:
                self._send("Invalid input, no tags", 400)
                return
            self._send("".join(_sanitize(v, ("img", "svg"))))
        else:
            self._send(_page("sabit"))

    def do_GET(self):
        parts = urlsplit(self.path)
        v = parse_qs(parts.query, keep_blank_values=True).get("q", [""])[0]
        HITS[parts.path] = HITS.get(parts.path, 0) + 1
        if parts.path == "/tattr":
            self._send(_page("<textarea attribute='%s'></textarea>" % v))
        elif parts.path == "/iattr":
            self._send(_page("<iframe src='data:text/html, <h1>cerceve</h1>' attribute='%s'>"
                             "</iframe>" % v))
        elif parts.path == "/tbody":
            self._send(_page("<textarea>%s</textarea>" % v.replace("<", "&lt;")))
        elif parts.path in ("/tagimg", "/tagiframe", "/tagany"):
            allowed = {"/tagimg": ("img",), "/tagiframe": ("iframe",),
                       "/tagany": ("img", "svg", "div", "a", "iframe", "body")}[parts.path]
            if "<" not in v:
                self._send("Invalid input, no tags", 400)
                return
            self._send("".join(_sanitize(v, allowed)))
        elif parts.path == "/adyansi":
            import html as _h
            rows = "".join("<input type=hidden name='%s' value='%s'>" % (k, _h.escape(x[0], True))
                           for k, x in parse_qs(parts.query, keep_blank_values=True).items())
            self._send(_page("<form>%s</form>" % rows))
        elif parts.path == "/adguvenli":
            import html as _h
            rows = "".join("<input type=hidden name='%s' value='%s'>"
                           % (_h.escape(k, True), _h.escape(x[0], True))
                           for k, x in parse_qs(parts.query, keep_blank_values=True).items())
            self._send(_page("<form>%s</form>" % rows))
        elif parts.path.startswith("/dom/"):
            self._send(_page(DOM_PAGES.get(parts.path[5:], "yok")))
        elif parts.path == "/sizinti":
            self._send(_page(
                "<a href='/disari' target='_blank'><span>dis baglanti</span></a>"
                "<a href='/ayni'><b>ic baglanti</b></a>"
                "<form action='/gonder'><button><i>yolla</i></button></form>"
                "<div onclick=\"window.open('/acilan')\">ac</div>"
                "<div id=o></div><script>document.getElementById('o').textContent="
                "decodeURIComponent(location.hash.slice(1));"
                "document.getElementById('o').innerHTML=location.hash.slice(1)"
                ".replace(/[<>&\"']/g,'');</script>"))
        elif parts.path in ("/disari", "/acilan", "/ayni", "/gonder"):
            self._send(_page("hedef"))
        elif parts.path in ("/hiz", "/hizhep"):
            if parts.path == "/hizhep" or HITS[parts.path] <= 2:
                data = b"yavas"
                self.send_response(429)
                self.send_header("Retry-After", "1")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            self._send(_page("tamam"))
        elif parts.path in ("/cift", "/tekcoz"):
            import html as _h
            from urllib.parse import unquote as _u
            safe = _h.escape(v, True)
            self._send(_page("<div>%s</div>" % (_u(safe) if parts.path == "/cift" else safe)))
        elif parts.path == "/hep400":
            self._send("Bad request", 400)
        elif parts.path == "/yok":
            self._send(_page("sabit"))
        else:
            self._send("yok", 404)


@pytest.fixture(scope="module")
def srv():
    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % s.server_address[1]
    s.shutdown()


def _scan(url):
    return scanner.scan(http.Client(timeout=5), [url], threads=2,
                        payloads_list=payloads.DEFAULT)


def _ctx(body):
    refs = detect.reflections(body % ("zqxmark" + TAIL), "zqxmark")
    return refs[0]["context"] if refs else None


def test_opening_tag_attribute_is_not_the_special_elements_body():
    assert _ctx("<textarea attribute='%s'></textarea>") == "attribute"
    assert _ctx("<title lang='%s'>x</title>") == "attribute"
    assert _ctx("<style media='%s'>a{}</style>") == "attribute"
    assert _ctx("<textarea>%s</textarea>") == "rcdata"
    assert _ctx("<textarea name='a>b'>%s</textarea>") == "rcdata"
    assert _ctx("<title>%s</title>") == "rcdata"


def test_markup_inside_an_earlier_quoted_attribute_does_not_hide_the_tag():
    assert _ctx("<iframe src='data:text/html, <h1>x</h1>' attribute='%s'></iframe>") \
        == "attribute"
    assert _ctx("<a title=\"x > y\" href=\"%s\">") == "attribute"
    assert _ctx("<p>a < b and c</p><div>%s</div>") == "html"
    assert _ctx("<script>if(a<b){x='q'}</script><div>%s</div>") == "html"
    assert _ctx("<p>it's a < test \" q</p><b>%s</b>") == "html"


def test_tag_only_inputs_are_found_with_tag_shaped_probes(srv):
    for path in ("/tagimg", "/tagiframe", "/tagany"):
        fs = [f for f in _scan(srv + path + "?q=1")["findings"] if f["param"] == "q"]
        assert fs and fs[0]["how"] == "tag-probe", path
        assert fs[0]["working_payloads"], path
    img = [f for f in _scan(srv + "/tagimg?q=1")["findings"]][0]
    assert all(p.startswith("<img") for p in img["working_payloads"])


def test_tag_probe_costs_one_request_on_plain_dead_params(srv):
    for path in ("/hep400", "/yok"):
        HITS[path] = 0
        res = _scan(srv + path + "?q=1")
        assert not [f for f in res["findings"] if f["param"] == "q"], path
    before = dict(HITS)
    old = scanner._tag_mode
    scanner._tag_mode = lambda *a, **k: None
    try:
        for path in ("/hep400", "/yok"):
            HITS[path] = 0
            _scan(srv + path + "?q=1")
            assert before[path] - HITS[path] == 1, (path, before[path], HITS[path])
    finally:
        scanner._tag_mode = old


def test_parameter_name_injection_found_only_where_names_are_unescaped(srv):
    from xpars import params, report
    fs = _scan(srv + "/adyansi?q=1")["findings"]
    assert fs and fs[0]["param"] == params.NAME_SLOT and fs[0]["confidence"] == "confirmed"
    assert "param-name" in fs[0]["how"]
    poc = report.poc_url(fs[0])
    assert poc and "q=1" in poc and poc.endswith("=1")
    assert not _scan(srv + "/adguvenli?q=1")["findings"]
    HITS["/yok"] = 0
    _scan(srv + "/yok?q=1")
    with_name = HITS["/yok"]
    scanner.NAME_SCAN = False
    try:
        HITS["/yok"] = 0
        _scan(srv + "/yok?q=1")
        assert with_name - HITS["/yok"] == 1
    finally:
        scanner.NAME_SCAN = True


def test_tag_landing_ignores_encoded_echo():
    p = "<img src=x onerror=alert(1)>"
    assert scanner._tag_landed('<img src="x" onerror="alert(1)"></img>', p)
    assert not scanner._tag_landed("&lt;img src=x onerror=alert(1)&gt;", p)
    assert not scanner._tag_landed("<img src=\"x\">", p)


@NEEDS_PW
def test_new_contexts_and_tag_inputs_fire_in_the_browser(srv):
    findings = []
    for path in ("/tattr", "/iattr", "/tagimg", "/tagiframe", "/tagany", "/tbody", "/adyansi"):
        findings += _scan(srv + path + "?q=1")["findings"]
    confirm.run(findings, [])
    by = {urlsplit(f["url"]).path: f for f in findings}
    for path in ("/tattr", "/iattr", "/tagimg", "/tagiframe", "/tagany", "/adyansi"):
        assert by.get(path) and by[path].get("verified"), (path, by.get(path))
    assert not (by.get("/tbody") or {}).get("verified")


def test_children_listed_without_powershell():
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        assert p.pid in confirm._child_pids()
    finally:
        p.kill()


@NEEDS_PW
def test_waiting_call_is_visible_from_another_thread():
    pw = confirm.start_playwright()
    seen = []
    try:
        br = pw.chromium.launch(headless=True)
        page = br.new_page()
        page.set_content("<button id=b onclick='var t=Date.now();while(Date.now()-t<4000){}'>"
                         "x</button>")
        tm = threading.Timer(1.5, lambda: seen.extend(confirm.user_stacks()))
        tm.start()
        page.click("#b")
        tm.join()
        br.close()
    finally:
        pw.stop()
    assert seen and "test_waiting_call_is_visible_from_another_thread" in seen[0]
    assert "click" in seen[0]


@pytest.mark.skipif(os.name != "nt", reason="yalniz Windows")
def test_children_die_with_the_process_on_windows():
    code = ("import os,subprocess,sys,time\n"
            "from xpars import confirm\n"
            "assert confirm.bind_children()\n"
            "c=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)'])\n"
            "print(c.pid,flush=True)\n"
            "os._exit(75)\n")
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True,
                       cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    assert r.returncode == 75, r.stderr
    pid = int(r.stdout.strip())
    time.sleep(1.5)
    out = subprocess.run(["tasklist", "/FI", "PID eq %d" % pid], capture_output=True,
                         text=True).stdout
    assert str(pid) not in out


@NEEDS_PW
def test_whole_fragment_and_query_reach_url_sinks(srv):
    for k in ("/detay", "/api/sil", "/api/es"):
        HITS.pop(k, None)
    got = {}
    with confirm.Engine(timeout=8.0) as eng:
        for name in DOM_PAGES:
            sep = "?" if name in ("assign", "svga") else "#"
            url = "%s/dom/%s%s//example.org/yol" % (srv, name, sep)
            eng.begin(url)
            got[name] = [o for o in eng.taint_page(url) if o.get("verified")]
            eng.end()
    for name in DOM_PAGES:
        if name in ("guvenli", "msgsiki", "depoguvenli"):
            assert not got[name], got[name]
        else:
            assert got[name], name
    assert not any(HITS.get(k) for k in ("/detay", "/api/sil", "/api/es")), HITS
    assert any("setTimeout" in o["sinks"] for o in got["butce"]), got["butce"]
    assert "goster" in got["yazma"][0]["note"]
    assert got["depoalan"][0]["sources"] == ["localStorage:profil"]
    assert "mesaj bicimi" in got["msgsekil"][0]["note"] and "exec" in got["msgsekil"][0]["note"]
    assert "portal.example.gov" in got["msgorigin"][0]["note"]
    assert got["depo"][0]["precondition"] == "stored-source"
    assert got["depo"][0]["sources"] == ["localStorage:tercih"]
    assert got["cerez"][0]["sources"] == ["cerez:tema"]
    assert "xpars-origin.invalid" in got["srcalan"][0]["verified_payload"]
    assert "xpars-origin.invalid" in got["fetch"][0]["verified_payload"]
    assert got["winopen"][0]["verified_payload"].startswith("javascript:")


@NEEDS_PW
def test_clicks_never_follow_links_or_leave_windows_open(srv):
    for k in ("/disari", "/acilan", "/ayni", "/gonder"):
        HITS.pop(k, None)
    with confirm.Engine(timeout=8.0) as eng:
        url = srv + "/sizinti#deneme"
        eng.begin(url)
        eng.taint_page(url)
        eng._run(lambda p: p.goto(url, wait_until="domcontentloaded"))
        eng.end()
        assert eng.ctx.pages == []
    assert not any(HITS.get(k) for k in ("/disari", "/acilan", "/ayni", "/gonder")), HITS


def test_template_payloads_follow_custom_delimiters():
    from xpars import domtaint
    std = domtaint.csti_payloads("M")
    alt = domtaint.csti_payloads("M", wrap=("[[", "]]"))
    assert len(alt) == len(std) and all(x.startswith("[[") and x.endswith("]]") for x in alt)
    assert all(x.startswith("{{") for x in std)
    assert all("{{" not in x for x in domtaint.csti_payloads("M", bare=True))


def test_attacker_host_answers_only_the_marker_it_was_asked_for():
    from xpars import domtaint
    assert domtaint.attacker_js("https://xpars-origin.invalid/xqabc123defqx.js") == (
        "application/javascript", "alert(/xqabc123defqx/.source)")
    assert domtaint.attacker_js("https://cdn.xpars-origin.invalid/xqabc123defqx.js?/lib.js")
    assert domtaint.attacker_js("https://xpars-origin.invalid/xqabc123defqx.html", "fetch")[0] \
        == "text/html"
    assert domtaint.attacker_js("https://example.org/xqabc123defqx.js") is None
    assert domtaint.attacker_js("https://xpars-origin.invalid.evil.example/xqabc123defqx.js") is None
    assert domtaint.attacker_js("https://xpars-origin.invalid/xqabc123defqx.js", "document") is None


def test_rate_limit_is_waited_out_instead_of_read_as_a_block(srv):
    HITS.pop("/hiz", None)
    c = http.Client(timeout=5, retries=0, adapt=False)
    t0 = time.monotonic()
    r = c.get(srv + "/hiz")
    assert r.status_code == 200 and HITS["/hiz"] == 3
    assert time.monotonic() - t0 >= 1.9
    assert c.rate_waited >= 2.0


def test_permanent_rate_limit_stops_costing_time(srv):
    HITS.pop("/hizhep", None)
    c = http.Client(timeout=5, retries=0, adapt=False, rate_waits=(0.05, 0.05))
    c.get(srv + "/hizhep")
    c.get(srv + "/hizhep")
    n = HITS["/hizhep"]
    assert n == 6
    t0 = time.monotonic()
    assert c.get(srv + "/hizhep").status_code == 429
    assert HITS["/hizhep"] == n + 1 and time.monotonic() - t0 < 1.5


@NEEDS_PW
def test_double_decoded_payload_fires_in_the_browser(srv):
    hit = _scan(srv + "/cift?q=1")["findings"]
    safe = _scan(srv + "/tekcoz?q=1")["findings"]
    confirm.run(hit + safe, [])
    assert hit and hit[0].get("verified"), hit
    assert "%3C" in hit[0]["verified_payload"].upper() or "%253C" in hit[0]["verified_payload"]
    assert not any(f.get("verified") for f in safe)


def test_message_shapes_and_origins_are_read_from_the_handler():
    from xpars import domtaint
    src = ["function(e){switch(e.data.type){case 'render':el.innerHTML=e.data.markup;break;}}"]
    shapes = domtaint.mine_msg_shapes(src)
    assert any(sh.get("type") == "render" and sh.get("markup") == domtaint.MSG_SLOT
               for sh in shapes)
    assert domtaint.fill_shape(shapes[-1], "P")["markup"] == "P"
    assert domtaint.mine_msg_shapes([]) == []
    assert domtaint.mine_handler_hosts(
        "var r=/https?:\\/\\/www.example.org/; if(m.origin.match(r)){}") == ["www.example.org"]
    assert domtaint.mine_handler_hosts("var a='cdn.example.org'; document.write(a)") == []


def test_storage_and_cookie_names_come_from_the_page():
    from xpars import domtaint
    info = {"l": ["a"], "e": [], "c": ["oturum"], "cread": True,
            "text": "x=localStorage.tema; y=sessionStorage['sepet']; z=readCookie('dil');"
                    "localStorage.setItem('k', 1); localStorage.getItem('g'); oku('renk')"}
    keys = domtaint.store_keys(info)
    assert keys["l"] == ["a", "tema", "g"] and keys["e"] == ["sepet"]
    assert keys["c"][:2] == ["oturum", "dil"] and "renk" in keys["c"]
    info["cread"] = False
    assert domtaint.store_keys(info)["c"] == ["oturum", "dil"]
    assert domtaint.store_keys({"l": [], "e": [], "c": ["x"], "cread": False, "text": ""})["c"] == []


def test_tag_only_inputs_are_found_in_post_forms_too(srv):
    c = http.Client(timeout=5)
    found, _ = scanner.scan_form(c, srv + "/tagpost", ["q", "diger"],
                                 payloads_list=payloads.DEFAULT)
    assert [f["param"] for f in found] == ["q"] and found[0]["how"] == "tag-probe"
    assert found[0]["method"] == "POST"
    HITS.pop("/olupost", None)
    found, _ = scanner.scan_form(c, srv + "/olupost", ["q"], payloads_list=payloads.DEFAULT)
    assert not found
    n = HITS["/olupost"]
    saved = scanner._tag_mode
    scanner._tag_mode = lambda *a, **k: None
    try:
        HITS.pop("/olupost", None)
        scanner.scan_form(c, srv + "/olupost", ["q"], payloads_list=payloads.DEFAULT)
    finally:
        scanner._tag_mode = saved
    assert n - HITS["/olupost"] == 1


def test_selector_errors_get_markup_payloads_not_script_breakouts():
    from xpars import domtaint
    pl = domtaint.exploit_payloads(
        "pageerror", "Syntax error, unrecognized expression: #xtabch1z&q=1", "xtabch1z", "M")
    assert len(pl) == 2 and all(p.startswith("<") for p in pl)
    assert len(domtaint.exploit_payloads("pageerror", "xtabch1z is not defined",
                                         "xtabch1z", "M")) >= 5


def test_rate_limit_patience_returns_after_the_host_recovers(srv):
    c = http.Client(timeout=5, retries=0, adapt=False, rate_waits=(0.05,))
    for _ in range(2):
        c.get(srv + "/hizhep")
    assert c._rate_giveup["127.0.0.1"] == 2
    for _ in range(http.RATE_CALM):
        c.get(srv + "/yok")
    assert c._rate_giveup["127.0.0.1"] == 0


def test_markup_inside_comments_and_scripts_is_not_an_open_tag():
    assert _ctx("<!-- <a href=\"x --><div>%s</div>") == "html"
    assert _ctx("<style>a[href=\"x]{}</style><p>%s</p>") == "html"
    assert _ctx("<script>var t='<a href=\"';</script><p>%s</p>") == "html"
    assert _ctx("<a title=\"x > y\" data-v='%s'>") == "attribute"


def test_destructive_message_actions_are_never_sent():
    from xpars import domtaint
    shapes = domtaint.mine_msg_shapes(
        ["function(e){if(e.data.action==='deleteAccount'){x()} if(e.data.action==='show'){y()}"
         " switch(e.data.type){case 'logout':z();break;case 'render':w();}}"])
    vals = {v for sh in shapes for v in sh.values() if v != domtaint.MSG_SLOT}
    assert vals == {"show", "render"}


def test_attacker_host_answers_any_path_shape_and_never_reaches_dns():
    from xpars import domtaint
    for u in ("https://xpars-origin.invalid/xq0123456789qx.html/api/v1",
              "https://xpars-origin.invalid:8080/xq0123456789qx.js/lib.js",
              "https://cdn.xpars-origin.invalid/xq0123456789qx.js?/lib.js&v=2"):
        assert domtaint.attacker_js(u, "script")[1] == "alert(/xq0123456789qx/.source)", u
    assert domtaint.ATTACKER_ANY_RE.match("https://xpars-origin.invalid/baska")
    assert not domtaint.ATTACKER_ANY_RE.match("https://xpars-origin.invalid.example.org/x")


def test_json_valued_storage_keeps_its_shape():
    from xpars import domtaint
    tpl = domtaint.store_template('{"ad":"x","n":3,"ic":{"renk":"k"}}', [], {}, "l", "profil")
    assert domtaint.store_value(tpl, "C") == '{"ad": "C", "n": 3, "ic": {"renk": "C"}}'
    info = {"text": "var a=JSON.parse(localStorage.getItem('profil')||'{}'); a.ad"}
    tpl = domtaint.store_template(None, ["ad"], info, "l", "profil")
    assert domtaint.store_value(tpl, "C") == '{"ad": "C"}'
    assert domtaint.store_value(domtaint.store_template(None, ["ad"], info, "l", "tema"), "C") == "C"
    assert domtaint.parse_error("pageerror", "Unexpected token 'x', \"xt1\" is not valid JSON")
    assert not domtaint.parse_error("pageerror", "xt1 is not defined")

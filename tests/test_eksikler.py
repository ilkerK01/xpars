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

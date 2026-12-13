from __future__ import annotations

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from xpars import confirm, http, render, scanner, scope

NEEDS_PW = pytest.mark.skipif(not confirm.available(), reason="playwright yok")

POLL = (b"<html><body><div id=o></div><script>"
        b"setInterval(function(){fetch('/poll?'+Math.random())},100);"
        b"var q=new URLSearchParams(location.search).get('q');"
        b"if(q){document.getElementById('o').innerHTML=q}</script>"
        b"<a href='/p2?q=1'>x</a></body></html>")
HANG = (b"<html><body><script>setTimeout(function(){while(true){}},300);"
        b"</script></body></html>")


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.startswith("/poll"):
            b, ct = b"{}", "application/json"
        elif self.path.startswith("/hang"):
            b, ct = HANG, "text/html"
        elif self.path.startswith("/style.css"):
            b, ct = b"body{color:red}", "text/css"
        else:
            b, ct = POLL, "text/html"
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


@pytest.fixture(scope="module")
def srv():
    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % s.server_address[1]
    s.shutdown()


def _bounded(fn, limit):
    out = {}

    def work():
        out["v"] = fn()
    th = threading.Thread(target=work, daemon=True)
    th.start()
    th.join(limit)
    return out


@NEEDS_PW
def test_polling_page_with_rps_does_not_hang(srv):
    def go():
        with confirm.Engine(timeout=8, rps=2) as eng:
            return eng.taint_page(srv + "/p?q=1", ["q"])
    t0 = time.time()
    out = _bounded(go, 90)
    assert "v" in out, "rps ile surekli istek atan sayfada takildi"
    assert any(x.get("verified") for x in out["v"])
    assert time.time() - t0 < 60


@NEEDS_PW
def test_stalled_page_is_killed_and_scan_continues(srv):
    pages = [{"url": srv + "/hang?q=1", "params": ["q"]},
             {"url": srv + "/p?q=1", "params": ["q"]}]
    dom = []
    out = _bounded(lambda: confirm.run([], dom, rps=2, pages=pages, stall_limit=15), 200)
    assert "v" in out, "bekci donan sayfayi kesmedi"
    s = out["v"]
    assert s["browser_restarts"] >= 1 and s.get("taint_pages_stalled") == 1
    assert any(d.get("verified") and "/p?" in d["url"] for d in dom)


def test_dom_pass_skips_non_html(srv):
    pages = []
    scanner._dom_pass(http.Client(timeout=5), [srv + "/style.css?ver=1", srv + "/p?q=1"],
                      pages_out=pages)
    urls = [p["url"] for p in pages]
    assert srv + "/p?q=1" in urls
    assert not any("style.css" in u for u in urls)


@NEEDS_PW
def test_render_with_rps_does_not_hang(srv):
    sc = scope.Scope(allow=["127.0.0.1"])
    out = _bounded(lambda: render.render_crawl([srv + "/p?q=1"], sc, timeout=8, max_pages=3,
                                               rps=2), 120)
    assert "v" in out, "render rps ile takildi"

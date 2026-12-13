from __future__ import annotations

import json
import threading
import time
from http.server import ThreadingHTTPServer

import pytest

from xpars import confirm, memguard, render, scope

from test_stall import H, _bounded

NEEDS_PW = pytest.mark.skipif(not confirm.available(), reason="playwright yok")


@pytest.fixture(scope="module")
def srv():
    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % s.server_address[1]
    s.shutdown()


@NEEDS_PW
def test_run_recycles_browser_and_keeps_script_cache(srv):
    js0 = H.hits.get("/app.js", 0)
    paths = ["/c1", "/c2", "/c3", "/x1", "/x2", "/p"]
    pages = [{"url": srv + x + "?q=1", "params": ["q"]} for x in paths]
    dom, done = [], []
    out = _bounded(lambda: confirm.run([], dom, rps=4, pages=pages, taint_per_host=0,
                                       recycle=2, on_page=lambda u, l: done.append(u)), 300)
    assert "v" in out
    s = out["v"]
    assert s["browser_recycles"] == 2, s
    assert s["browser_restarts"] == 0
    assert len(done) == len(pages)
    assert H.hits.get("/app.js", 0) - js0 == 1, "yenilemede script onbellegi kayboldu"
    assert any(d.get("verified") and "/p?" in d["url"] for d in dom)


@NEEDS_PW
def test_run_without_recycle_keeps_one_browser(srv):
    pages = [{"url": srv + "/y%d?q=1" % i, "params": ["q"]} for i in range(3)]
    out = _bounded(lambda: confirm.run([], [], rps=4, pages=pages, taint_per_host=0,
                                       recycle=0), 300)
    assert "v" in out and out["v"]["browser_recycles"] == 0


@NEEDS_PW
def test_render_recycles_browser_and_keeps_results(srv, tmp_path):
    js0 = H.hits.get("/app.js", 0)
    j = tmp_path / "r.jsonl"
    sc = scope.Scope(allow=["127.0.0.1"])
    eps = render.render_crawl([srv + "/c1"], sc, timeout=8, max_pages=3, per_host=3,
                              journal=str(j), recycle=1)
    assert any("/c3" in u for u in eps)
    recs = [json.loads(x) for x in j.read_text(encoding="utf-8").splitlines() if x.strip()]
    assert sum(1 for r in recs if r["t"] == "d") == 3, recs
    assert H.hits.get("/app.js", 0) - js0 == 1, "render yenilemesinde onbellek kayboldu"


def _kill_tagged_browsers():
    import psutil
    tags = set()
    for p in psutil.process_iter(["cmdline"]):
        for a in p.info.get("cmdline") or []:
            if a.startswith("--xpars-tag="):
                tags.add(a.split("=", 1)[1])
    for t in tags:
        confirm._kill_tagged(t)
    time.sleep(1.0)
    return tags


def _kill_renderers(tag):
    import psutil
    n = 0
    for p in psutil.process_iter(["cmdline"]):
        cl = p.info.get("cmdline") or []
        if "--xpars-tag=" + tag in cl and not any(a.startswith("--type=") for a in cl):
            for c in p.children(recursive=True):
                try:
                    if "--type=renderer" in c.cmdline():
                        c.kill()
                        n += 1
                except Exception:
                    pass
    assert n, "renderer bulunamadi"
    return n


@NEEDS_PW
def test_run_browser_crash_leaves_page_unfinished_then_retries(srv, monkeypatch):
    orig = confirm.Engine.taint_page
    hit = []

    def taint(self, url, *a, **kw):
        if "/boom" in url and not hit:
            hit.append(url)
            confirm._kill_tagged(self._tag)
            time.sleep(1.0)
        return orig(self, url, *a, **kw)
    monkeypatch.setattr(confirm.Engine, "taint_page", taint)
    pages = [{"url": srv + "/boom?q=1", "params": ["q"]},
             {"url": srv + "/p?q=1", "params": ["q"]}]
    dom, done, started = [], [], []
    out = _bounded(lambda: confirm.run([], dom, rps=4, pages=pages, taint_per_host=0,
                                       on_page=lambda u, l: done.append((u, len(l))),
                                       on_page_start=started.append,
                                       on_retry_start=started.append), 300)
    assert "v" in out
    s = out["v"]
    assert hit
    assert s.get("browser_crashes") == 1, s
    assert s.get("aborted") is None
    assert [u for u, _ in done].count(srv + "/boom?q=1") == 1, done
    assert started.count(srv + "/boom?q=1") == 2, started
    assert any(d.get("verified") and "/boom" in d["url"] for d in dom), dom


@NEEDS_PW
def test_run_tab_crash_with_swallowed_error_is_not_recorded_done(srv, monkeypatch):
    orig = confirm.Engine.taint_page
    hit = []

    def taint(self, url, *a, **kw):
        if "/boom" in url and not hit:
            hit.append(url)
            pg = self._new_page()
            pg.goto(url)
            _kill_renderers(self._tag)
            time.sleep(1.0)
            try:
                pg.evaluate("1")
            except Exception:
                pass
            return []
        return orig(self, url, *a, **kw)
    monkeypatch.setattr(confirm.Engine, "taint_page", taint)
    pages = [{"url": srv + "/boom?q=1", "params": ["q"]}]
    dom, done = [], []
    out = _bounded(lambda: confirm.run([], dom, rps=4, pages=pages, taint_per_host=0,
                                       on_page=lambda u, l: done.append((u, len(l)))), 300)
    assert "v" in out
    s = out["v"]
    assert s.get("browser_crashes") == 1, s
    assert done and done[0][1] >= 1, "coken sekme bos sonucla bitti yazildi"


@NEEDS_PW
def test_render_browser_crash_requeues_page(srv, tmp_path, monkeypatch):
    orig = render._links
    hit = []

    def links(page):
        if page.url.endswith("/q2") and not hit:
            hit.append(_kill_tagged_browsers())
        return orig(page)
    monkeypatch.setattr(render, "_links", links)
    j = tmp_path / "r.jsonl"
    exits = []
    sc = scope.Scope(allow=["127.0.0.1"])
    out = _bounded(lambda: render.render_crawl([srv + "/q1"], sc, timeout=8, max_pages=4,
                                               per_host=4, journal=str(j),
                                               stall_exit=exits.append), 300)
    assert "v" in out and hit and hit[0]
    recs = [json.loads(x) for x in j.read_text(encoding="utf-8").splitlines() if x.strip()]
    q2 = [r["t"] for r in recs if r["u"].endswith("/q2")]
    assert q2 == ["s", "s", "d"], recs
    assert exits == []


def test_memguard_waits_until_memory_frees(monkeypatch):
    seq = iter([0.95, 0.93, 0.88, 0.80])
    monkeypatch.setattr(memguard, "usage", lambda: next(seq))
    monkeypatch.setattr(memguard, "LIMIT", 0.90)
    slept = []
    w = memguard.wait_room("t", sleep=slept.append)
    assert len(slept) == 3
    assert w >= 0


def test_memguard_off_or_below_limit_never_sleeps(monkeypatch):
    monkeypatch.setattr(memguard, "usage", lambda: 0.99)
    monkeypatch.setattr(memguard, "LIMIT", 0.0)
    assert memguard.wait_room("t", sleep=lambda s: pytest.fail("uyudu")) == 0.0
    monkeypatch.setattr(memguard, "usage", lambda: 0.5)
    monkeypatch.setattr(memguard, "LIMIT", 0.90)
    assert memguard.wait_room("t", sleep=lambda s: pytest.fail("uyudu")) == 0.0


def test_memguard_reads_real_usage():
    u = memguard.usage()
    assert u is not None and 0.0 < u < 1.0, u


@NEEDS_PW
def test_run_waits_for_memory_before_opening_pages(srv, monkeypatch):
    seq = iter([0.97, 0.96])
    monkeypatch.setattr(memguard, "usage", lambda: next(seq, 0.30))
    monkeypatch.setattr(memguard, "LIMIT", 0.90)
    monkeypatch.setattr(memguard, "POLL", 0.2)
    pages = [{"url": srv + "/y9?q=1", "params": ["q"]}]
    out = _bounded(lambda: confirm.run([], [], rps=4, pages=pages, taint_per_host=0), 300)
    assert "v" in out and out["v"].get("memory_wait_s", 0) > 0, out


def test_box_start_error_aborts_but_setup_error_propagates(monkeypatch):
    def bad(self):
        raise RuntimeError("Target closed: out of memory")
    monkeypatch.setattr(confirm.Engine, "__enter__", bad)
    with pytest.raises(RuntimeError) as ei:
        confirm._EngineBox({}).get()
    assert "tarayici acilamadi" in str(ei.value)

    def missing(self):
        raise Exception("Executable doesn't exist at C:/x/chrome.exe\nplaywright install")
    monkeypatch.setattr(confirm.Engine, "__enter__", missing)
    with pytest.raises(confirm.SetupError):
        confirm._EngineBox({}).get()


def test_run_start_error_is_aborted_not_silent(monkeypatch):
    def bad(self):
        raise RuntimeError("spawn failed")
    monkeypatch.setattr(confirm.Engine, "__enter__", bad)
    s = confirm.run([], [], pages=[{"url": "http://127.0.0.1:9/x?q=1", "params": ["q"]}],
                    taint_per_host=0)
    assert "tarayici acilamadi" in (s.get("aborted") or ""), s


def test_render_start_error_exits_75_unless_setup_error(monkeypatch, tmp_path):
    sc = scope.Scope(allow=["127.0.0.1"])
    exits = []

    def bad():
        raise RuntimeError("spawn failed")
    monkeypatch.setattr(confirm, "start_playwright", bad)
    render.render_crawl(["http://127.0.0.1:9/q1"], sc, journal=str(tmp_path / "j"),
                        stall_exit=exits.append)
    assert exits == ["render-acilis-hata"]
    exits.clear()

    def missing():
        raise Exception("Executable doesn't exist; run playwright install")
    monkeypatch.setattr(confirm, "start_playwright", missing)
    render.render_crawl(["http://127.0.0.1:9/q1"], sc, journal=str(tmp_path / "j2"),
                        stall_exit=exits.append)
    assert exits == []


@NEEDS_PW
def test_render_blocks_images_and_fonts(tmp_path):
    from http.server import BaseHTTPRequestHandler

    class P(BaseHTTPRequestHandler):
        hits = {}

        def log_message(self, *a):
            pass

        def do_GET(self):
            k = self.path.split("?")[0]
            type(self).hits[k] = type(self).hits.get(k, 0) + 1
            if k == "/":
                b, ct = (b"<html><head><style>@font-face{font-family:f;src:url(/f.woff2)}"
                         b"body{font-family:f}</style></head><body>x<img src='/i.png'>"
                         b"<video src='/v.mp4' autoplay></video><a href='/n'>n</a>"
                         b"<script src='/s.js'></script></body></html>"), "text/html"
            elif k == "/s.js":
                b, ct = b"window.s=1;", "application/javascript"
            else:
                b, ct = b"x", "application/octet-stream"
            self.send_response(200)
            self.send_header("Content-Type", ct)
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)

    s = ThreadingHTTPServer(("127.0.0.1", 0), P)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        base = "http://127.0.0.1:%d" % s.server_address[1]
        sc = scope.Scope(allow=["127.0.0.1"])
        eps = render.render_crawl([base + "/"], sc, timeout=8, max_pages=1, per_host=1)
    finally:
        s.shutdown()
    assert any(u.endswith("/n") for u in eps), eps
    assert P.hits.get("/s.js") == 1
    assert not P.hits.get("/i.png") and not P.hits.get("/v.mp4") and not P.hits.get("/f.woff2"), \
        P.hits

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from http.server import ThreadingHTTPServer

import pytest

from xpars import confirm, render, scope

from test_stall import H, _bounded, _run

NEEDS_PW = pytest.mark.skipif(not confirm.available(), reason="playwright yok")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture(scope="module")
def srv():
    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % s.server_address[1]
    s.shutdown()


def _kill(pid):
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True)
    else:
        import signal
        os.kill(pid, signal.SIGKILL)
    time.sleep(1.0)


@NEEDS_PW
def test_engine_sees_lost_driver_and_closes_without_hang():
    def go():
        r = {}
        eng = confirm.Engine(timeout=5).__enter__()
        p = eng._new_page()
        p.goto("about:blank")
        p.close()
        r["before"] = (eng.alive(), eng.lost())
        _kill(confirm._driver_pid(eng._pw))
        try:
            eng._new_page()
            r["err"] = None
        except Exception as exc:
            r["err"] = exc
        r["after"] = (eng.alive(), eng.lost())
        t = time.monotonic()
        eng.__exit__(None, None, None)
        r["exit_s"] = time.monotonic() - t
        return r
    out = _bounded(go, 120)
    assert "v" in out, "surucu olunce kapatma asili kaldi"
    r = out["v"]
    assert r["before"] == (True, False)
    assert r["err"] is not None and confirm._lost_error(r["err"]), r["err"]
    assert r["after"] == (False, True)
    assert r["exit_s"] < 60


@NEEDS_PW
def test_run_stops_on_lost_driver_and_leaves_page_unfinished(srv, monkeypatch):
    orig = confirm.Engine.taint_page

    def boom(self, url, *a, **kw):
        if "/boom" in url:
            _kill(confirm._driver_pid(self._pw))
        return orig(self, url, *a, **kw)
    monkeypatch.setattr(confirm.Engine, "taint_page", boom)
    pages = [{"url": srv + "/p?q=1", "params": ["q"]},
             {"url": srv + "/boom?q=1", "params": ["q"]},
             {"url": srv + "/p3?q=1", "params": ["q"]}]
    for hard in (True, False):
        done, started, exits = [], [], []
        out = _bounded(lambda: confirm.run([], [], rps=2, pages=pages, stall_limit=30,
                                           on_page=lambda u, leads: done.append(u),
                                           on_page_start=started.append,
                                           stall_exit=exits.append, stall_hard=hard), 200)
        assert "v" in out, "surucu olunce run asili kaldi"
        s = out["v"]
        assert s.get("aborted") == confirm.DRIVER_LOST
        assert s.get("driver_lost") == 1
        assert done == [srv + "/p?q=1"], done
        assert started == [srv + "/p?q=1", srv + "/boom?q=1"], started
        if hard:
            assert exits and exits[0].startswith("surucu-koptu:") and "/boom" in exits[0], exits
        else:
            assert exits == [], "durum dosyasi yokken surec 75 ile oldurulmemeli"


@NEEDS_PW
def test_render_lost_driver_calls_stall_exit_and_keeps_page_open(srv, tmp_path, monkeypatch):
    orig = render._links
    pws = []
    start = confirm.start_playwright

    def started():
        pw = start()
        pws.append(pw)
        return pw

    def links(page):
        if page.url.endswith("/q2"):
            _kill(confirm._driver_pid(pws[-1]))
        return orig(page)
    monkeypatch.setattr(confirm, "start_playwright", started)
    monkeypatch.setattr(render, "_links", links)
    j = tmp_path / "r.jsonl"
    exits = []
    sc = scope.Scope(allow=["127.0.0.1"])
    out = _bounded(lambda: render.render_crawl([srv + "/q1"], sc, timeout=8, max_pages=4,
                                               per_host=4, journal=str(j),
                                               stall_exit=exits.append), 120)
    assert "v" in out, "render surucu olunce asili kaldi"
    assert exits and exits[0].startswith("render-surucu-koptu:"), exits
    recs = [json.loads(x) for x in j.read_text(encoding="utf-8").splitlines() if x.strip()]
    q2 = [r["t"] for r in recs if r["u"].endswith("/q2")]
    assert q2 == ["s"], recs
    assert any(r["t"] == "d" and r["u"].endswith("/q1") for r in recs)


@NEEDS_PW
def test_render_other_error_with_journal_calls_stall_exit(srv, tmp_path, monkeypatch):
    orig = render._jwrite

    def jw(path, rec):
        if rec.get("t") == "d":
            raise OSError("disk dolu")
        return orig(path, rec)
    monkeypatch.setattr(render, "_jwrite", jw)
    exits = []
    sc = scope.Scope(allow=["127.0.0.1"])
    out = _bounded(lambda: render.render_crawl([srv + "/q1"], sc, timeout=8, max_pages=3,
                                               per_host=3, journal=str(tmp_path / "r.jsonl"),
                                               stall_exit=exits.append), 120)
    assert "v" in out
    assert exits and exits[0].startswith("render-hata:"), exits
    exits.clear()
    out = _bounded(lambda: render.render_crawl([srv + "/q1"], sc, timeout=8, max_pages=3,
                                               per_host=3, stall_exit=exits.append), 120)
    assert "v" in out and exits == []


def test_engine_start_guard_calls_stall_exit_on_hang(monkeypatch):
    monkeypatch.setattr(confirm, "START_LIMIT", 1.0)

    def slow(self):
        time.sleep(2.5)
        return self
    monkeypatch.setattr(confirm.Engine, "__enter__", slow)
    exits = []
    box = confirm._EngineBox(dict(stall_exit=exits.append))
    box.get()
    assert exits == ["tarayici-acilis"], exits
    exits.clear()
    monkeypatch.setattr(confirm.Engine, "__enter__", lambda self: self)
    box2 = confirm._EngineBox(dict(stall_exit=exits.append))
    box2.get()
    time.sleep(1.5)
    assert exits == []


WRAP = """
import os, sys, subprocess, time
from xpars import confirm, cli
flag = sys.argv[1]
orig = confirm.Engine.taint_page
def boom(self, url, *a, **kw):
    if "/boom" in url and not os.path.exists(flag):
        open(flag, "w").close()
        pid = confirm._driver_pid(self._pw)
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True)
        else:
            import signal
            os.kill(pid, signal.SIGKILL)
        time.sleep(1.0)
    return orig(self, url, *a, **kw)
confirm.Engine.taint_page = boom
sys.exit(cli.main(sys.argv[2:]))
"""


@NEEDS_PW
def test_cli_exits_75_on_lost_driver_and_resume_traces_page(srv, tmp_path):
    lst = tmp_path / "u.txt"
    lst.write_text(srv + "/p?q=1\n" + srv + "/boom?q=1\n", encoding="utf-8")
    state = str(tmp_path / "st.jsonl")
    out = str(tmp_path / "o.json")
    flag = str(tmp_path / "olduruldu")
    args = ["--urls", str(lst), "--no-waf", "--timeout", "5", "--rps", "2",
            "--stall-limit", "30", "--state", state, "-o", out,
            "--run-dir", str(tmp_path / "runs")]
    base = [sys.executable, "-c", WRAP, flag]
    r1 = _run(base + args, ROOT, dict(os.environ))
    assert r1.returncode == 75, (r1.stdout[-600:], r1.stderr[-800:])
    assert os.path.exists(flag)
    recs = [json.loads(x) for x in open(state, encoding="utf-8") if x.strip()]
    assert not any(r.get("t") == "taint" and "/boom" in str(r.get("k")) for r in recs), \
        "kopan sayfa bitti diye kaydedildi"
    assert any(r.get("t") == "taint-start" and "/boom" in str(r.get("k")) for r in recs)
    r2 = subprocess.run(base + args + ["--resume"], cwd=ROOT, env=dict(os.environ),
                        capture_output=True, text=True, timeout=300, errors="replace")
    assert r2.returncode == 0, (r2.stdout[-600:], r2.stderr[-800:])
    res = json.load(open(out, encoding="utf-8"))
    assert any(d.get("verified") and "/boom" in d.get("url", "") for d in res.get("dom", [])), \
        res.get("dom")

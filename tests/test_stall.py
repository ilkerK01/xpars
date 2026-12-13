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


LS = (b"<html><body><div id=o></div><script>var v=localStorage.getItem('q');"
      b"if(v){document.getElementById('o').innerHTML=v}</script></body></html>")
LSHANG = (b"<html><body><div id=o></div><script>var v=localStorage.getItem('q');"
          b"if(v){setTimeout(function(){while(true){}},300)}"
          b"setTimeout(function(){document.getElementById('o').innerHTML=v},2000)"
          b"</script></body></html>")


class H(BaseHTTPRequestHandler):
    hits = {}

    def log_message(self, *a):
        pass

    def do_GET(self):
        k = self.path.split("?")[0]
        type(self).hits[k] = type(self).hits.get(k, 0) + 1
        if self.path.startswith("/lshang"):
            b, ct = LSHANG, "text/html"
        elif self.path.startswith("/ls"):
            b, ct = LS, "text/html"
        elif self.path.startswith("/poll"):
            b, ct = b"{}", "application/json"
        elif self.path.startswith("/hang"):
            b, ct = HANG, "text/html"
        elif self.path.startswith("/style.css"):
            b, ct = b"body{color:red}", "text/css"
        elif self.path.startswith("/api"):
            b, ct = b'{"a": "<b>x</b>"}', "text/html"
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
    scanner._dom_pass(http.Client(timeout=5), [srv + "/style.css?ver=1", srv + "/p?q=1",
                                               srv + "/api?id=1"], pages_out=pages)
    urls = [p["url"] for p in pages]
    assert srv + "/p?q=1" in urls
    assert not any("style.css" in u or "/api" in u for u in urls)


@NEEDS_PW
def test_render_with_rps_does_not_hang(srv):
    sc = scope.Scope(allow=["127.0.0.1"])
    out = _bounded(lambda: render.render_crawl([srv + "/p?q=1"], sc, timeout=8, max_pages=3,
                                               rps=2), 120)
    assert "v" in out, "render rps ile takildi"


def _run(cmd, cwd, env):
    import subprocess
    p = subprocess.Popen(cmd, cwd=cwd, env=env, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE, text=True, errors="replace")
    out, err = p.communicate(timeout=300)
    p.stdout, p.stderr = out, err
    return p


def _orphans(pid):
    import os
    import subprocess
    time.sleep(3)
    if os.name == "nt":
        ps = ("Get-CimInstance Win32_Process -Filter 'ParentProcessId=%d' | "
              "ForEach-Object { $_.Name }" % pid)
        out = subprocess.run(["powershell", "-NoProfile", "-Command", ps],
                             capture_output=True, text=True, timeout=60).stdout
        return [x for x in out.split() if x.strip()]
    found = []
    for d in os.listdir("/proc"):
        if d.isdigit():
            try:
                with open("/proc/%s/stat" % d) as fh:
                    if int(fh.read().rsplit(")", 1)[1].split()[1]) == pid:
                        found.append(d)
            except Exception:
                pass
    return found


@NEEDS_PW
def test_cli_exits_75_on_stall_and_resume_skips_stalled_page(srv, tmp_path):
    import json
    import os
    import subprocess
    import sys
    lst = tmp_path / "u.txt"
    lst.write_text(srv + "/hang?q=1\n" + srv + "/p?q=1\n", encoding="utf-8")
    state = str(tmp_path / "st.jsonl")
    out = str(tmp_path / "o.json")
    root = str(tmp_path / "runs")
    env = dict(os.environ)
    env.pop("XPARS_NO_RUNLOG", None)
    base = [sys.executable, "-m", "xpars", "--urls", str(lst), "--no-waf", "--timeout", "5",
            "--rps", "2", "--stall-limit", "12", "--state", state, "-o", out,
            "--run-dir", root]
    cwd = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    r1 = _run(base, cwd, env)
    assert r1.returncode == 75, r1.stderr[-800:]
    runs = sorted(os.listdir(root))
    meta = json.load(open(os.path.join(root, runs[0], "calisma.json"), encoding="utf-8"))
    assert meta["durum"] == "takildi-yeniden-baslatilacak"
    assert os.path.exists(os.path.join(root, runs[0], "takilma-yigini.txt"))
    assert _orphans(r1.pid) == [], "75 cikisinda cocuk surecler kaldi"
    r2 = subprocess.run(base + ["--resume"], cwd=cwd, env=env, capture_output=True,
                        text=True, timeout=300, errors="replace")
    assert r2.returncode == 0, r2.stderr[-800:]
    assert "onceki kosuda tarayici takildi" in r2.stdout
    res = json.load(open(out, encoding="utf-8"))
    assert any(d.get("verified") and "/p?" in d.get("url", "") for d in res.get("dom", []))


def test_resume_skips_started_but_unfinished_items(tmp_path):
    from xpars import state as state_mod
    p = str(tmp_path / "s.jsonl")
    st = state_mod.State(p)
    st.mark_taint_start("http://a/x")
    st.mark_taint_start("http://a/y")
    st.mark_taint("http://a/y", [])
    st.mark_confirm_start("k1")
    st.mark_dompass([{"url": "http://a/z"}], [{"url": "http://a/x", "params": []}])
    st.close()
    st2 = state_mod.State(p, resume=True)
    assert st2.stalled == ["http://a/x", "k1"]
    assert st2.tainted["http://a/x"] == [] and st2.confirmed["k1"]["verified"] is False
    assert st2.dompass[0][0]["url"] == "http://a/z"
    st2.close()


@NEEDS_PW
def test_render_stall_returns_partial_results(srv):
    sc = scope.Scope(allow=["127.0.0.1"])
    out = _bounded(lambda: render.render_crawl([srv + "/p?q=1", srv + "/hang?q=1"], sc,
                                               timeout=8, max_pages=5, stall_limit=10), 150)
    assert "v" in out, "render bekcisi donan sayfayi kesmedi"
    assert any("/p2" in u for u in out["v"])


@NEEDS_PW
def test_cli_resume_uses_discovery_cache(srv, tmp_path):
    import os
    import subprocess
    import sys
    lst = tmp_path / "u.txt"
    lst.write_text(srv + "/p?q=1\n", encoding="utf-8")
    state = str(tmp_path / "st.jsonl")
    env = dict(os.environ)
    base = [sys.executable, "-m", "xpars", "--urls", str(lst), "--no-waf", "--timeout", "5",
            "--crawl", "1", "--no-confirm", "--state", state, "-o", str(tmp_path / "o.json")]
    cwd = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    r1 = subprocess.run(base, cwd=cwd, env=env, capture_output=True, text=True,
                        timeout=300, errors="replace")
    assert r1.returncode == 0, r1.stderr[-800:]
    assert os.path.exists(state + ".kesif.json")
    r2 = subprocess.run(base + ["--resume"], cwd=cwd, env=env, capture_output=True,
                        text=True, timeout=300, errors="replace")
    assert r2.returncode == 0, r2.stderr[-800:]
    assert "kesif onbellekten" in r2.stdout
    assert "[kesif]" not in r2.stdout


class W(BaseHTTPRequestHandler):
    hits = 0

    def log_message(self, *a):
        pass

    def do_GET(self):
        from urllib.parse import parse_qs, urlparse
        q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        bad = any(k in q.lower() for k in ("alert", "onerror", "<svg", "<img", "script",
                                            "prompt", "confirm", "javascript"))
        if bad:
            type(self).hits += 1
            b, code = b"<html><body>Request blocked by WAF</body></html>", 403
        else:
            b, code = ("<html><body><p>" + q + "</p></body></html>").encode(), 200
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


def test_payload_waf_streak_cutoff():
    s = ThreadingHTTPServer(("127.0.0.1", 0), W)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % s.server_address[1]
    try:
        scanner._WAF_CUTS.clear()
        from xpars import payloads
        res = scanner.scan(http.Client(timeout=5), [base + "/a?q=1", base + "/b?q=1",
                                                    base + "/c?q=1"], threads=1,
                           payloads_list=payloads.load())
        assert W.hits <= scanner.WAF_STREAK * 2 + scanner.WAF_STREAK_HOT + 5, W.hits
        fs = [f for f in res["findings"] if f.get("waf_cutoff")]
        assert fs, res["findings"]
    finally:
        s.shutdown()
        scanner._WAF_CUTS.clear()


def test_static_dom_skips_url_that_stalled_before(srv):
    dom = [{"url": srv + "/lshang?q=1", "sources": ["localstorage"], "sinks": ["innerhtml"]}]
    t0 = time.time()
    s = confirm.run([], dom, stalled=[srv + "/lshang?q=1"], stall_limit=12)
    assert time.time() - t0 < 30
    assert dom[0]["verified"] is False and "takildi" in dom[0]["verify_skip"]
    assert s.get("browser_restarts", 0) == 0


@NEEDS_PW
def test_cli_resume_keeps_static_dom_results_and_skips_hung_page(srv, tmp_path):
    import json
    import os
    import subprocess
    import sys
    lst = tmp_path / "u.txt"
    lst.write_text(srv + "/ls?q=1\n" + srv + "/lshang?q=1\n", encoding="utf-8")
    state = str(tmp_path / "st.jsonl")
    out = str(tmp_path / "o.json")
    env = dict(os.environ)
    base = [sys.executable, "-m", "xpars", "--urls", str(lst), "--no-waf", "--timeout", "5",
            "--rps", "2", "--stall-limit", "12", "--state", state, "-o", out,
            "--run-dir", str(tmp_path / "runs")]
    cwd = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    r1 = _run(base, cwd, env)
    assert r1.returncode == 75, r1.stderr[-800:]
    recs = [json.loads(x) for x in open(state, encoding="utf-8") if x.strip()]
    assert any(r.get("t") == "confirm" and str(r.get("k")).startswith("STATIK ")
               and "/ls?" in r["k"] for r in recs), recs[-6:]
    before = dict(H.hits)
    r2 = subprocess.run(base + ["--resume"], cwd=cwd, env=env, capture_output=True,
                        text=True, timeout=300, errors="replace")
    assert r2.returncode == 0, r2.stderr[-800:]
    assert H.hits.get("/ls", 0) == before.get("/ls", 0), "devamda statik DOM dogrulamasi yeniden yapildi"
    res = json.load(open(out, encoding="utf-8"))
    ls = [d for d in res.get("dom", []) if "/ls?" in d.get("url", "")]
    hang = [d for d in res.get("dom", []) if "/lshang?" in d.get("url", "")]
    assert ls and ls[0].get("verified"), res.get("dom")
    assert hang and not hang[0].get("verified") and hang[0].get("verify_skip"), hang

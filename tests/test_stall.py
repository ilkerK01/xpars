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


R1 = (b"<html><body><a href='/r2'>a</a><a href='/rhang'>b</a>"
      b"<a href='/r3?x=1'>c</a></body></html>")
CPAGE = (b"<html><head><link rel=stylesheet href='/cache.css'>"
         b"<script src='/app.js'></script></head><body>"
         b"<a href='/c2'>a</a><a href='/c3'>b</a></body></html>")


MPAGE = b"<html><body><script type=module src='/m.js'></script></body></html>"
CKPAGE = b"<html><body><script src='/ck.js'></script></body></html>"
Q1 = b"<html><body><a href='/q2'>a</a><a href='/q3'>b</a><a href='/q4'>c</a></body></html>"


class H(BaseHTTPRequestHandler):
    hits = {}
    docs = {}
    dest = {}
    flaky = [True]

    def log_message(self, *a):
        pass

    def do_GET(self):
        k = self.path.split("?")[0]
        type(self).hits[k] = type(self).hits.get(k, 0) + 1
        nav = self.headers.get("Sec-Fetch-Dest") == "document"
        if nav:
            type(self).docs[k] = type(self).docs.get(k, 0) + 1
        type(self).dest.setdefault(k, []).append(self.headers.get("Sec-Fetch-Dest"))
        extra = []
        if k == "/m.js":
            self.send_response(302)
            self.send_header("Location", "/sub/m.js")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if k == "/flaky":
            if nav and type(self).flaky[0]:
                type(self).flaky[0] = False
                b, ct = HANG, "text/html"
            else:
                b, ct = POLL, "text/html"
        elif k == "/rhang":
            b, ct = HANG, "text/html"
        elif k == "/r1":
            b, ct = R1, "text/html"
        elif k in ("/r2", "/r3"):
            b, ct = b"<html><body>r</body></html>", "text/html"
        elif k in ("/c1", "/c2", "/c3"):
            b, ct = CPAGE, "text/html"
        elif k == "/app.js":
            b, ct = b"window.ok=1;", "application/javascript"
        elif k == "/mpage":
            b, ct = MPAGE, "text/html"
        elif k == "/sub/m.js":
            b, ct = b"import {v} from './dep.js'; window.mod = v;", "application/javascript"
        elif k == "/sub/dep.js":
            b, ct = b"export const v = 7;", "application/javascript"
        elif k == "/ckpage":
            b, ct = CKPAGE, "text/html"
        elif k == "/ck.js":
            b, ct = b"window.ck = 1;", "application/javascript"
            extra.append(("Set-Cookie", "v=old; Path=/"))
        elif k == "/q1":
            b, ct = Q1, "text/html"
        elif k in ("/q2", "/q3", "/q4"):
            b, ct = b"<html><body>q</body></html>", "text/html"
        elif k == "/cache.css":
            b, ct = b"body{color:blue}", "text/css"
        elif self.path.startswith("/lshang"):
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
        for hk, hv in extra:
            self.send_header(hk, hv)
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
    assert s["browser_restarts"] >= 1 and s.get("taint_pages_stalled") == 2
    assert s["retried"] == 1 and s["retry_ok"] == 0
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
    assert r2.returncode == 75, r2.stderr[-800:]
    assert "sonda bir kez yeniden denenecek" in r2.stdout
    r3 = subprocess.run(base + ["--resume"], cwd=cwd, env=env, capture_output=True,
                        text=True, timeout=300, errors="replace")
    assert r3.returncode == 0, r3.stderr[-800:]
    assert "iki kez takildi" in r3.stdout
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
    st.mark_confirm_start("GET http://a/k2 q html")
    st.mark_retry_start("GET http://a/k2 q html")
    st.mark_waf_retry("http://a/w?q=1", ["q"])
    st.mark_waf_retry("http://a/v?q=1", ["q"])
    st.mark("RETRY GET http://a/v?q=1", [])
    st.mark_dompass([{"url": "http://a/z"}], [{"url": "http://a/x", "params": []}])
    st.close()
    st2 = state_mod.State(p, resume=True)
    assert sorted(st2.stalled) == sorted(["http://a/x", "k1", "GET http://a/k2 q html"])
    assert st2.retry == {"http://a/x", "k1"}
    assert st2.waf_retry == {"http://a/w?q=1": ["q"]}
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
        from xpars import adapt
        scout_extra = adapt.SCOUT_BLOCKS + 2 * adapt.RECHECK + 3
        assert W.hits <= scanner.WAF_STREAK * 2 + scanner.WAF_STREAK_HOT + 5 + scout_extra, W.hits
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
    assert any(r.get("t") == "taint" and "/ls?" in str(r.get("k"))
               and any(ld.get("verified") for ld in (r.get("l") or []))
               for r in recs), recs[-6:]
    before = dict(H.hits)
    codes = []
    for _ in range(3):
        r = subprocess.run(base + ["--resume"], cwd=cwd, env=env, capture_output=True,
                           text=True, timeout=300, errors="replace")
        codes.append(r.returncode)
        if r.returncode == 0:
            break
    assert codes == [75, 0], codes
    assert H.hits.get("/ls", 0) == before.get("/ls", 0), "devamda statik DOM dogrulamasi yeniden yapildi"
    res = json.load(open(out, encoding="utf-8"))
    ls = [d for d in res.get("dom", []) if "/ls?" in d.get("url", "")]
    hang = [d for d in res.get("dom", []) if "/lshang?" in d.get("url", "")]
    assert any(d.get("verified") for d in ls), res.get("dom")
    assert hang and not hang[0].get("verified") and hang[0].get("verify_skip"), hang


@NEEDS_PW
def test_cli_retries_stalled_page_once_and_recovers(srv, tmp_path):
    import json
    import os
    import subprocess
    import sys
    H.flaky[0] = True
    lst = tmp_path / "u.txt"
    lst.write_text(srv + "/flaky?q=1\n", encoding="utf-8")
    state = str(tmp_path / "st.jsonl")
    out = str(tmp_path / "o.json")
    base = [sys.executable, "-m", "xpars", "--urls", str(lst), "--no-waf", "--timeout", "5",
            "--rps", "2", "--stall-limit", "12", "--state", state, "-o", out,
            "--run-dir", str(tmp_path / "runs")]
    cwd = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    r1 = _run(base, cwd, env=dict(os.environ))
    assert r1.returncode == 75, r1.stderr[-800:]
    r2 = subprocess.run(base + ["--resume"], cwd=cwd, env=dict(os.environ),
                        capture_output=True, text=True, timeout=300, errors="replace")
    assert r2.returncode == 0, r2.stderr[-800:]
    res = json.load(open(out, encoding="utf-8"))
    assert any(d.get("verified") and "/flaky" in d.get("url", "") for d in res.get("dom", [])), \
        res.get("dom")


@NEEDS_PW
def test_cli_render_resumes_from_journal(srv, tmp_path):
    import os
    import subprocess
    import sys
    lst = tmp_path / "u.txt"
    lst.write_text(srv + "/r1\n", encoding="utf-8")
    state = str(tmp_path / "st.jsonl")
    base = [sys.executable, "-m", "xpars", "--urls", str(lst), "--no-waf", "--timeout", "5",
            "--crawl", "1", "--render", "--no-confirm", "--stall-limit", "12",
            "--state", state, "-o", str(tmp_path / "o.json"), "--run-dir", str(tmp_path / "runs")]
    cwd = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    before = H.docs.get("/r1", 0)

    def plain_hits():
        return H.hits.get("/r1", 0) - H.docs.get("/r1", 0)
    codes = [_run(base, cwd, env=dict(os.environ)).returncode]
    after1 = plain_hits()
    for _ in range(3):
        if codes[-1] == 0:
            break
        codes.append(subprocess.run(base + ["--resume"], cwd=cwd, env=dict(os.environ),
                                    capture_output=True, text=True, timeout=300,
                                    errors="replace").returncode)
        if len(codes) == 2:
            assert plain_hits() == after1, "devamda HTTP crawl yeniden yapildi"
    assert codes == [75, 75, 0], codes
    assert H.docs.get("/r1", 0) - before == 1, "render devamda biten sayfayi yeniden acti"
    kesif = open(state + ".kesif.json", encoding="utf-8").read()
    assert "/r3?x=1" in kesif
    fresh = _run(base, cwd, env=dict(os.environ))
    assert fresh.returncode == 75
    assert H.docs.get("/r1", 0) - before == 2, "--resume olmadan eski render gunlugu okundu"


@NEEDS_PW
def test_engine_caches_scripts_and_styles(srv):
    js0, css0 = H.hits.get("/app.js", 0), H.hits.get("/cache.css", 0)
    with confirm.Engine(timeout=8) as eng:
        oks = []
        for k in ("/c1", "/c2", "/c3"):
            pg = eng._new_page()
            pg.goto(srv + k)
            oks.append(pg.evaluate("window.ok"))
            pg.close()
    assert oks == [1, 1, 1]
    assert H.hits.get("/app.js", 0) - js0 == 1 and H.hits.get("/cache.css", 0) - css0 == 1
    assert H.dest["/app.js"][-1] == "script", "onbellek disi istek tarayicidan gitmedi"


@NEEDS_PW
def test_engine_cache_keeps_module_redirect_base(srv):
    with confirm.Engine(timeout=8) as eng:
        got = []
        for _ in range(2):
            pg = eng._new_page()
            pg.goto(srv + "/mpage")
            pg.wait_for_timeout(500)
            got.append(pg.evaluate("window.mod"))
            pg.close()
    assert got == [7, 7], got


@NEEDS_PW
def test_engine_cache_does_not_replay_set_cookie(srv):
    with confirm.Engine(timeout=8) as eng:
        pg = eng._new_page()
        pg.goto(srv + "/ckpage")
        pg.close()
        eng.ctx.add_cookies([{"name": "v", "value": "new", "url": srv + "/"}])
        pg = eng._new_page()
        pg.goto(srv + "/ckpage")
        assert pg.evaluate("window.ck") == 1
        pg.close()
        vals = [c["value"] for c in eng.ctx.cookies() if c["name"] == "v"]
    assert vals == ["new"], vals


@NEEDS_PW
def test_render_retries_stalled_page_first_within_host_quota(srv, tmp_path):
    import json
    j = tmp_path / "r.jsonl"
    j.write_text(json.dumps({"t": "s", "u": srv + "/q3"}) + "\n", encoding="utf-8")
    sc = scope.Scope(allow=["127.0.0.1"])
    render.render_crawl([srv + "/q1"], sc, timeout=8, max_pages=2, per_host=2,
                        journal=str(j))
    recs = [json.loads(x) for x in j.read_text(encoding="utf-8").splitlines() if x.strip()]
    assert any(r["t"] == "d" and r["u"].endswith("/q3") for r in recs), recs


@NEEDS_PW
def test_render_caches_scripts(srv):
    js0 = H.hits.get("/app.js", 0)
    sc = scope.Scope(allow=["127.0.0.1"])
    eps = render.render_crawl([srv + "/c1"], sc, timeout=8, max_pages=3)
    assert any("/c3" in u for u in eps)
    assert H.hits.get("/app.js", 0) - js0 == 1


class _R:
    def __init__(self, code, text):
        self.status_code = code
        self.text = text
        self.headers = {}


def test_block_kind_separates_closed_page_from_waf():
    plain = _R(403, "<html><body>Forbidden</body></html>")
    f5 = _R(200, "<html><title>Request Rejected</title>The requested URL was rejected.</html>")
    assert scanner._probe_reflection(lambda p: plain, "xqmark", orig_blocked=True)["why"] \
        == "kapali-sayfa"
    assert scanner._probe_reflection(lambda p: plain, "xqmark", orig_blocked=False)["why"] \
        == "waf-taban-engeli"
    assert scanner._probe_reflection(lambda p: f5, "xqmark", orig_blocked=True)["why"] \
        == "waf-taban-engeli"


class T(BaseHTTPRequestHandler):
    left = [0]
    plain = [False]

    def log_message(self, *a):
        pass

    def do_GET(self):
        from urllib.parse import parse_qs, urlparse
        q = parse_qs(urlparse(self.path).query).get("q", [""])[0]
        code = 200
        if type(self).left[0] > 0:
            type(self).left[0] -= 1
            if type(self).plain[0]:
                code, b = 403, b"<h1>403 Forbidden</h1>"
            else:
                b = (b"<html><head><title>Request Rejected</title></head><body>"
                     b"The requested URL was rejected.</body></html>")
        else:
            b = ("<html><body><p>" + q + "</p></body></html>").encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


def _tserver():
    s = ThreadingHTTPServer(("127.0.0.1", 0), T)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s, "http://127.0.0.1:%d" % s.server_address[1]


def test_waf_blocked_param_is_retried_after_wait():
    from xpars import payloads
    s, base = _tserver()
    try:
        scanner._WAF_T.clear()
        T.plain[0] = False
        T.left[0] = 2
        t0 = time.time()
        res = scanner.scan(http.Client(timeout=5), [base + "/t?q=1"], threads=1,
                           payloads_list=payloads.load(), waf_retry_wait=2)
        assert time.time() - t0 >= 1.5
        assert any(f.get("param") == "q" for f in res["findings"]), res["findings"]
        assert res["coverage"]["waf_retry"] == 1 and res["coverage"]["waf_retry_still"] == 0
    finally:
        s.shutdown()


def test_waf_retry_survives_resume(tmp_path):
    from xpars import payloads
    from xpars import state as state_mod
    s, base = _tserver()
    try:
        p = str(tmp_path / "s.jsonl")
        T.plain[0] = False
        T.left[0] = 2
        st = state_mod.State(p)
        res = scanner.scan(http.Client(timeout=5), [base + "/t?q=1"], threads=1,
                           payloads_list=payloads.load(), state=st, waf_retry_wait=None)
        st.close()
        assert not res["findings"]
        st2 = state_mod.State(p, resume=True)
        assert st2.waf_retry == {base + "/t?q=1": ["q"]}
        assert base + "/t?q=1" in st2.waf_t
        scanner._WAF_T.clear()
        t0 = time.time()
        res2 = scanner.scan(http.Client(timeout=5), [base + "/t?q=1"], threads=1,
                            payloads_list=payloads.load(), state=st2, waf_retry_wait=3)
        assert time.time() - t0 >= 1.5, "devamda son engel zamani unutuldu"
        st2.close()
        assert any(f.get("param") == "q" for f in res2["findings"]), res2["findings"]
        st3 = state_mod.State(p, resume=True)
        assert st3.waf_retry == {}
        st3.close()
    finally:
        s.shutdown()


def test_plain_403_temporary_block_is_retried_and_found():
    from xpars import payloads
    s, base = _tserver()
    try:
        scanner._WAF_T.clear()
        T.plain[0] = True
        T.left[0] = 2
        res = scanner.scan(http.Client(timeout=5), [base + "/t?q=1"], threads=1,
                           payloads_list=payloads.load(), waf_retry_wait=1)
        assert any(f.get("param") == "q" for f in res["findings"]), res["findings"]
        assert res["coverage"]["waf_retry"] == 1 and res["coverage"]["waf_retry_still"] == 0
    finally:
        T.plain[0] = False
        T.left[0] = 0
        s.shutdown()


def test_still_blocked_retry_is_counted_as_still_blocked():
    from xpars import payloads
    s, base = _tserver()
    try:
        scanner._WAF_T.clear()
        T.plain[0] = True
        T.left[0] = 1000
        res = scanner.scan(http.Client(timeout=5), [base + "/t?q=1"], threads=1,
                           payloads_list=payloads.load(), waf_retry_wait=0)
        assert not res["findings"]
        assert res["coverage"]["waf_retry"] == 1 and res["coverage"]["waf_retry_still"] == 1
    finally:
        T.plain[0] = False
        T.left[0] = 0
        s.shutdown()

import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from xpars import http, runlog


class _H(BaseHTTPRequestHandler):
    codes = {}

    def do_GET(self):
        code = self.codes.get(self.path.split("?")[0], 200)
        body = b"ok"
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture
def srv():
    s = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    t = threading.Thread(target=s.serve_forever, daemon=True)
    t.start()
    yield "http://127.0.0.1:%d" % s.server_address[1]
    s.shutdown()


class _Rec:
    active = False

    def __init__(self):
        self.events = []

    def event(self, kind, **kw):
        self.events.append((kind, kw))

    def request(self, *a, **kw):
        pass


@pytest.fixture
def rec(monkeypatch):
    r = _Rec()
    monkeypatch.setattr(runlog, "get", lambda: r)
    return r


def test_three_blocks_on_one_path_slow_that_path_only(srv, rec):
    _H.codes = {"/b": 403}
    c = http.Client(rps=20, retries=0)
    for _ in range(3):
        c.get(srv + "/b")
    host = "127.0.0.1"
    assert c._pscale[(host, "/b")] == 2
    assert c._path_interval(host, "/b") == pytest.approx(1.0)
    assert c._path_interval(host, "/ok") == 0.0
    assert c._scale.get(host, 1) == 1
    assert c._host_interval(host) == pytest.approx(0.05)
    assert rec.events and rec.events[0][0] == "yavaslama"
    assert rec.events[0][1]["yol"] == "/b"
    assert rec.events[0][1]["rps"] == pytest.approx(1.0)


def test_blocks_across_three_paths_slow_the_host(srv, rec):
    _H.codes = {"/b": 403, "/c": 403, "/d": 406}
    c = http.Client(rps=20, retries=0)
    for pth in ("/b", "/c", "/d"):
        c.get(srv + pth)
    host = "127.0.0.1"
    assert c._scale[host] == 2
    assert c._host_interval(host) == pytest.approx(1.0)
    assert [(k, kw.get("yol")) for k, kw in rec.events] == [("yavaslama", None)]
    assert rec.events[0][1]["rps"] == pytest.approx(1.0)


def test_one_blocking_path_does_not_starve_the_rest(srv, rec):
    _H.codes = {"/b": 403}
    c = http.Client(rps=0, retries=0)
    c._throttle = lambda url: None
    for _ in range(6):
        c.get(srv + "/b")
    del c._throttle
    assert c._pscale[("127.0.0.1", "/b")] == 4
    t0 = time.monotonic()
    for _ in range(20):
        c.get(srv + "/ok")
    assert time.monotonic() - t0 < 1.0
    assert c._scale.get("127.0.0.1", 1) == 1


def test_scale_caps_at_eight(srv, rec):
    _H.codes = {"/b": 429}
    c = http.Client(rps=0, retries=0)
    c._throttle = lambda url: None
    for _ in range(30):
        c.get(srv + "/b")
    assert c._pscale[("127.0.0.1", "/b")] == http.ADAPT_MAX_SCALE
    assert c._path_interval("127.0.0.1", "/b") == pytest.approx(http.ADAPT_BASE * 8)
    _H.codes = dict(("/p%d" % i, 429) for i in range(40))
    for i in range(40):
        c.get(srv + "/p%d" % i)
    assert c._scale["127.0.0.1"] == http.ADAPT_MAX_SCALE
    assert c._host_interval("127.0.0.1") == pytest.approx(http.ADAPT_BASE * 8)


def test_calm_responses_recover_after_quiet_time(srv, rec, monkeypatch):
    _H.codes = {"/b": 503, "/c": 503, "/d": 503, "/ok": 200}
    c = http.Client(rps=0, retries=0)
    c._throttle = lambda url: None
    for _ in range(2):
        for pth in ("/b", "/c", "/d"):
            c.get(srv + pth)
    for _ in range(4):
        c.get(srv + "/b")
    assert c._scale["127.0.0.1"] == 4
    assert c._pscale[("127.0.0.1", "/b")] == 4
    for _ in range(30):
        c.get(srv + "/ok")
    assert c._scale["127.0.0.1"] == 4
    monkeypatch.setattr(http, "ADAPT_CALM_SEC", 0.0)
    c.get(srv + "/ok")
    assert c._scale["127.0.0.1"] == 2
    assert c._pscale[("127.0.0.1", "/b")] == 4
    assert rec.events[-1][0] == "hizlanma" and "yol" not in rec.events[-1][1]
    _H.codes = {"/b": 200}
    c.get(srv + "/b")
    assert c._pscale[("127.0.0.1", "/b")] == 2
    assert ("hizlanma", "/b") in [(k, kw.get("yol")) for k, kw in rec.events]


def test_block_page_with_200_counts(srv, rec):
    class _B(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"<html><title>Web Page Blocked</title>Web Page Blocked</html>"
            self.send_response(500 if "x" in self.path else 200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    s = ThreadingHTTPServer(("127.0.0.1", 0), _B)
    t = threading.Thread(target=s.serve_forever, daemon=True)
    t.start()
    try:
        c = http.Client(rps=0, retries=0)
        c._throttle = lambda url: None
        base = "http://127.0.0.1:%d" % s.server_address[1]
        c.get(base + "/a")
        c.get(base + "/x")
        c.get(base + "/b")
        assert c._scale["127.0.0.1"] == 2
        for _ in range(3):
            c.get(base + "/x")
        assert c._pscale[("127.0.0.1", "/x")] == 2
    finally:
        s.shutdown()


def test_streak_resets_on_normal_response(srv, rec):
    _H.codes = {"/b": 403, "/c": 403, "/n": 404}
    c = http.Client(rps=0, retries=0)
    c._throttle = lambda url: None
    for _ in range(10):
        c.get(srv + "/b")
        c.get(srv + "/c")
        c.get(srv + "/n")
    assert c._scale.get("127.0.0.1", 1) == 1
    assert all(kw.get("yol") for _, kw in rec.events)


def test_connection_errors_count_as_blocks(rec):
    c = http.Client(rps=0, retries=0, timeout=1)
    c._throttle = lambda url: None
    for _ in range(3):
        with pytest.raises(Exception):
            c.get("http://127.0.0.1:9/x")
    assert c._pscale[("127.0.0.1", "/x")] == 2
    for pth in ("/y", "/z"):
        with pytest.raises(Exception):
            c.get("http://127.0.0.1:9" + pth)
    with pytest.raises(Exception):
        c.get("http://127.0.0.1:9/w")
    assert c._scale["127.0.0.1"] == 2


def test_no_adapt_keeps_rate(srv, rec):
    _H.codes = {"/b": 403}
    c = http.Client(rps=0, retries=0, adapt=False)
    for _ in range(9):
        c.get(srv + "/b")
    assert c._scale == {} and c._pscale == {}
    assert rec.events == []


def test_slowed_host_is_actually_paced(srv, rec):
    _H.codes = {"/b": 403}
    c = http.Client(rps=50, retries=0)
    for _ in range(3):
        c.get(srv + "/b")
    t0 = time.monotonic()
    c.get(srv + "/b")
    c.get(srv + "/b")
    assert time.monotonic() - t0 >= 0.45


def test_global_cap_spans_hosts(srv, rec):
    _H.codes = {}
    port = srv.rsplit(":", 1)[1]
    c = http.Client(rps=0, max_rps=10, retries=0)
    urls = ["http://127.0.0.1:%s/a" % port, "http://localhost:%s/a" % port]
    t0 = time.monotonic()
    for i in range(11):
        c.get(urls[i % 2])
    assert time.monotonic() - t0 >= 0.95


def test_global_cap_off_by_default(srv, rec):
    _H.codes = {}
    c = http.Client(rps=0, retries=0)
    t0 = time.monotonic()
    for _ in range(20):
        c.get(srv + "/a")
    assert time.monotonic() - t0 < 1.0


def test_retry_goes_through_throttle(srv, rec):
    _H.codes = {"/r": 429}
    c = http.Client(rps=0, retries=2, adapt=False, rate_waits=(0.01, 0.01))
    seen = []
    orig = c._throttle
    c._throttle = lambda url: (seen.append(url), orig(url))
    http_sleep = http.time.sleep
    http.time.sleep = lambda s: None
    try:
        c.get(srv + "/r")
    finally:
        http.time.sleep = http_sleep
    assert len(seen) == 3


def test_cli_flags_reach_client(monkeypatch):
    from xpars import cli
    made = {}

    class _C:
        def __init__(self, **kw):
            made.update(kw)
            raise SystemExit(0)

    monkeypatch.setattr(cli.http, "Client", _C)
    with pytest.raises(SystemExit):
        cli.main(["-u", "http://127.0.0.1:9/?a=1", "--max-rps", "5", "--no-adapt"])
    assert made["max_rps"] == 5.0
    assert made["adapt"] is False


def test_no_post_drops_forms(monkeypatch, capsys):
    from xpars import cli, scanner
    seen = {}

    def fake_run(client, targets, *a, **kw):
        seen["forms"] = kw.get("post_forms")
        seen["json"] = kw.get("json_forms")
        raise SystemExit(0)

    monkeypatch.setattr(scanner, "scan", fake_run)
    with pytest.raises(SystemExit):
        cli.main(["-u", "http://127.0.0.1:9/?a=1", "--data", "q=1", "--no-post",
                  "--no-confirm"])
    assert not seen.get("forms")
    assert not seen.get("json")


def test_net_fail_not_marked_done(tmp_path):
    from xpars import scanner, state as st

    class _Dead:
        def get(self, url, **kw):
            raise OSError("ag yok")

    s = st.State(str(tmp_path / "s.jsonl"))
    scanner.scan(_Dead(), ["http://127.0.0.1:9/?a=1"], payloads_list=["<x>"], threads=1,
                 state=s)
    s2 = st.State(str(tmp_path / "s.jsonl"), resume=True)
    assert not s2.done

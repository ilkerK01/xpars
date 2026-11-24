from __future__ import annotations

import html as htmllib
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from xpars import http, payloads, scanner


class RevHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body, ctype="text/html; charset=utf-8", code=200):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = parse_qs(parts.query, keep_blank_values=True)
        path = parts.path
        if path == "/esc":
            v = htmllib.escape(q.get("q", [""])[0], quote=True)
            self._send("<html><body><div>" + v + "</div></body></html>")
        elif path == "/noecho":
            self._send("<html><body>static page, no echo</body></html>")
        elif path == "/decoy":
            self._send("<html><body>token xq00000000qx-decoy 123456789012 "
                       "here</body></html>")
        elif path == "/realhtml":
            v = q.get("q", [""])[0]
            self._send("<html><body><div>" + v + "</div></body></html>")
        else:
            self._send("<html>home</html>", code=404)


@pytest.fixture(scope="module")
def rev():
    srv = HTTPServer(("127.0.0.1", 0), RevHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % srv.server_address[1]
    srv.shutdown()


def _scan(base, route, recall):
    c = http.Client(timeout=5)
    return scanner.scan(c, [base + route], threads=2,
                        payloads_list=payloads.load_full(), recall=recall)


def _names(res):
    return {f["param"] for f in res["findings"]}


def test_reverse_safe_route_never_confirmed(rev):
    n = _scan(rev, "/esc?q=1", False)
    r = _scan(rev, "/esc?q=1", True)
    assert "q" not in _names(n)
    for f in r["findings"]:
        assert f.get("confidence") != "confirmed", "guvenli route CONFIRMED edildi"
        assert not f.get("verified"), "guvenli route verified edildi"
        assert f.get("severity") in ("low", "info"), \
            "guvenli route yuksek severity: %s" % f.get("severity")


def test_reverse_no_echo_no_false_reflection(rev):
    r = _scan(rev, "/noecho?q=1", True)
    assert _names(r) == set(), "yansima olmayan route'ta sahte bulgu: %s" % r["findings"]


def test_reverse_static_decoy_token_not_flagged(rev):
    r = _scan(rev, "/decoy?q=1", True)
    assert _names(r) == set(), "statik decoy token sahte yansima uretti: %s" % r["findings"]


def test_reverse_no_loss_real_still_confirmed(rev):
    n = _scan(rev, "/realhtml?q=1", False)
    r = _scan(rev, "/realhtml?q=1", True)
    assert "q" in _names(n) and "q" in _names(r), "recall gercek bulguyu kaybetti"
    rf = [f for f in r["findings"] if f["param"] == "q"][0]
    assert rf.get("working_payloads"), "recall gercek payload'i land ettiremedi"

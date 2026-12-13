from __future__ import annotations

import html as htmllib
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from xpars import cli, confirm, runlog, scanner

NEEDS_PW = pytest.mark.skipif(not confirm.available(), reason="playwright yok")

SEEN = {"n": 0, "cookies": [], "auth": []}
LOCK = threading.Lock()


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        with LOCK:
            SEEN["n"] += 1
            SEEN["cookies"].append(self.headers.get("Cookie"))
            SEEN["auth"].append(self.headers.get("Authorization"))
        u = urlsplit(self.path)
        q = parse_qs(u.query).get("q", [""])[0]
        if u.path == "/raw":
            body = "<html><body><p>%s</p></body></html>" % q
        elif u.path == "/esc":
            body = "<html><body><p>%s</p></body></html>" % htmllib.escape(q, quote=True)
        elif u.path == "/dw":
            body = ("<html><body><script>document.write(decodeURIComponent("
                    "location.search.slice(1)));</script></body></html>")
        else:
            body = "<html><body><p>sabit</p></body></html>"
        data = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture(scope="module")
def srv():
    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % s.server_address[1]
    s.shutdown()


def _events(path):
    with open(os.path.join(path, "olaylar.jsonl"), encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


def _only_run(root):
    runs = [d for d in os.listdir(root) if os.path.isdir(os.path.join(root, d))]
    assert len(runs) == 1
    return os.path.join(root, runs[0])


def _all_text(path):
    out = ""
    for name in os.listdir(path):
        with open(os.path.join(path, name), encoding="utf-8", errors="replace") as f:
            out += f.read()
    return out


def test_code_digest_ignores_line_endings(tmp_path):
    a = tmp_path / "a"
    b = tmp_path / "b"
    a.mkdir()
    b.mkdir()
    (a / "m.py").write_bytes(b"x = 1\ny = 2\n")
    (b / "m.py").write_bytes(b"x = 1\r\ny = 2\r\n")
    assert runlog._code_digest(str(a)) == runlog._code_digest(str(b))
    (b / "m.py").write_bytes(b"x = 1\r\ny = 3\r\n")
    assert runlog._code_digest(str(a)) != runlog._code_digest(str(b))


def test_mask_url_hides_secrets_keeps_payloads():
    u = "https://u:pw@h.test/a?token=abc123&q=1&session_id=zz&key=%3Csvg%3E&page=2"
    m = runlog.mask_url(u)
    assert "abc123" not in m and "zz" not in m and ":pw@" not in m
    assert "q=1" in m and "page=2" in m and "key=%3Csvg%3E" in m


def test_mask_argv_hides_cookie_header_body_proxy():
    argv = ["-u", "https://h.test/?access_token=T1&q=1", "--cookie", "SID=C1",
            "-H", "Authorization: Bearer B1", "-H", "X-Program: acik",
            "--data", "user=a&password=P1", "--proxy", "http://pu:PP@127.0.0.1:8080",
            "--json-data", '{"q":"1","apiKey":"K1"}']
    out = " ".join(runlog.mask_argv(argv))
    for secret in ("T1", "C1", "B1", "P1", ":PP@", "K1"):
        assert secret not in out
    assert "X-Program: acik" in out and "user=a" in out


def test_run_dir_records_decisions_requests_and_masks(srv, tmp_path, capsys):
    before_out, before_err = sys.stdout, sys.stderr
    SEEN["n"] = 0
    root = str(tmp_path / "runs")
    code = cli.main(["--urls", _urls(tmp_path, srv, ["/raw?q=1", "/esc?q=1", "/none?q=1"]),
                     "--no-confirm", "--no-waf", "--run-dir", root, "--timeout", "5",
                     "--cookie", "SID=gizlicerez", "-H", "Authorization: Bearer gizlitoken"])
    assert code == 0
    assert sys.stdout is before_out and sys.stderr is before_err
    path = _only_run(root)
    for name in ("calisma.json", "olaylar.jsonl", "istekler.jsonl", "konsol.txt",
                 "ozet.md", "sonuc.json"):
        assert os.path.exists(os.path.join(path, name)), name
    meta = json.load(open(os.path.join(path, "calisma.json"), encoding="utf-8"))
    assert meta["durum"] == "tamamlandi"
    with open(os.path.join(path, "istekler.jsonl"), encoding="utf-8") as f:
        n_logged = sum(1 for x in f if x.strip())
    assert n_logged == SEEN["n"] > 0
    assert any(c == "SID=gizlicerez" for c in SEEN["cookies"])
    assert any(a == "Bearer gizlitoken" for a in SEEN["auth"])
    text = _all_text(path)
    assert "gizlicerez" not in text and "gizlitoken" not in text
    ev = {(urlsplit(e["u"]).path, e["karar"]) for e in _events(path) if e["t"] == "param"}
    assert ("/raw", "bulgu") in ev
    assert ("/esc", "yansidi-kirilma-yok") in ev
    assert ("/none", "yansima-yok") in ev
    oz = open(os.path.join(path, "ozet.md"), encoding="utf-8").read()
    assert "Yakin kaciklar" in oz and "bulgu: 1" in oz
    assert open(os.path.join(root, "SON.txt"), encoding="utf-8").read().strip() == path
    assert "[kayit]" in open(os.path.join(path, "konsol.txt"), encoding="utf-8").read()


def test_crash_is_recorded(srv, tmp_path, monkeypatch, capsys):
    def boom(*a, **k):
        raise RuntimeError("deneme-cokmesi")
    monkeypatch.setattr(scanner, "scan", boom)
    root = str(tmp_path / "runs")
    with pytest.raises(RuntimeError):
        cli.main(["-u", srv + "/raw?q=1", "--no-confirm", "--run-dir", root])
    path = _only_run(root)
    meta = json.load(open(os.path.join(path, "calisma.json"), encoding="utf-8"))
    assert meta["durum"] == "coktu"
    assert "deneme-cokmesi" in open(os.path.join(path, "hatalar.log"), encoding="utf-8").read()
    assert runlog.get() is runlog.NULL


def test_no_runlog_flag(srv, tmp_path, capsys):
    root = str(tmp_path / "runs")
    cli.main(["-u", srv + "/none?q=1", "--no-confirm", "--no-runlog", "--run-dir", root])
    assert not os.path.exists(root) or not os.listdir(root)


@NEEDS_PW
def test_confirm_and_dom_trace_recorded(srv, tmp_path, capsys):
    SEEN["n"] = 0
    root = str(tmp_path / "runs")
    cli.main(["--urls", _urls(tmp_path, srv, ["/raw?q=1", "/dw?x=1"]), "--no-waf",
              "--run-dir", root, "--timeout", "5"])
    path = _only_run(root)
    evs = _events(path)
    conf = [e for e in evs if e["t"] == "dogrulama"]
    assert any(e.get("verified") and urlsplit(e["u"]).path == "/raw" for e in conf)
    dom = [e for e in evs if e["t"] == "dom" and urlsplit(e["u"]).path == "/dw"]
    assert dom and dom[0]["iz"]["akislar"]
    assert any(h.get("sonuc") == "dogrulandi" for h in dom[0]["iz"]["akislar"])
    with open(os.path.join(path, "istekler.jsonl"), encoding="utf-8") as f:
        rows = [json.loads(x) for x in f if x.strip()]
    local = [r for r in rows if urlsplit(r["u"]).hostname == "127.0.0.1"]
    assert any(r["m"].startswith("B-") for r in local)
    assert len(local) == SEEN["n"]


def _urls(tmp_path, srv, paths):
    p = tmp_path / "urls.txt"
    p.write_text("\n".join(srv + x for x in paths) + "\n", encoding="utf-8")
    return str(p)

from __future__ import annotations

import html as _h
import json
import threading
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from xpars import confirm, feedback

NEEDS_PW = pytest.mark.skipif(not confirm.available(), reason="playwright yok")

TWO = (b"<html><body><div id=a></div><script>"
       b"var q=new URLSearchParams(location.search);"
       b"var x=q.get('x'),y=q.get('y');"
       b"if(x){document.getElementById('a').innerHTML=x}"
       b"if(y){document.write(y)}"
       b"</script></body></html>")


class H(BaseHTTPRequestHandler):

    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(TWO)


@pytest.fixture(scope="module")
def srv():
    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    s.daemon_threads = True
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % s.server_address[1]
    s.shutdown()


@NEEDS_PW
def test_flow_past_try_limit_is_reported_untried(srv):
    with confirm.Engine(timeout=8.0) as eng:
        out = eng.taint_page(srv + "/t?x=1&y=2", ["x", "y"], max_hits=1)
    sinks = {s for o in out for s in o.get("sinks") or []}
    assert {"innerHTML", "document.write"} <= sinks, out
    untried = [o for o in out if o.get("untried")]
    assert untried and not untried[0].get("verified")
    assert "denenmedi" in untried[0]["note"]


@NEEDS_PW
def test_default_limit_tries_both_flows(srv):
    with confirm.Engine(timeout=8.0) as eng:
        out = eng.taint_page(srv + "/t?x=1&y=2", ["x", "y"])
    assert not [o for o in out if o.get("untried")]
    assert len([o for o in out if o.get("verified")]) >= 2


def _run(root, name, meta, events, stack=None):
    d = root / name
    d.mkdir(parents=True)
    (d / "calisma.json").write_text(json.dumps(meta), encoding="utf-8")
    (d / "olaylar.jsonl").write_text(
        "\n".join(json.dumps(e) for e in events) + "\n{bozuk satir\n", encoding="utf-8")
    if stack is not None:
        (d / "takilma-yigini.txt").write_text(stack, encoding="utf-8")


def test_feedback_groups_near_misses_across_runs(tmp_path):
    miss = {"t": "param", "m": "GET", "u": "https://a.example/s?q=1", "p": "q",
            "karar": "yansidi-kirilma-yok", "ctx": ["attr_dq"], "ham": "<>\"",
            "kesit": "<input value=\"xq\">"}
    flow = {"t": "dom", "u": "https://a.example/p", "takildi": False, "coktu": False,
            "iz": {"akislar": [{"kaynak": "query:s", "sink": "innerHTML", "kacis": "raw",
                                "sonuc": "tetiklenmedi"},
                               {"kaynak": "query:t", "sink": "innerHTML", "kacis": None,
                                "sonuc": "dogrulandi"}]}}
    stall = {"t": "hata", "yer": "tarayici-takildi", "tur": "RuntimeError",
             "mesaj": "60 sn ilerleme yok"}
    _run(tmp_path, "r1", {"commit": "aaa", "durum": "takildi-yeniden-baslatilacak",
                          "baslangic": "2026-12-01 10:00:00", "sure_sn": 10},
         [miss, flow, stall],
         'sayfa: x\nbekleyen cagri:\n  File "C:\\lib\\xpars\\__main__.py", line 7, in <module>\n'
         '  File "C:\\lib\\xpars\\confirm.py", line 694, in _drain\n')
    _run(tmp_path, "r2", {"commit": "aaa", "durum": "calisiyor",
                          "baslangic": "2026-12-02 10:00:00"},
         [miss, dict(miss, u="https://b.example/s?q=1"), flow], "")
    res = feedback.collect([str(tmp_path)])
    assert res["kosu"] == 2
    assert res["surumler"]["aaa"]["sert_olum"] == 1
    assert res["surumler"]["aaa"]["takilma"] == 1
    assert res["surumler"]["aaa"]["dom_sayfa"] == 2
    kir = [c for c in res["siniflar"] if c["tur"] == "kirilma"]
    assert len(kir) == 1 and kir[0]["adet"] == 2 and kir[0]["host"] == 2
    dom = [c for c in res["siniflar"] if c["tur"] == "dom-akis"]
    assert len(dom) == 1 and dom[0]["adet"] == 1 and dom[0]["imza"][0] == "query"
    assert res["siniflar"][0]["tur"] == "kirilma"
    sites = {r["yer"]: r["adet"] for r in res["takilma_yeri"]}
    assert sites == {"confirm.py:694 _drain": 1, "dokum bos": 1}
    md = feedback.render(res)
    assert "kacmis XSS adayi" in md and "xpars -u \"https://a.example/s?q=1\" -p q" in md
    assert "\u2014" not in md and "\u00b7" not in md


def test_feedback_verdict_ledger_joins_findings(tmp_path):
    f = {"t": "param", "m": "GET", "u": "https://a.example/s?q=1", "p": "q",
         "karar": "bulgu", "ctx": ["html"], "how": "reflected", "conf": "confirmed"}
    _run(tmp_path / "runs", "r1", {"commit": "aaa", "durum": "tamamlandi"}, [f])
    led = str(tmp_path / "hukumler.jsonl")
    feedback.main(["hukum", "--url", "https://a.example/s?q=1", "--param", "q",
                   "--hukum", "fp", "--not", "kodlanmis", "--defter", led])
    feedback.add_verdict(led, "https://a.example/s?q=1&token=gizli", "q", "tp")
    assert "gizli" not in open(led, encoding="utf-8").read()
    with pytest.raises(ValueError):
        feedback.add_verdict(led, "https://a.example/", "q", "belki")
    assert feedback.main([str(tmp_path / "runs"), "-o", str(tmp_path / "out"),
                          "--defter", led]) == 0
    res = json.loads((tmp_path / "out" / "geri_besleme.json").read_text(encoding="utf-8"))
    assert res["hukum_sayisi"] == 2
    row = [h for h in res["hukumler"] if h["ctx"] == "html"][0]
    assert row["fp"] == 1 and row["how"] == "reflected"
    assert (tmp_path / "out" / "GERI_BESLEME.md").exists()


WRITER = (b"<html><body><button id=k onclick=\"fetch('/yaz',{method:'POST',body:'a'})\">Save"
          b"</button><a href='#' onclick=\"fetch('/yaz',{method:'POST',body:'b'});return false\">"
          b"Vote</a><div id=o></div><script>"
          b"fetch('/yaz',{method:'POST',body:'yukleme'});"
          b"window.addEventListener('message',function(e){"
          b"fetch('/yaz',{method:'POST',body:'mesaj'});"
          b"document.getElementById('o').innerHTML=e.data});"
          b"var q=new URLSearchParams(location.search).get('q');"
          b"if(q){document.getElementById('o').innerHTML=q}"
          b"</script></body></html>")
LSPAGE = (b"<html><body><div id=o></div><script>var v=localStorage.getItem('q');"
          b"if(v){document.getElementById('o').innerHTML=v}</script></body></html>")
WRITES = []
SESS = {}
REDIR = {
    "/yon": (b"<html><body><p>donuluyor</p><script>"
             b"var h=new URLSearchParams(location.search).get('hedef')||'';"
             b"if(h.indexOf('magaza.example')!==-1)location.href=h;</script></body></html>"),
    "/yonsafe": (b"<html><body><p>donuluyor</p><script>"
                 b"var h=new URLSearchParams(location.search).get('hedef')||'';"
                 b"try{var u=new URL(h);if(u.protocol==='https:'&&u.hostname==='magaza.example')"
                 b"location.href=u.href;}catch(e){}</script></body></html>"),
    "/gir": (b"<html><body><form id=g><input name=kadi><button type=submit>Giris</button></form>"
             b"<script>document.getElementById('g').addEventListener('submit',function(o){"
             b"o.preventDefault();"
             b"location.href=new URLSearchParams(location.search).get('sonra')||'/hesap';});"
             b"</script></body></html>"),
    "/girsafe": (b"<html><body><form id=g><input name=kadi><button type=submit>Giris</button>"
                 b"</form><script>document.getElementById('g').addEventListener('submit',"
                 b"function(o){o.preventDefault();"
                 b"var s=new URLSearchParams(location.search).get('sonra')||'/hesap';"
                 b"location.href=(s.charAt(0)==='/'&&s.charAt(1)!=='/')?s:'/hesap';});"
                 b"</script></body></html>"),
}


class W(BaseHTTPRequestHandler):

    def log_message(self, *a):
        pass

    def _send(self, body, extra=()):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        WRITES.append(self.rfile.read(n))
        self._send(b"ok")

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/oturum":
            ck = self.headers.get("Cookie") or ""
            sid = ck.split("sid=")[1].split(";")[0] if "sid=" in ck else "s%d" % (len(SESS) + 1)
            got = self.headers.get("X-Kaynak")
            if got:
                SESS[sid] = got
            self._send(("<p>" + SESS.get(sid, "") + "</p>").encode(),
                       [("Set-Cookie", "sid=" + sid)])
        elif path.startswith("/depo"):
            self._send(LSPAGE)
        elif path in REDIR:
            self._send(REDIR[path])
        else:
            self._send(WRITER)


@pytest.fixture(scope="module")
def wsrv():
    s = ThreadingHTTPServer(("127.0.0.1", 0), W)
    s.daemon_threads = True
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % s.server_address[1]
    s.shutdown()


@NEEDS_PW
def test_read_only_browser_sends_no_write_request(wsrv, monkeypatch):
    del WRITES[:]
    with confirm.Engine(timeout=8.0) as eng:
        open_out = eng.taint_page(wsrv + "/w?q=1", ["q"])
    assert WRITES, "duzenek yazma istegi uretmiyor"
    assert [o for o in open_out if o.get("verified")]
    del WRITES[:]
    monkeypatch.setattr(confirm, "READ_ONLY", True)
    with confirm.Engine(timeout=8.0, block_media=False, cache=False) as eng:
        out = eng.taint_page(wsrv + "/w?q=1", ["q"])
        blocked = eng.n_write_blocked
    assert WRITES == []
    assert blocked >= 1
    assert [o for o in out if o.get("verified")]


def test_no_post_flag_turns_browser_read_only(monkeypatch):
    from xpars import cli
    monkeypatch.setattr(confirm, "READ_ONLY", False)
    monkeypatch.setattr(cli, "_load_urls", lambda a: [])
    assert cli._main(["-u", "http://127.0.0.1:1/", "--no-post"]) == 2
    assert confirm.READ_ONLY is True
    assert cli._main(["-u", "http://127.0.0.1:1/"]) == 2
    assert confirm.READ_ONLY is False


@NEEDS_PW
def test_unreachable_page_is_not_marked_done(tmp_path):
    from xpars import state
    p = str(tmp_path / "s.jsonl")
    st = state.State(p)
    url = "http://127.0.0.1:9/ulasilamaz"
    s = confirm.run([], [], pages=[{"url": url, "params": ["x"]}], timeout=4,
                    on_page=st.mark_taint, on_page_start=st.mark_taint_start)
    st.close()
    assert s["stalled_pages"], s
    assert s.get("taint_pages_unreached", 0) >= 1
    assert '"l": []' not in open(p, encoding="utf-8").read()
    from xpars import report
    skipped = report.skipped_targets({"findings": [], "dom": [], "confirm": s})
    assert [x for x in skipped if "ulasilamaz" in x["url"]]


@NEEDS_PW
def test_session_bound_header_is_not_called_stored(wsrv):
    SESS.clear()
    f = {"method": "HEADER", "url": wsrv + "/oturum", "param": "X-Kaynak", "context": "html",
         "contexts": ["html"], "working_payloads": ["<svg onload=alert(1)>"]}
    confirm.run([f], [], timeout=6)
    assert f.get("how") not in ("cache-poisoning-execution", "stored-header-execution"), f
    assert not f.get("stored_after")


@NEEDS_PW
def test_stored_source_stays_conditional_on_every_page(wsrv):
    dom = [{"url": wsrv + "/depo%d" % i, "sources": ["localstorage"], "sinks": ["innerhtml"]}
           for i in range(1, 7)]
    confirm.run([], dom, pages=[{"url": d["url"], "params": []} for d in dom], timeout=6)
    hit = [d for d in dom if d.get("verified")]
    assert len(hit) == 6, dom
    assert all(d.get("precondition") == "stored-source" and d.get("severity") != "high"
               for d in hit), [(d.get("precondition"), d.get("severity")) for d in hit]


class _San(HTMLParser):
    ATTRS = ("title", "attributename", "values", "x", "y", "width", "height", "fill")

    def __init__(self, tags, safe):
        super().__init__(convert_charrefs=True)
        self.tags = tags
        self.safe = safe
        self.out = []

    def handle_starttag(self, tag, attrs):
        if tag not in self.tags:
            return
        keep = []
        for k, v in attrs:
            if k.lower() not in self.ATTRS or (self.safe and k.lower() == "values"):
                continue
            v = v or ""
            keep.append('%s="%s"' % (k, _h.escape(v, quote=True) if self.safe
                                     else v.replace('"', "&quot;")))
        self.out.append("<%s%s>" % (tag, (" " + " ".join(keep)) if keep else ""))

    def handle_endtag(self, tag):
        if tag in self.tags:
            self.out.append("</%s>" % tag)

    def handle_data(self, data):
        self.out.append(_h.escape(data, quote=False))


def _sanitize(text, tags, safe):
    p = _San(tags, safe)
    p.feed(text)
    p.close()
    return "".join(p.out)


class P(BaseHTTPRequestHandler):
    hits = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        from urllib.parse import unquote
        path = unquote(self.path.split("?")[0])
        type(self).hits.append(path)
        from urllib.parse import parse_qs, quote as _q
        qs = parse_qs(self.path.split("?", 1)[1]) if "?" in self.path else {}
        key = (qs.get("anahtar") or [""])[0]
        if path in ("/wsayfa", "/wsayfasafe"):
            js = "/w.js" if path == "/wsayfa" else "/wsafe.js"
            raw = ('<html><body><div id=w></div><script src="%s?anahtar=%s"></script>'
                   '</body></html>' % (js, _q(key, safe=""))).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if path in ("/api/oz", "/api/ktp/1", "/api/onr"):
            if path == "/api/oz":
                obj = {"baslik": "Bu hafta", "govde": "<b>412</b> kitap"}
            elif path == "/api/ktp/1":
                obj = {"baslik": "Kitap", "aciklama": "<em>roman</em>"}
            else:
                obj = {"baslik": "Oneriler",
                       "aciklama": (qs.get("q") or [""])[0] + " icin oneriler"}
            raw = json.dumps(obj).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(raw)
            return
        if path in ("/pnl", "/pnlsafe", "/ktp", "/ktpsafe"):
            if path == "/pnl":
                js = ("var v=new URLSearchParams(location.search).get('veri')||'/api/oz';"
                      "fetch(v).then(function(c){return c.json()}).then(function(d){"
                      "document.getElementById('p').innerHTML='<h2>'+d.baslik+'</h2>'+d.govde})")
            elif path == "/pnlsafe":
                js = ("var v=new URLSearchParams(location.search).get('veri');"
                      "v={'/api/oz':'/api/oz'}[v]||'/api/oz';"
                      "fetch(v).then(function(c){return c.json()}).then(function(d){"
                      "document.getElementById('p').innerHTML='<h2>'+d.baslik+'</h2>'+d.govde})")
            else:
                wrap = "encodeURIComponent(id)" if path == "/ktpsafe" else "id"
                js = ("var id=new URLSearchParams(location.search).get('id')||'1';"
                      "fetch('/api/ktp/'+%s).then(function(c){return c.json()}).then("
                      "function(k){document.getElementById('p').innerHTML=k.aciklama})" % wrap)
            raw = ("<html><body><h1>Pano</h1><div id=p></div><script>%s</script>"
                   "</body></html>" % js).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if path in ("/wafw", "/wafwsafe"):
            import re as _re
            v = (qs.get("metin") or [""])[0]
            seen = v[:1024] if path == "/wafw" else v
            bad = _re.search(r"<[a-z/!?%]|&#|\\\\u|%3c", seen, _re.I)
            raw = (b"<html><body><h1>engellendi</h1></body></html>" if bad else
                   ("<html><body><h1>Forum</h1><p>%s</p></body></html>" % v).encode())
            self.send_response(403 if bad else 200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if path in ("/dbl", "/dblsafe"):
            v = (qs.get("q") or [""])[0]
            js = v.replace("\\", "\\\\").replace('"', '\\"').replace("</", "<\\/")
            if path == "/dblsafe":
                js = js.replace("<", "\\u003c")
            raw = ('<html><head><script>window.son = "%s";</script></head><body><h1>Ara</h1>'
                   '<p>sonuc yok</p><form><input name="q" value="%s"><button>Ara</button>'
                   '</form></body></html>' % (js, v.replace('"', "&quot;"))).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if path in ("/spl", "/splsafe"):
            ad = (qs.get("ad") or [""])[0][:15]
            soyad = (qs.get("soyad") or [""])[0][:15]
            if path == "/splsafe":
                ad, soyad = _h.escape(ad, quote=True), _h.escape(soyad, quote=True)
            raw = ("<html><body><h1>Isimlik</h1><p>Sayin %s %s</p></body></html>"
                   % (ad, soyad)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if path in ("/ref", "/refsafe"):
            ref = unquote(self.headers.get("Referer") or "")
            if path == "/refsafe":
                ref = _h.escape(ref, quote=True)
            raw = ("<html><body><h1>Tasindi</h1><p>Geldiginiz sayfa: %s</p></body></html>"
                   % ref).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if path in ("/msg", "/msgsafe"):
            chk = ("if (!/^http:\\/\\/127.0.0.1/.test(o.origin)) return;" if path == "/msg"
                   else "if (o.origin !== location.origin) return;")
            raw = ("<html><body><h1>Widget</h1><div id=\"ileti\"></div><script>"
                   "window.addEventListener('message', function (o) {%s"
                   "var v = o.data; if (typeof v === 'string') { try { v = JSON.parse(v); } "
                   "catch (h) { return; } } if (v && v.tur === 'ileti') "
                   "document.getElementById('ileti').innerHTML = v.metin; });"
                   "</script></body></html>" % chk).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if path in ("/jis", "/jissafe"):
            raw_ad = (parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "",
                               encoding="latin-1").get("ad") or [""])[0]
            cs = (qs.get("cs") or ["utf-8"])[0]
            if path == "/jissafe" and cs.lower() not in ("utf-8", "windows-1254"):
                cs = "utf-8"
            js = raw_ad.replace("\\", "\\\\").replace('"', '\\"').replace("<", "\\u003c")
            raw = ('<html><head><title>Baski</title><script>var baski = "%s";</script></head>'
                   '<body><h1>Baski</h1></body></html>' % js).encode("latin-1", "replace")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=%s" % cs)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if path in ("/acc", "/accsafe"):
            dil = (qs.get("dil") or [""])[0]
            dil = _h.escape(dil, quote=True) if path == "/accsafe" else \
                dil.replace("<", "&lt;").replace(">", "&gt;")
            raw = ('<html><head><link rel="canonical" href="http://ornek.test/sayfa?dil=%s">'
                   '</head><body><h1>Sayfa</h1><p>icerik</p></body></html>' % dil).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if path in ("/san", "/sansvg", "/sansafe"):
            tags = ("b", "i", "p", "svg", "a", "animate", "text", "rect")
            if path != "/sansvg":
                tags += ("noscript",)
            clean = _sanitize((qs.get("metin") or [""])[0], tags, path == "/sansafe")
            raw = ("<html><body><h1>Bio</h1><section>%s</section></body></html>"
                   % clean).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if path in ("/crl", "/crlsafe"):
            ad = (qs.get("ad") or [""])[0]
            if path == "/crlsafe":
                ad = ad.replace("\r", "").replace("\n", "")
            raw = b"<html><body><p>ayar kaydedildi, tercihleriniz bir sonraki ziyarette " \
                  b"hatirlanacak ve liste buna gore siralanacak</p></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Set-Cookie", "ayar=" + ad + "; Path=/")
            self.end_headers()
            self.wfile.write(raw)
            return
        if path in ("/out", "/outsafe"):
            msg = (qs.get("mesaj") or [""])[0]
            if path == "/outsafe":
                msg = _h.escape(msg, quote=True)
            raw = ("<html><body><h1>Cikis</h1><p>%s</p></body></html>" % msg).encode()
            self.send_response(302)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Location", (qs.get("don") or [""])[0])
            self.end_headers()
            self.wfile.write(raw)
            return
        if path in ("/ct", "/ctsafe"):
            tur = (qs.get("tur") or ["text/plain"])[0]
            if path == "/ctsafe":
                tur = "text/plain"
            raw = (qs.get("icerik") or [""])[0].encode()
            self.send_response(200)
            self.send_header("Content-Type", tur + "; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(raw)
            return
        if path in ("/shr", "/shrsafe"):
            q = "'" if path == "/shr" else '\\"'
            raw = ('<html><body><h1>Paylas</h1><p><script>document.write("<a id=%spb%s '
                   'href=%shttps://sosyal.example/p?u=" + location.href + "%s>Paylas</a>");'
                   '</script></p></body></html>' % (q, q, q, q)).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if path in ("/olc", "/olcsafe"):
            ad = (qs.get("ad") or [""])[0]
            if path == "/olcsafe":
                ad = ad.replace("\\", "\\\\")
            ad = ad.replace("'", "\\'").replace("<", "\\x3c")
            raw = ("<html><body><p>olcum</p><script>window.olcum = window.olcum || [];\n"
                   "olcum.push(['olay', '%s']);\n</script></body></html>" % ad).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if path in ("/jsu", "/jsusafe"):
            kod = (qs.get("kod") or [""])[0]
            if path == "/jsusafe":
                kod = kod.replace("%", "%25")
            kod = _h.escape(kod.replace("\\", "\\\\").replace("'", "\\'"), quote=True)
            raw = ('<html><body><a id="ac" href="javascript:ac(\'%s\')">Ac</a>'
                   '<script>function ac(x){}</script></body></html>' % kod).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if path in ("/w.js", "/wsafe.js"):
            val = key if path == "/w.js" else json.dumps(key)[1:-1].replace("<", "\\x3c")
            raw = ('var anahtar = "%s";document.getElementById("w").textContent = anahtar;'
                   % val).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        if path.startswith("/kullanici/"):
            code, body = 200, "<h1>%s</h1>" % path[len("/kullanici/"):]
        elif path.startswith("/guvenli/"):
            code, body = 200, "<h1>%s</h1>" % _h.escape(path[len("/guvenli/"):], quote=True)
        else:
            code, body = 404, "<p>%s yok</p>" % _h.escape(path, quote=True)
        raw = ("<html><body>%s</body></html>" % body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@pytest.fixture(scope="module")
def psrv():
    s = ThreadingHTTPServer(("127.0.0.1", 0), P)
    s.daemon_threads = True
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % s.server_address[1]
    s.shutdown()


def test_path_segment_found_even_when_site_404_escapes(psrv):
    from xpars import http, payloads, scanner
    scanner._PATH_FUTILE.clear()
    c = http.Client(timeout=5, rps=0, adapt=False)
    assert scanner._path_scan_futile(c, psrv + "/kullanici/selin") is True
    del P.hits[:]
    res = scanner.scan(c, [psrv + "/kullanici/selin", psrv + "/kullanici/ali",
                           psrv + "/guvenli/a", psrv + "/guvenli/b"],
                       threads=1, path_scan=True, payloads_list=payloads.DEFAULT)
    hits = [f for f in res["findings"] if f["method"] == "PATH"]
    assert len(hits) == 1, hits
    assert "/kullanici/" in hits[0]["url"] and hits[0]["path_index"] == 2
    assert hits[0].get("working_payloads")
    safe = [h for h in P.hits if h.startswith("/guvenli/")]
    assert len(safe) < 25, len(safe)


@NEEDS_PW
def test_redirect_param_dom_xss_found_and_safe_twins_stay_quiet(wsrv, tmp_path):
    from xpars import cli
    out = str(tmp_path / "r.json")
    urls = tmp_path / "u.txt"
    urls.write_text("\n".join([
        wsrv + "/yon?hedef=https%3A%2F%2Fmagaza.example%2Ftamam",
        wsrv + "/yonsafe?hedef=https%3A%2F%2Fmagaza.example%2Ftamam",
        wsrv + "/gir?sonra=%2Fhesap",
        wsrv + "/girsafe?sonra=%2Fhesap"]) + "\n", encoding="utf-8")
    del WRITES[:]
    rc = cli.main(["--urls", str(urls), "--rps", "0", "-t", "2", "--no-runlog", "--no-adapt",
                   "-o", out])
    assert rc == 0
    data = json.loads(open(out, encoding="utf-8").read())
    ok = {}
    for f in (data.get("dom") or []) + (data.get("findings") or []):
        if f.get("verified"):
            ok[f["url"].split("?")[0].rsplit("/", 1)[1]] = f
    assert "yon" in ok and "magaza.example" in ok["yon"]["poc"], data.get("dom")
    assert "gir" in ok, data.get("dom")
    assert "yonsafe" not in ok and "girsafe" not in ok, ok
    assert WRITES == []


@NEEDS_PW
def test_value_printed_raw_in_loaded_script_file_is_found(psrv, tmp_path):
    from xpars import cli
    out = str(tmp_path / "w.json")
    urls = tmp_path / "u.txt"
    urls.write_text(psrv + "/wsayfa?anahtar=k1\n" + psrv + "/wsayfasafe?anahtar=k1\n",
                    encoding="utf-8")
    rc = cli.main(["--urls", str(urls), "--rps", "0", "-t", "2", "--no-runlog", "--no-adapt",
                   "-o", out])
    assert rc == 0
    data = json.loads(open(out, encoding="utf-8").read())
    ok = [f for f in data.get("findings") or [] if f.get("verified")]
    assert any("/wsayfa?" in f["url"] and f.get("via_script", "").endswith("/w.js")
               for f in ok), data.get("findings")
    assert not any("/wsayfasafe" in f["url"] for f in ok), ok


def test_feedback_ignores_the_empty_stack_file_of_a_run_that_did_not_stall(tmp_path):
    from xpars import feedback
    ok = tmp_path / "20261225-000001_a"
    bad = tmp_path / "20261225-000002_a"
    for d, status in ((ok, "bitti"), (bad, "calisiyor")):
        d.mkdir()
        (d / "calisma.json").write_text(json.dumps({"kod_ozeti": "k1", "durum": status}),
                                        encoding="utf-8")
        (d / "olaylar.jsonl").write_text("", encoding="utf-8")
        (d / "takilma-yigini.txt").write_text("", encoding="utf-8")
    c = feedback.Collector()
    c.feed(str(ok))
    assert sum(c.stacks.values()) == 0
    c.feed(str(bad))
    assert c.stacks[("k1", "dokum bos")] == 1


@NEEDS_PW
def test_percent_encoded_quote_inside_a_javascript_url_is_found(psrv, tmp_path):
    from xpars import cli
    out = str(tmp_path / "j.json")
    urls = tmp_path / "u.txt"
    urls.write_text(psrv + "/jsu?kod=B7\n" + psrv + "/jsusafe?kod=B7\n", encoding="utf-8")
    rc = cli.main(["--urls", str(urls), "--rps", "0", "-t", "2", "--no-runlog", "--no-adapt",
                   "-o", out])
    assert rc == 0
    data = json.loads(open(out, encoding="utf-8").read())
    ok = [f for f in data.get("findings") or [] if f.get("verified")]
    assert any("/jsu?" in f["url"] and f.get("how", "").startswith("browser-execution")
               and "%27" in (f.get("verified_payload") or "") for f in ok), data.get("findings")
    assert not any("/jsusafe" in f["url"] for f in data.get("findings") or []), data["findings"]


@NEEDS_PW
def test_script_string_breakout_closes_the_open_brackets(psrv, tmp_path):
    from xpars import cli
    out = str(tmp_path / "o.json")
    urls = tmp_path / "u.txt"
    urls.write_text(psrv + "/olc?ad=senlik\n" + psrv + "/olcsafe?ad=senlik\n",
                    encoding="utf-8")
    rc = cli.main(["--urls", str(urls), "--rps", "0", "-t", "2", "--no-runlog", "--no-adapt",
                   "-o", out])
    assert rc == 0
    data = json.loads(open(out, encoding="utf-8").read())
    ok = [f for f in data.get("findings") or [] if f.get("verified")]
    assert any("/olc?" in f["url"] and "])" in (f.get("verified_payload") or "")
               for f in ok), data.get("findings")
    assert not any("/olcsafe" in f["url"] for f in ok), ok


def test_js_scan_tracks_brackets_outside_strings_and_comments():
    from xpars import scanner
    stack, q, esc = scanner._js_scan("a.push(['x', {k: \"(\"}, // )\n f(1), 'y")
    assert stack == ["(", "["] and q == "'" and esc is False
    stack, q, esc = scanner._js_scan("init({ad: '")
    assert stack == ["(", "{"] and q == "'"
    assert scanner._js_scan("x = '\\\\")[1:] == ("'", False)
    assert scanner._js_scan("x = '\\")[1:] == ("'", True)


@NEEDS_PW
def test_hash_written_into_a_single_quoted_attribute_is_found(psrv, tmp_path):
    from xpars import cli
    out = str(tmp_path / "s.json")
    urls = tmp_path / "u.txt"
    urls.write_text(psrv + "/shr\n" + psrv + "/shrsafe\n", encoding="utf-8")
    rc = cli.main(["--urls", str(urls), "--rps", "0", "-t", "2", "--no-runlog", "--no-adapt",
                   "-o", out])
    assert rc == 0
    data = json.loads(open(out, encoding="utf-8").read())
    ok = [f for f in data.get("dom") or [] if f.get("verified")]
    assert any(f["url"].endswith("/shr") and f.get("verified_via") == "h"
               and "#'" in (f.get("poc") or "") for f in ok), data.get("dom")
    assert not any("/shrsafe" in f["url"] for f in ok), ok


def test_attribute_only_payload_is_offered_inside_a_quoted_attribute():
    from xpars import domtaint
    pls = domtaint.exploit_payloads("document.write", "u=http://h/p#CANARY&x=1", "CANARY",
                                    "mm", aq="'")
    assert pls[0].startswith("'><img") and pls[1].startswith("'onmouseover='alert(/mm/")
    assert not any(" " in p or "<" in p or '"' in p for p in pls[1:2])
    plain = domtaint.exploit_payloads("document.write", "u=http://h/p#CANARY", "CANARY", "mm")
    assert not any(p.startswith("'onmouseover") for p in plain)


def _scan_pair(psrv, tmp_path, lines, extra=()):
    from xpars import cli
    out = str(tmp_path / "o.json")
    urls = tmp_path / "u.txt"
    urls.write_text("".join(psrv + x + "\n" for x in lines), encoding="utf-8")
    rc = cli.main(["--urls", str(urls), "--rps", "0", "-t", "2", "--no-runlog", "--no-adapt",
                   "-o", out] + list(extra))
    assert rc == 0
    return json.loads(open(out, encoding="utf-8").read()).get("findings") or []


@NEEDS_PW
def test_value_reflected_in_a_header_gets_a_line_break_check_by_default(psrv, tmp_path):
    finds = _scan_pair(psrv, tmp_path, ["/crl?ad=genel", "/crlsafe?ad=genel"])
    assert any("/crl?" in f["url"] and f.get("method") == "CRLF" for f in finds), finds
    assert any("/crl?" in f["url"] and f.get("verified") and f.get("how", "").startswith(
        "browser-execution") and (f.get("transport") or {}).get("k") == "crlf"
        for f in finds), finds
    assert not any("/crlsafe" in f["url"] for f in finds), finds


def test_cookie_name_inside_a_cookie_value_is_not_an_injected_cookie():
    from xpars import crlf
    assert crlf.evaluate("crlf-encoded", None, "enc-m1", "m1",
                         {"Set-Cookie": "ayar=Set-Cookie:enc-m1=1; Path=/"}, "") is None
    assert crlf.evaluate("crlf-encoded", None, "enc-m1", "m1",
                         {"Set-Cookie": "ayar=x, enc-m1=1"}, "")
    assert crlf.evaluate("crlf-setcookie", None, "xpars-m1", "m1",
                         {"Set-Cookie": "xpars-m1=1"}, "")


def test_line_break_body_keeps_its_own_length_only_when_none_was_sent_before():
    from xpars import transport
    with_len, _ = transport.wrap({"k": "crlf", "sep": "%0d%0a", "pre": "a"}, "<b>")
    without, _ = transport.wrap({"k": "crlf", "sep": "%0d%0a", "pre": "a", "cl": False}, "<b>")
    assert "Content-Length" in with_len and "Content-Length" not in without
    assert without.endswith("Content-Type:%20text/html%0d%0a%0d%0a%3Cb%3E")


@NEEDS_PW
def test_redirect_body_is_scanned_once_the_location_can_be_emptied(psrv, tmp_path):
    finds = _scan_pair(psrv, tmp_path, ["/out?don=%2F&mesaj=gorusuruz",
                                        "/outsafe?don=%2F&mesaj=gorusuruz"])
    ok = [f for f in finds if f.get("verified")]
    assert any("/out?don=&" in f["url"] and f.get("param") == "mesaj"
               and (f.get("unmasked") or {}).get("kind") == "redirect" for f in ok), finds
    assert not any("/outsafe" in f["url"] for f in ok), ok


@NEEDS_PW
def test_content_type_taken_from_a_parameter_is_switched_to_html(psrv, tmp_path):
    finds = _scan_pair(psrv, tmp_path, ["/ct?tur=text%2Fplain&icerik=liste",
                                        "/ctsafe?tur=text%2Fplain&icerik=liste"])
    ok = [f for f in finds if f.get("verified")]
    assert any("/ct?tur=text%2Fhtml" in f["url"] and f.get("param") == "icerik"
               and (f.get("unmasked") or {}).get("kind") == "ctype" for f in ok), finds
    assert not any("/ctsafe" in f["url"] for f in ok), ok


@NEEDS_PW
def test_sanitizer_parse_difference_and_animated_link_are_found(psrv, tmp_path):
    finds = _scan_pair(psrv, tmp_path, ["/san?metin=%3Cb%3Eyazar%3C%2Fb%3E",
                                        "/sansvg?metin=%3Cb%3Eyazar%3C%2Fb%3E",
                                        "/sansafe?metin=%3Cb%3Eyazar%3C%2Fb%3E"])
    ok = [f for f in finds if f.get("verified")]
    assert any("/san?" in f["url"] and "<noscript>" in (f.get("verified_payload") or "")
               for f in ok), finds
    assert any("/sansvg?" in f["url"] and "<animate" in (f.get("verified_payload") or "")
               and f.get("trigger") == "interaction" for f in ok), finds
    assert not any("/sansafe" in f["url"] for f in ok), ok


@NEEDS_PW
def test_attribute_injection_into_a_head_element_is_confirmed_by_access_key(psrv, tmp_path):
    finds = _scan_pair(psrv, tmp_path, ["/acc?dil=tr", "/accsafe?dil=tr"])
    ok = [f for f in finds if f.get("verified")]
    assert any("/acc?" in f["url"] and "accesskey=" in (f.get("verified_payload") or "")
               and f.get("trigger") == "interaction" and "erisim tusu" in (f.get("note") or "")
               for f in ok), finds
    assert not any("/accsafe" in f["url"] for f in finds), finds


def _dom_pair(psrv, tmp_path, lines):
    from xpars import cli
    out = str(tmp_path / "o.json")
    urls = tmp_path / "u.txt"
    urls.write_text("".join(psrv + x + "\n" for x in lines), encoding="utf-8")
    rc = cli.main(["--urls", str(urls), "--rps", "0", "-t", "2", "--no-runlog", "--no-adapt",
                   "-o", out])
    assert rc == 0
    return json.loads(open(out, encoding="utf-8").read()).get("dom") or []


@NEEDS_PW
def test_fetch_target_from_the_url_gets_a_json_shaped_attacker_response(psrv, tmp_path):
    dom = _dom_pair(psrv, tmp_path, ["/pnl?veri=%2Fapi%2Foz", "/pnlsafe?veri=%2Fapi%2Foz"])
    ok = [d for d in dom if d.get("verified")]
    assert any("/pnl?" in d["url"] and "fetch" in (d.get("sinks") or [])
               and "JSON" in (d.get("note") or "") for d in ok), dom
    assert not any("/pnlsafe" in d["url"] for d in ok), ok


@NEEDS_PW
def test_fetch_path_traversal_reaches_a_same_origin_json_reflector(psrv, tmp_path):
    from xpars import transport
    transport.JSON_GADGETS.clear()
    dom = _dom_pair(psrv, tmp_path, ["/api/onr?q=roman", "/ktp?id=1", "/ktpsafe?id=1"])
    ok = [d for d in dom if d.get("verified")]
    assert any("/ktp?" in d["url"] and "..%2F" in (d.get("poc") or "")
               and "onr" in (d.get("poc") or "") for d in ok), dom
    assert not any("/ktpsafe" in d["url"] for d in ok), ok


def test_fetch_json_keeps_the_original_shape_and_adds_script_property_names():
    from xpars import domtaint
    body = json.loads(domtaint.fetch_json({"a": "x", "n": 3, "l": [{"t": "y"}]}, ["govde"], "P"))
    assert body["a"] == "P" and body["n"] == 3 and body["l"] == [{"t": "P"}]
    assert body["govde"] == "P" and body["html"] == "P"
    assert json.loads(domtaint.fetch_json(None, [], "P"))["message"] == "P"


@NEEDS_PW
def test_filter_that_reads_only_the_first_kilobyte_is_passed_with_padding(psrv, tmp_path):
    from xpars import adapt, scanner
    adapt.reset()
    scanner._WAF_CUTS.clear()
    scanner._WAF_T.clear()
    scanner._SCOUT_POOLS.clear()
    try:
        finds = _scan_pair(psrv, tmp_path, ["/wafw?metin=selam", "/wafwsafe?metin=selam"])
    finally:
        adapt.reset()
        scanner._WAF_CUTS.clear()
        scanner._WAF_T.clear()
        scanner._SCOUT_POOLS.clear()
    ok = [f for f in finds if f.get("verified")]
    assert any("/wafw?" in f["url"] and (f.get("transport") or {}).get("k") == "pad"
               and (f.get("transport") or {}).get("n", 0) > 1024 for f in ok), finds
    assert not any("/wafwsafe" in f["url"] for f in ok), ok


@NEEDS_PW
def test_script_double_escape_turns_a_later_reflection_into_script(psrv, tmp_path):
    finds = _scan_pair(psrv, tmp_path, ["/dbl?q=roman", "/dblsafe?q=roman"])
    ok = [f for f in finds if f.get("verified")]
    assert any("/dbl?" in f["url"] and (f.get("verified_payload") or "").startswith(
        "<!--<script>") and "cift kacis" in (f.get("note") or "") for f in ok), finds
    assert not any("/dblsafe" in f["url"] for f in ok), ok


@NEEDS_PW
def test_payload_split_over_two_truncated_parameters_is_found(psrv, tmp_path):
    finds = _scan_pair(psrv, tmp_path, ["/spl?ad=selin&soyad=yurt", "/splsafe?ad=selin&soyad=yurt"])
    ok = [f for f in finds if f.get("verified")]
    assert any("/spl?" in f["url"] and f.get("companion") and len(f["verified_payload"]) <= 15
               for f in ok), finds
    assert not any("/splsafe" in f["url"] and (f.get("verified") or f.get("companion"))
                   for f in finds), finds


@NEEDS_PW
def test_decoded_referer_query_is_tried_even_when_the_raw_header_reflects(psrv, tmp_path):
    finds = _scan_pair(psrv, tmp_path, ["/ref", "/refsafe"], extra=["--header-scan"])
    ok = [f for f in finds if f.get("verified")]
    assert any(f["url"].endswith("/ref") and f.get("param") == "Referer"
               and f.get("header_wrap") == "refq" for f in ok), finds
    assert not any("/refsafe" in f["url"] for f in ok), ok


@NEEDS_PW
def test_message_handler_with_an_open_ended_plain_http_origin_check_is_found(psrv, tmp_path):
    dom = _dom_pair(psrv, tmp_path, ["/msg", "/msgsafe"])
    ok = [d for d in dom if d.get("verified")]
    assert any(d["url"].endswith("/msg") and "innerHTML" in (d.get("sinks") or [])
               and "http://127.0.0.1." in (d.get("note") or "") for d in ok), dom
    assert not any("/msgsafe" in d["url"] for d in dom), dom


def test_message_origins_cover_plain_http_and_keep_the_secure_ones_first():
    from xpars import domtaint
    got = domtaint.msg_origins("https://www.example.gov/a", ["partner.com"])
    assert got[0] == "https://xpars-origin.invalid"
    assert got.index("https://partner.com.xpars-origin.invalid") < got.index(
        "http://partner.com.xpars-origin.invalid")
    assert "http://www.example.gov.xpars-origin.invalid" in got
    assert all("xpars" in og for og in got)


@NEEDS_PW
def test_charset_taken_from_a_parameter_is_switched_to_iso_2022_jp(psrv, tmp_path):
    finds = _scan_pair(psrv, tmp_path, ["/jis?ad=ciltli&cs=utf-8", "/jissafe?ad=ciltli&cs=utf-8"])
    ok = [f for f in finds if f.get("verified")]
    assert any("/jis?" in f["url"] and f.get("param") == "ad"
               and (f.get("transport") or {}).get("k") == "jis"
               and (f.get("unmasked") or {}).get("param") == "cs" for f in ok), finds
    assert not any("/jissafe" in f["url"] for f in ok), ok


def test_iso_2022_jp_form_is_offered_only_on_pages_decoded_that_way():
    from xpars import transport
    assert {"k": "jis"} in transport.char_specs("text/html; charset=ISO-2022-JP", "")
    assert {"k": "jis"} in transport.char_specs("text/html", '<meta charset="iso-2022-jp">')
    assert {"k": "jis"} not in transport.char_specs("text/html; charset=utf-8", "")
    assert {"k": "jis"} not in transport.char_specs("text/html", "<html>")
    assert transport.wrap({"k": "jis"}, '";x//') == ("%1b(J%22%3Bx%2F%2F", True)


def test_file_addresses_do_not_use_up_the_page_limit_of_a_host():
    from xpars import confirm
    files = [{"url": "http://h.example/_astro/p%d.js" % i, "params": []} for i in range(30)]
    real = [{"url": "http://h.example/sayfa/%d" % i, "params": []} for i in range(10)]
    got = [p["url"] for p in confirm._pick_pages(files + real, 4)]
    assert got == [p["url"] for p in real[:4]]
    few = [p["url"] for p in confirm._pick_pages(files + real[:2], 8)]
    assert few[:2] == [p["url"] for p in real[:2]]
    assert few[2:] == [p["url"] for p in files[:confirm.ASSET_PAGES]]
    assert len(confirm._pick_pages(files + real, 0)) == 40
    keep = [{"url": "http://h.example/a.js?cb=x", "params": []},
            {"url": "http://h.example/rapor.aspx", "params": []},
            {"url": "http://h.example/cgi/ara.dll", "params": []}]
    assert [p["url"] for p in confirm._pick_pages(keep, 2)] == [keep[1]["url"], keep[2]["url"]]
    assert [p["url"] for p in confirm._pick_pages(keep, 3)][2] == keep[0]["url"]


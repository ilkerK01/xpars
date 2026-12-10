from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from xpars import http, payloads, scanner


class HardHandler(BaseHTTPRequestHandler):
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
        if path == "/casefold":
            v = q.get("q", [""])[0].upper()
            self._send("<html><body><div>" + v + "</div></body></html>")
        elif path == "/shapefilter":
            v = q.get("id", [""])[0]
            if v[:1].isdigit():
                self._send("<html><body>id=" + v + "</body></html>")
            else:
                self._send("<html><body>invalid id</body></html>")
        elif path == "/longattr":
            v = q.get("q", [""])[0].replace("<", "&lt;").replace(">", "&gt;")
            pad = "A" * 400
            self._send('<html><body><input data-pad="' + pad +
                       '" value="' + v + '"></body></html>')
        elif path == "/jsevent":
            v = q.get("q", [""])[0].replace('"', "&quot;")
            self._send('<html><body onload="init(\'' + v +
                       '\')">x</body></html>')
        elif path == "/domdecode":
            self._send("<html><body><div id=o></div><script>"
                       "document.getElementById('o').innerHTML="
                       "decodeURIComponent(location.hash.slice(1));</script></body></html>")
        elif path == "/doublewrite":
            v = q.get("q", [""])[0]
            self._send("<html><body><div>" + v + "</div>"
                       "<textarea>" + v + "</textarea></body></html>")
        else:
            self._send("<html><body>home</body></html>", code=404)


@pytest.fixture(scope="module")
def hard():
    srv = HTTPServer(("127.0.0.1", 0), HardHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d" % srv.server_address[1]
    srv.shutdown()


def _find(base, route, recall):
    c = http.Client(timeout=5)
    res = scanner.scan(c, [base + route], threads=2,
                       payloads_list=payloads.load_full(), recall=recall)
    return res


def _names(res):
    return {f["param"] for f in res["findings"]}


CASES = [
    ("/casefold?q=1", "q", True, "sunucu degeri UPPER yapiyor, marker eslesmez"),
    ("/shapefilter?id=1", "id", True, "yalniz rakamla baslayan deger yansiyor, marker degil"),
    ("/longattr?q=1", "q", True, "400 char attribute sonrasi value, baglam kaymasi"),
    ("/jsevent?q=1", "q", True, "tek-tirnak JS event handler icinde yansima"),
    ("/doublewrite?q=1", "q", True, "ayni deger html + textarea iki yerde"),
]


def test_hard_coverage_matrix(hard):
    rows = []
    gaps = []
    for route, param, exploitable, why in CASES:
        n = _names(_find(hard, route, False))
        r = _names(_find(hard, route, True))
        nf = param in n
        rf = param in r
        rows.append((route, exploitable, nf, rf, why))
        if exploitable and not rf:
            gaps.append((route, why))
    dr = _find(hard, "/domdecode", True)
    dom_hit = any("location.hash" in d.get("sources", []) for d in dr["dom"])

    print("\n=== GENIS KAPSAM MATRISI (ground truth bende) ===")
    print("route | istismar? | normal | recall | not")
    for route, exp, nf, rf, why in rows:
        print("  %-20s exp=%s  normal=%s  recall=%s  (%s)"
              % (route, exp, "BUL" if nf else "KACIR",
                 "BUL" if rf else "KACIR", why))
    print("  %-20s dom_candidate=%s" % ("/domdecode", "EVET" if dom_hit else "HAYIR"))
    print("TESPIT EDILEN EKSIKLER (recall dahil kacan istismar):")
    if gaps:
        for route, why in gaps:
            print("  - %s  (%s)" % (route, why))
    else:
        print("  YOK")

    assert dom_hit, "DOM-decode route DOM adayi olarak bile gorulmedi"


def test_recall_catches_casefolded_reflection(hard):
    nres = _find(hard, "/casefold?q=1", False)
    normal = _names(nres)
    recall = _names(_find(hard, "/casefold?q=1", True))
    assert "q" in normal, "normal case-fold yansimayi KACIRDI"
    assert "q" in recall, "recall case-fold yansimayi KACIRDI"
    qf = [f for f in nres["findings"] if f["param"] == "q"]
    assert qf and qf[0]["confidence"] != "confirmed", \
        "case-fold yansima confirmed olmamali (payload buyuk harfte calismaz)"


def test_recall_catches_shape_filtered_reflection(hard):
    normal = _names(_find(hard, "/shapefilter?id=1", False))
    recall = _names(_find(hard, "/shapefilter?id=1", True))
    assert "id" in normal, "normal sekil-filtreli yansimayi KACIRDI"
    assert "id" in recall, "recall sekil-filtreli yansimayi KACIRDI"

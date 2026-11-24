from __future__ import annotations

from xpars import http, payloads, scanner

EXPLOITABLE = {
    "/reflect?q=1": "q",
    "/attr?x=1": "x",
    "/sqattr?q=1": "q",
    "/sqscript?q=1": "q",
    "/comment?q=1": "q",
    "/textarea?q=1": "q",
    "/title?q=1": "q",
    "/style?q=1": "q",
    "/hrefjs?q=1": "q",
    "/greet?name=1": "name",
}

SAFE = {
    "/safe?q=1": "q",
    "/escattr?q=1": "q",
}


def _params(server, route, recall):
    client = http.Client(timeout=5)
    res = scanner.scan(client, [server + route], threads=2,
                       payloads_list=payloads.DEFAULT, recall=recall)
    return res["findings"]


def _names(finds):
    return {f["param"] for f in finds}


def test_differential_recall_vs_normal(server):
    report = []
    new_true_positive = []
    normal_misses = []

    for route, param in EXPLOITABLE.items():
        n = _params(server, route, False)
        r = _params(server, route, True)
        nn, rn = _names(n), _names(r)
        assert nn <= rn, "no-loss ihlali %s: normal %s recall %s" % (route, nn, rn)
        assert param in rn, "no-miss ihlali (recall) %s param=%s" % (route, param)
        if param not in nn:
            normal_misses.append(route)
        if param in rn and param not in nn:
            new_true_positive.append(route)
        report.append((route, len(n), len(r)))

    safe_fp = []
    for route, param in SAFE.items():
        n = _params(server, route, False)
        r = _params(server, route, True)
        assert _names(n) == set() or param not in _names(n), \
            "normal guvenli route'u isaretledi %s" % route
        for f in r:
            assert f.get("confidence") != "confirmed", \
                "recall guvenli route'u CONFIRMED etti %s" % route
            assert f.get("severity") in ("low", "info"), \
                "recall guvenli route'ta yuksek severity %s: %s" % (route, f.get("severity"))
        if param in _names(r):
            safe_fp.append(route)

    print("\n=== BAGIMSIZ DIFERANSIYEL (ground truth = sunucu davranisi) ===")
    print("istismar route: normal_bulgu / recall_bulgu")
    for route, nc, rc in report:
        print("  %-22s %d / %d" % (route, nc, rc))
    print("normal'in KACIRDIGI istismar route'lari: %s"
          % (normal_misses or "YOK"))
    print("recall'in normal'e gore YENI GERCEK pozitifi: %s"
          % (new_true_positive or "YOK"))
    print("recall'in guvenli route'larda FP'si: %s" % (safe_fp or "YOK"))


def test_recall_catches_error_page_reflection_normal_misses(server):
    normal = _names(_params(server, "/wafblock?q=1", False))
    recall = _names(_params(server, "/wafblock?q=1", True))
    assert "q" not in normal, "normal 403 yansimayi yakaladi, ground truth yanlis"
    assert "q" in recall, "recall 403 yansimayi KACIRDI (B testi gecemedi)"

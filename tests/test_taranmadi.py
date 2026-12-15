from __future__ import annotations

from xpars import report, scanner
from xpars.state import job_key


class _DeadClient:
    timeout = 10.0

    def get(self, url, **kw):
        raise ConnectionError("down")


class _FakeState:
    def __init__(self, preset):
        self.nf = dict(preset)
        self.marked = []

    def mark_netfail(self, k):
        self.nf[k] = self.nf.get(k, 0) + 1
        return self.nf[k]

    def mark(self, k, finds):
        self.marked.append((k, finds))


def test_net_fail_limit_erisilemezse_gorunur_give_up():
    item = "http://dead.host/?a=1"
    st = _FakeState({job_key("GET", item): 1})
    stats = {}
    scanner._net_fail_limit(_DeadClient(), st, [item], set(), 5, stats,
                            payloads_list=["x"], evade=False, recall=False)
    assert stats.get("net_given_up") == 1
    assert item in stats.get("net_given_up_hosts", [])
    assert (job_key("GET", item), []) in st.marked


def test_net_fail_limit_esik_altinda_birakilmaz():
    item = "http://slow.host/?b=2"
    st = _FakeState({})
    stats = {}
    scanner._net_fail_limit(_DeadClient(), st, [item], set(), 5, stats,
                            payloads_list=["x"])
    assert "net_given_up" not in stats
    assert st.marked == []


def test_bulgu_takildi_listeye_girer():
    result = {"findings": [
        {"url": "http://a/x", "param": "q", "verify_skip": "tarayici takildi, sayfa atlandi"},
    ], "dom": []}
    items = report.skipped_targets(result)
    assert len(items) == 1
    assert items[0]["tur"] == "bulgu"
    assert items[0]["url"] == "http://a/x"


def test_probe_blocked_listeye_girer():
    result = {"findings": [{"url": "http://a/y", "param": "p", "probe_blocked": True}],
              "dom": []}
    items = report.skipped_targets(result)
    assert len(items) == 1
    assert "WAF" in items[0]["neden"]


def test_dogrulanan_bulgu_listeye_girmez():
    result = {"findings": [{"url": "http://a/z", "param": "q", "verified": True}],
              "dom": []}
    assert report.skipped_targets(result) == []


def test_coktu_ve_atlandi_damgalari():
    result = {"findings": [
        {"url": "http://a/1", "verify_skip": "tarayici coktu, sayfa yeniden denenecek"},
    ], "dom": [
        {"url": "http://a/2", "sources": ["hash"], "verify_skip": "bu sayfada tarayici takildi, atlandi"},
    ]}
    items = report.skipped_targets(result)
    turler = sorted(i["tur"] for i in items)
    assert turler == ["bulgu", "dom"]


def test_dom_sayfa_stalled_pages():
    result = {"findings": [], "dom": [],
              "confirm": {"stalled_pages": ["http://a/slow"]}}
    items = report.skipped_targets(result)
    assert len(items) == 1
    assert items[0]["tur"] == "dom-sayfa"


def test_net_given_up_host():
    result = {"findings": [], "dom": [],
              "coverage": {"net_given_up_hosts": ["http://dead.host/?a=1"]}}
    items = report.skipped_targets(result)
    assert len(items) == 1
    assert items[0]["tur"] == "host"
    assert "ag hatasi" in items[0]["neden"]


def test_waf_blocked_params():
    result = {"findings": [], "dom": [],
              "coverage": {"waf_blocked_params": [{"url": "http://a/w", "param": "s"}]}}
    items = report.skipped_targets(result)
    assert len(items) == 1
    assert items[0]["tur"] == "param"
    assert items[0]["param"] == "s"


def test_tekrar_atilmaz():
    result = {"findings": [
        {"url": "http://a/x", "param": "q", "verify_skip": "tarayici takildi"},
        {"url": "http://a/x", "param": "q", "verify_skip": "tarayici takildi"},
    ], "dom": []}
    assert len(report.skipped_targets(result)) == 1


def test_bos_result_bos_liste():
    assert report.skipped_targets({"findings": [], "dom": []}) == []
    assert report.skipped_targets({}) == []


def test_skipped_text_bicim():
    items = [{"tur": "host", "url": "http://d/", "param": None, "neden": "ag hatasi"},
             {"tur": "bulgu", "url": "http://a/x", "param": "q", "neden": "takildi"}]
    txt = report.skipped_text(items)
    assert "TARANAMAYAN" in txt
    assert "[host] http://d/ -> ag hatasi" in txt
    assert "[bulgu] http://a/x param=q -> takildi" in txt


def test_html_taranamayan_bolumu_kosullu():
    skip = {"findings": [{"url": "http://a/x", "param": "q", "context": "html",
                          "verify_skip": "tarayici takildi, atlandi"}],
            "dom": []}
    html = report.to_html(skip, "hedef")
    assert "TARANAMAYAN" in html
    assert "elle incele" in html

    clean = {"findings": [{"url": "http://a/x", "param": "q", "context": "html",
                           "verified": True, "severity": "high"}],
             "dom": []}
    html2 = report.to_html(clean, "hedef")
    assert "TARANAMAYAN" not in html2

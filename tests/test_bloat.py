from __future__ import annotations

import json
import os

from xpars import cli, http, scanner, state as st

JS = "var v = location.hash.slice(1); document.getElementById('o').innerHTML = v;"
PAGE = ("<html><body><div id=o></div><script src=\"/app.js\"></script>"
        "<script>document.write(location.search)</script></body></html>")


class _R:
    def __init__(self, text, ctype):
        self.text = text
        self.status_code = 200
        self.headers = {"Content-Type": ctype}


class _Site:
    def __init__(self):
        self.calls = []

    def get(self, url, **kw):
        self.calls.append(url)
        if url.endswith("/app.js"):
            return _R(JS, "application/javascript")
        return _R(PAGE, "text/html")


def _script_hits(out, host):
    return [d for d in out if d.get("script") and ("//%s/" % host) in d["url"]]


def test_dom_pass_keeps_shared_script_hit_once_per_host():
    urls = ["http://a.test/p%d" % i for i in range(5)] + ["http://b.test/p1"]
    out = scanner._dom_pass(_Site(), urls)
    one = scanner._dom_pass(_Site(), ["http://a.test/p0"])
    a_hits = _script_hits(out, "a.test")
    assert a_hits, "script ipucu hic uretilmedi, test gecersiz"
    assert len(a_hits) == len(_script_hits(one, "a.test"))
    assert {d["url"] for d in a_hits} == {"http://a.test/p0"}
    assert len(_script_hits(out, "b.test")) == len(a_hits)
    inline_pages = {d["url"] for d in out if not d.get("script")}
    assert inline_pages == set(urls)
    keys = [st.dom_key(d) for d in out if st.dom_key(d)]
    assert len(keys) == len(set(keys))


def _bloated(n_pages):
    dom = []
    for i in range(n_pages):
        for sink in ("innerHTML", "document.write"):
            dom.append({"url": "http://a.test/p%d" % i, "script": "http://a.test/app.js",
                        "sources": ["location.hash"], "sinks": [sink], "how": "static-sink-lead",
                        "verified": False, "severity": "info", "params": ["q", "id"]})
        dom.append({"url": "http://a.test/p%d" % i, "sources": ["location.search"],
                    "sinks": ["document.write"], "how": "static-sink-lead",
                    "verified": False, "severity": "info", "params": []})
    return dom


def _write_state(path, dom):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(json.dumps({"t": "job", "k": "GET http://a.test/?q=1"}) + "\n")
        fh.write(json.dumps({"t": "taint-start", "k": "http://a.test/p1"}) + "\n")
        fh.write(json.dumps({"t": "dompass", "d": dom, "p": [{"url": "http://a.test/p0"}]})
                 + "\n")
        fh.write(json.dumps({"t": "job", "k": "GET http://a.test/?q=2"}) + "\n")
        fh.write(json.dumps({"t": "waf-retry", "k": "http://a.test/?q=3", "p": ["q"]}) + "\n")


def test_state_compacts_bloated_dompass_and_rewrites_file(tmp_path, monkeypatch):
    monkeypatch.setattr(st, "COMPACT_MIN", 1)
    p = str(tmp_path / "s.jsonl")
    _write_state(p, _bloated(300))
    original = open(p, "rb").read()
    s = st.State(p, resume=True)
    assert len(s.dompass[0]) == 2 + 300
    assert s.done == {"GET http://a.test/?q=1", "GET http://a.test/?q=2"}
    assert "http://a.test/p1" in s.stalled
    assert s.waf_retry == {"http://a.test/?q=3": ["q"]}
    assert s.compacted[0] == 900 and s.compacted[1] == 302
    assert s.compacted[3] < s.compacted[2]
    s.mark("GET http://a.test/?q=4", [])
    s.close()
    assert open(p + ".eski", "rb").read() == original
    assert not os.path.exists(p + ".tmp")
    lines = [json.loads(x) for x in open(p, encoding="utf-8") if x.strip()]
    assert sum(1 for r in lines if r["t"] == "dompass") == 1
    s2 = st.State(p, resume=True)
    assert s2.compacted is None
    assert len(s2.dompass[0]) == 302
    assert s2.dompass[1] == [{"url": "http://a.test/p0"}]
    assert "GET http://a.test/?q=4" in s2.done
    assert s2.stalled == s.stalled
    s2.close()


def test_state_without_duplicates_is_not_rewritten(tmp_path, monkeypatch):
    monkeypatch.setattr(st, "COMPACT_MIN", 1)
    p = str(tmp_path / "s.jsonl")
    _write_state(p, _bloated(1))
    before = open(p, "rb").read()
    s = st.State(p, resume=True)
    s.close()
    assert s.compacted is None
    assert open(p, "rb").read() == before
    assert not os.path.exists(p + ".eski")


def test_small_bloat_below_threshold_compacts_in_memory_only(tmp_path):
    p = str(tmp_path / "s.jsonl")
    _write_state(p, _bloated(20))
    before = open(p, "rb").read()
    s = st.State(p, resume=True)
    s.close()
    assert len(s.dompass[0]) == 22
    assert s.compacted is None
    assert open(p, "rb").read() == before


def test_net_failed_target_given_up_after_two_runs_with_network_up(server, tmp_path):
    dead = "http://localhost:9/?a=1"
    good = server + "/safe?q=1"
    p = str(tmp_path / "s.jsonl")
    c = http.Client(timeout=3)
    s = st.State(p)
    r1 = scanner.scan(c, [dead, good], payloads_list=["<x>"], threads=1, state=s)
    s.close()
    assert r1["coverage"]["net_fail"] == 1
    s = st.State(p, resume=True)
    assert "GET " + good in s.done
    assert "GET " + dead not in s.done
    assert s.netfail == {"GET " + dead: 1}
    r2 = scanner.scan(c, [dead, good], payloads_list=["<x>"], threads=1, state=s)
    s.close()
    assert r2["coverage"].get("net_given_up") == 1
    s = st.State(p, resume=True)
    assert "GET " + dead in s.done
    r3 = scanner.scan(c, [dead, good], payloads_list=["<x>"], threads=1, state=s)
    s.close()
    assert r3["coverage"]["net_fail"] == 0


def test_net_fail_not_counted_when_whole_network_is_down(tmp_path):
    class _Dead:
        def get(self, url, **kw):
            raise OSError("ag yok")

    p = str(tmp_path / "s.jsonl")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(json.dumps({"t": "job", "k": "GET http://other.test/?b=1"}) + "\n")
    for _ in range(3):
        s = st.State(p, resume=True)
        scanner.scan(_Dead(), ["http://127.0.0.1:9/?a=1"], payloads_list=["<x>"], threads=1,
                     state=s)
        s.close()
    s = st.State(p, resume=True)
    s.close()
    assert s.netfail == {}
    assert "GET http://127.0.0.1:9/?a=1" not in s.done


def test_confirm_progress_does_not_rewrite_report_every_page(monkeypatch, tmp_path):
    writes = []
    real = cli.report.to_json

    def counting(result, *a, **kw):
        writes.append(1)
        return real(result, *a, **kw)

    def fake_scan(client, targets, *a, **kw):
        return {"findings": [], "dom": [], "dom_pages": [], "blind_sent": [],
                "interrupted": False, "coverage": {"get_targets": 1}}

    def fake_run(findings, dom, **kw):
        for i in range(40):
            kw["on_progress"]({"url": "http://a.test/%d" % i, "verified": False})
        kw["on_progress"]({"url": "http://a.test/v", "verified": True})
        return {"supported": True, "confirmed": 0, "candidates": 0, "dom_confirmed": 0,
                "dom_candidates": 0}

    monkeypatch.setattr(cli.report, "to_json", counting)
    monkeypatch.setattr(cli.scanner, "scan", fake_scan)
    monkeypatch.setattr(cli.confirm, "run", fake_run)
    monkeypatch.setattr(cli.confirm, "available", lambda: True)
    out = str(tmp_path / "o.json")
    code = cli.main(["-u", "http://127.0.0.1:9/?a=1", "--confirm", "--no-waf", "--no-runlog",
                     "-o", out])
    assert code == 0
    assert len(writes) == 2
    assert os.path.exists(out)


def test_dompass_in_other_formats_and_truncated_line(tmp_path):
    dom = _bloated(3)
    p = str(tmp_path / "a.jsonl")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(json.dumps({"d": dom, "t": "dompass", "p": [{"url": "u"}]},
                            separators=(",", ":")) + "\n")
    s = st.State(p, resume=True)
    s.close()
    assert len(s.dompass[0]) == 2 + 3
    assert s.dompass[1] == [{"url": "u"}]
    p2 = str(tmp_path / "b.jsonl")
    line = json.dumps({"t": "dompass", "d": dom, "p": []})
    with open(p2, "w", encoding="utf-8") as fh:
        fh.write(json.dumps({"t": "job", "k": "GET http://a.test/?q=1"}) + "\n")
        fh.write(line[: len(line) // 2])
    s2 = st.State(p2, resume=True)
    s2.mark("GET http://a.test/?q=2", [])
    s2.close()
    assert s2.dompass is None
    s3 = st.State(p2, resume=True)
    s3.close()
    assert s3.done == {"GET http://a.test/?q=1", "GET http://a.test/?q=2"}


def test_load_dompass_matches_full_parse():
    dom = _bloated(50) + ["x", 3, {"url": "http://a.test/z", "script": "s.js"}]
    line = json.dumps({"t": "dompass", "d": dom, "p": [{"url": "p"}]})
    got, pages, n = st.load_dompass(line + "\n")
    assert n == len(dom)
    assert got == st.compact_dom(dom)
    assert pages == [{"url": "p"}]
    empty, pages2, n2 = st.load_dompass(json.dumps({"t": "dompass", "d": [], "p": []}))
    assert (empty, pages2, n2) == ([], [], 0)


def test_waf_probe_runs_once_per_state(monkeypatch, tmp_path):
    probes = []

    def fake_fp(client, url):
        probes.append(url)
        return {"wafs": ["x"], "blocked": False, "csp": {"blocks_inline": True}}

    def fake_scan(client, targets, *a, **kw):
        return {"findings": [], "dom": [], "dom_pages": [], "blind_sent": [],
                "interrupted": False, "coverage": {"get_targets": 1}}

    monkeypatch.setattr(cli.waf, "fingerprint_host", fake_fp)
    monkeypatch.setattr(cli.scanner, "scan", fake_scan)
    sp = str(tmp_path / "s.jsonl")
    common = ["-u", "http://127.0.0.1:9/?a=1", "--no-confirm", "--no-runlog", "--state", sp]
    out1 = str(tmp_path / "o1.json")
    assert cli.main(common + ["-o", out1]) == 0
    assert len(probes) == 1
    out2 = str(tmp_path / "o2.json")
    assert cli.main(common + ["-o", out2, "--resume"]) == 0
    assert len(probes) == 1
    w1 = json.load(open(out1, encoding="utf-8"))["wafs"]
    w2 = json.load(open(out2, encoding="utf-8"))["wafs"]
    assert w2 == w1 == [{"host": "127.0.0.1", "detected": ["x"], "blocked": False,
                         "csp": {"blocks_inline": True}}]

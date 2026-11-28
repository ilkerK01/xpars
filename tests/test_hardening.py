from __future__ import annotations

from xpars import detect, http, scanner


def test_dedup_findings_merges_working():
    a = {"method": "GET", "url": "u", "param": "q", "context": "html",
         "working_payloads": ["x"]}
    b = {"method": "GET", "url": "u", "param": "q", "context": "html",
         "working_payloads": ["y"]}
    out = scanner.dedup_findings([a, b])
    assert len(out) == 1
    assert set(out[0]["working_payloads"]) == {"x", "y"}


def test_dedup_keeps_distinct_contexts():
    a = {"method": "GET", "url": "u", "param": "q", "context": "html",
         "working_payloads": []}
    b = {"method": "GET", "url": "u", "param": "q", "context": "attribute",
         "working_payloads": []}
    assert len(scanner.dedup_findings([a, b])) == 2


def test_findings_have_severity_and_how(server):
    result = scanner.scan(http.Client(timeout=5), [server + "/reflect?q=1"], threads=2)
    assert result["findings"]
    for f in result["findings"]:
        assert f["severity"] in ("critical", "high", "medium", "low")
        assert "how" in f
        assert f["verified"] is False


def test_json_reflection_working_not_confirmed():
    refs = [{"context": "json_reflection", "confirmed": False, "index": 0,
             "score": 44}]
    cmap = {c: True for c in detect.PROBE_TAIL}
    f = scanner._finding("GET", "http://h/a?q=1", "q", refs, cmap,
                         ['"><svg onload=alert(1)>'], 200,
                         '{"q":"\"><svg onload=alert(1)>"}', "xq1qx")
    assert f["severity"] == "medium"
    assert f["confidence"] == "non-executable"


def test_encoded_angle_only_not_confirmed():
    refs = [{"context": "encoded", "confirmed": False, "index": 0, "score": 12}]
    cmap = {c: (c == ">") for c in detect.PROBE_TAIL}
    f = scanner._finding("GET", "http://h/a?url=1", "url", refs, cmap,
                         ["Script>/*"], 200, 'value="x&lt;>Script>/*"', "xq1qx")
    assert f["severity"] == "low"
    assert f["confidence"] == "reflected"


def test_html_working_still_confirmed():
    refs = [{"context": "html", "confirmed": True, "index": 0, "score": 100}]
    cmap = {c: True for c in detect.PROBE_TAIL}
    f = scanner._finding("GET", "http://h/a?q=1", "q", refs, cmap,
                         ['"><svg onload=alert(1)>'], 200,
                         '<div>"><svg onload=alert(1)></div>', "xq1qx")
    assert f["severity"] == "high"
    assert f["confidence"] == "confirmed"

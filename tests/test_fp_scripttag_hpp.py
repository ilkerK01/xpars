from urllib.parse import urlsplit, parse_qsl

from xpars import confirm, detect, params, scanner

DQ = '"'
SQ = "'"


def test_script_tag_src_attribute_not_landed():
    body = "<html><script src=" + DQ + "https://cdn.x/a.js?d=" + DQ + ";alert(1)//" + DQ \
        + "></script></html>"
    assert detect.payload_lands(body, DQ + ";alert(1)//", "script") is False


def test_script_tag_src_attribute_single_quote_not_landed():
    body = "<html><script src=" + SQ + "https://cdn.x/a.js?d=" + SQ + ";alert(1)//" + SQ \
        + "></script></html>"
    assert detect.payload_lands(body, SQ + ";alert(1)//", "script") is False


def test_real_inline_script_break_still_lands():
    body = "<html><script>var x=" + DQ + DQ + ";alert(1)//" + DQ + ";</script></html>"
    assert detect.payload_lands(body, DQ + ";alert(1)//", "script") is True


def test_script_tag_src_body_classified_non_executable():
    mk = "xq11223344qx"
    body = "<html><script src=" + DQ + "https://cdn.x/a.js?d=" + mk + DQ + "></script></html>"
    refs = detect.reflections(body, mk, "text/html")
    assert refs and refs[0]["context"] in detect_NON_EXEC


detect_NON_EXEC = ("json_reflection", "encoded", "none")


def test_set_param_pollute_last():
    assert params.set_param_pollute("http://h/p?a=1&b=2", "a", "<svg>", "last") \
        == "http://h/p?a=1&a=%3Csvg%3E&b=2"


def test_set_param_pollute_first():
    assert params.set_param_pollute("http://h/p?a=1", "a", "<svg>", "first") \
        == "http://h/p?a=%3Csvg%3E&a=1"


def test_set_param_pollute_new_param():
    assert params.set_param_pollute("http://h/p", "x", "<svg>", "last") \
        == "http://h/p?x=%3Csvg%3E"


def test_set_param_pollute_encodes_like_set_param():
    url = "http://h/s?q=1"
    payload = '"><svg onload=alert(1)>'
    poll = params.set_param_pollute(url, "q", payload, "last")
    assert parse_qsl(urlsplit(poll).query, keep_blank_values=True) \
        == [("q", "1"), ("q", payload)]
    assert "<svg" not in poll
    assert "%3Csvg" in poll


def test_set_param_pollute_ampersand_hash_payload_survives():
    url = "http://h/s?q=1"
    payload = "&#39;-alert(1)-&#39;"
    poll = params.set_param_pollute(url, "q", payload, "last")
    assert urlsplit(poll).fragment == ""
    pairs = parse_qsl(urlsplit(poll).query, keep_blank_values=True)
    assert ("q", payload) in pairs


class _R:
    def __init__(self, text, code=200, ct="text/html"):
        self.text = text
        self.status_code = code
        self.headers = {"Content-Type": ct}


class _DupReflectClient:
    timeout = 10.0

    def get(self, url):
        vals = [v for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True)
                if k == "q"]
        if len(vals) >= 2:
            return _R("<html><div>" + vals[-1] + "</div></html>")
        if len(vals) == 1:
            return _R("<html>request blocked by security policy</html>")
        return _R("<html></html>")


def test_hpp_off_misses_duplicate_only_reflection():
    finds, _ = scanner.scan_url(_DupReflectClient(), "http://h/s?q=1", hpp=False)
    assert finds == []


def test_hpp_on_catches_duplicate_only_reflection():
    finds, _ = scanner.scan_url(_DupReflectClient(), "http://h/s?q=1", hpp=True)
    assert len(finds) == 1
    assert finds[0]["param"] == "q"
    assert finds[0].get("hpp") in ("last", "first")
    assert "hpp" in finds[0].get("how", "")


def test_downgrade_unverified_only_touches_browser_rejected():
    fs = [{"confidence": "confirmed", "verified": False},
          {"confidence": "confirmed", "verified": True},
          {"confidence": "confirmed", "verify_skip": "tarayici takildi"},
          {"confidence": "reflected"}]
    n = confirm.downgrade_unverified(fs, True)
    assert n == 1
    assert fs[0]["confidence"] == "unconfirmed"
    assert fs[1]["confidence"] == "confirmed"
    assert fs[2]["confidence"] == "confirmed"
    assert fs[3]["confidence"] == "reflected"


def test_downgrade_noop_when_confirm_unsupported():
    fs = [{"confidence": "confirmed", "verified": False}]
    assert confirm.downgrade_unverified(fs, False) == 0
    assert fs[0]["confidence"] == "confirmed"

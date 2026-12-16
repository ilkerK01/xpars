from xpars import cli, detect, domtaint, payloads


def test_discover_default_on():
    a = cli.build_parser().parse_args(["--get", "-u", "http://x/?a=1"])
    assert a.discover is True


def test_no_discover_flag_disables():
    a = cli.build_parser().parse_args(["--get", "-u", "http://x/?a=1", "--no-discover"])
    assert a.discover is False


def test_html_sink_includes_mxss_payloads():
    out = domtaint.exploit_payloads("innerHTML", "<div>CANARY</div>", "CANARY", "m1")
    joined = " ".join(out)
    assert "</noscript>" in joined
    assert any("mtext" in p for p in out)
    assert any("</title>" in p for p in out)


def test_html_sink_still_has_basic_payloads():
    out = domtaint.exploit_payloads("innerHTML", "<div>CANARY</div>", "CANARY", "m1")
    assert any(p.startswith("<img src=x onerror=") for p in out)
    assert any(p.startswith("<svg onload=") for p in out)


def test_js_and_url_sinks_unaffected_by_mxss():
    js = domtaint.exploit_payloads("eval", "x=CANARY", "CANARY", "m1")
    assert all("</noscript>" not in p for p in js)
    url = domtaint.exploit_payloads("location", "CANARY", "CANARY", "m1")
    assert all(p.startswith(("javascript:", "data:")) for p in url)


TMPL_BACKTICK = "<script>var x = `%s`;</script>"


def test_template_literal_exec_lands():
    p = "${alert(1)}"
    assert detect.payload_lands(TMPL_BACKTICK % p, p, "script") is True


def test_template_literal_without_exec_not_landed():
    p = "${foo}"
    assert detect.payload_lands(TMPL_BACKTICK % p, p, "script") is False


def test_template_literal_payloads_present_in_script_context():
    joined = " ".join(payloads.CONTEXT_PAYLOADS["script"])
    assert "${alert(1)}" in joined

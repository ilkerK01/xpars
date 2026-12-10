from xpars import confirm, detect, payloads, refine, stored, waf


class _Resp:
    def __init__(self, code, body, headers=None):
        self.status_code = code
        self._body = body
        self.headers = headers or {}

    @property
    def text(self):
        return self._body


def test_ascii_lower_length_preserved_turkish():
    b = "İstanbul İletişim " + "xqdeadbeefqx"
    assert len(detect._ascii_lower(b)) == len(b)


def test_casefold_index_aligned_turkish_body():
    mk = "xqdeadbeefqx"
    body = "<div>İletişim İstanbul " + mk.upper() + "'\"<></div>"
    idx = detect._all_indices(body, mk, ci=True)
    assert idx
    assert body[idx[0]:idx[0] + len(mk)].lower() == mk


def test_script_escaped_quote_not_break():
    esc = '<script>var q="x\\";alert(1)//";y()</script>'
    assert detect._script_quote_breaks(esc, '";alert(1)//') is False


def test_script_raw_quote_breaks():
    raw = '<script>var q="";alert(1)//";y()</script>'
    assert detect._script_quote_breaks(raw, '";alert(1)//') is True


def test_script_quoteless_breaks():
    body = "<script>var a=1;alert(1)//;b()</script>"
    assert detect._script_quote_breaks(body, "1;alert(1)//") is True


def test_script_template_literal_breaks():
    body = "<script>var a=`${alert(1)}`;b()</script>"
    assert detect._script_quote_breaks(body, "${alert(1)}") is True


def test_svg_document_is_executable():
    mk = "xqdeadbeefqx"
    body = '<svg xmlns="http://www.w3.org/2000/svg"><text>' + mk + "<></text></svg>"
    reflected, context, confirmed = detect.reflection(body, mk, "image/svg+xml")
    assert reflected is True
    assert confirmed is True


def test_generic_xml_not_executable():
    mk = "xqdeadbeefqx"
    body = "<root>" + mk + "<></root>"
    reflected, context, confirmed = detect.reflection(body, mk, "application/xml")
    assert reflected is True
    assert confirmed is False


def test_routing_param_string_values_kept():
    out = refine.refine(["http://h/a?page=home&q=1", "http://h/a?page=profile&q=1"])
    assert len(out) == 2


def test_routing_param_numeric_collapses():
    out = refine.refine(["http://h/b?page=1&q=1", "http://h/b?page=2&q=1"])
    assert len(out) == 1


def test_nonrouting_value_collapses():
    out = refine.refine(["http://h/c?id=1", "http://h/c?id=2", "http://h/c?id=3"])
    assert len(out) == 1


def test_waf_blocks_short_200_reject_page():
    r = _Resp(200, "<html><body>Request Rejected. Reference #42</body></html>")
    assert waf.blocked(r) is True


def test_waf_does_not_block_legit_cdn_cgi_page():
    body = ('<html><body><a href="/cdn-cgi/l/email-protection">mail</a>'
            + ("x" * 200) + "</body></html>")
    r = _Resp(200, body)
    assert waf.blocked(r) is False


def test_junk_keeps_json_param_url():
    out = refine.refine(['http://h/s?filter={"a":1}'])
    assert len(out) == 1


def test_svg_with_query_kept():
    out = refine.refine(["http://h/chart.svg?title=x"])
    assert len(out) == 1


def test_entity_scheme_lands_in_uri():
    body = '<a href="&#106;avascript:alert(1)">x</a>'
    assert detect.payload_lands(body, "&#106;avascript:alert(1)", "uri") is True


def test_html_bare_quote_does_not_land():
    body = "<div>'-alert(1)-'</div>"
    assert detect.payload_lands(body, "'-alert(1)-'", "html") is False


def test_html_tag_lands():
    body = "<div><svg onload=alert(1)></div>"
    assert detect.payload_lands(body, "<svg onload=alert(1)>", "html") is True


def test_dom_source_react_usesearchparams():
    assert "usesearchparams" in detect.SOURCES


def test_dom_source_vue_route():
    assert "$route.query" in detect.SOURCES


def test_encoded_context_has_url_encoded_payloads():
    enc = payloads.CONTEXT_PAYLOADS["encoded"]
    assert any(p.startswith("%3C") for p in enc)


def test_payload_signature_entity_scheme():
    _, _, scheme = detect._payload_signature("&#106;avascript:alert(1)")
    assert scheme is True


def test_payload_signature_tab_scheme():
    _, _, scheme = detect._payload_signature("java\tscript:alert(1)")
    assert scheme is True


def test_refine_format_routing_distinct():
    out = refine.refine(["http://h/x?format=json&q=a", "http://h/x?format=html&q=a"])
    assert len(out) == 2


def test_refine_keeps_space_url():
    out = refine.refine(["http://h/s?q=hello world"])
    assert len(out) == 1


def test_normalize_ipv6_keeps_brackets():
    assert refine.normalize("http://[::1]:8080/p?q=1") == "http://[::1]:8080/p?q=1"
    assert refine.normalize("http://[2001:db8::1]/a?x=2") == "http://[2001:db8::1]/a?x=2"
    assert refine.normalize("http://example.com/p") == "http://example.com/p"


def test_confirm_has_multifield_post():
    assert "_FORM_POST_MULTI_JS" in dir(confirm)
    assert "for(const" in confirm._FORM_POST_MULTI_JS


def test_stored_payloads_have_markers_and_shapes():
    pairs = stored._store_payloads()
    assert len(pairs) >= 10
    for mk, pay in pairs:
        assert mk in pay
    joined = " ".join(p for _, p in pairs)
    assert "javascript:" in joined
    assert "onmouseover=" in joined


def test_confirm_fired_exact_not_substring():
    assert confirm.Engine._fired(["xqmarkerqx"], "xqmarkerqx") is True
    assert confirm.Engine._fired(["Bulunamadi: xqmarkerqx deneme"], "xqmarkerqx") is False


def test_confirm_marker_variant_quote_free():
    variants = confirm._marker_variants(["<img src=x onerror=alert(1)>"], "MK")
    assert any("/MK/.source" in v for v in variants)


def test_confirm_marker_variant_preserves_nested_csti():
    variants = confirm._marker_variants(
        ["{{constructor.constructor('alert(1)')()}}"], "MK")
    assert any("alert(/MK/.source)" in v and v.count("'") == 2 for v in variants)

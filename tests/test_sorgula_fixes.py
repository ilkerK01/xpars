from xpars import confirm, detect, mutate, payloads, refine, stored, waf


def test_strict_context_bare_tag_inert():
    assert detect.payload_lands("<textarea><svg onload=alert(1)></textarea>",
                                "<svg onload=alert(1)>", "rcdata") is False
    assert detect.payload_lands("<!-- <svg onload=alert(1)> -->",
                                "<svg onload=alert(1)>", "comment") is False


def test_strict_context_breakout_lands():
    assert detect.payload_lands("<textarea></textarea><svg onload=alert(1)>",
                                "</textarea><svg onload=alert(1)>", "rcdata") is True
    assert detect.payload_lands("<!-- --><svg onload=alert(1)>",
                                "--><svg onload=alert(1)>", "comment") is True


def test_tag_handler_no_page_markup_fp():
    assert detect.payload_lands("<body onload=init()>x",
                                "<body onload=alert(1)>", None) is False
    assert detect.payload_lands("<div><body onload=alert(1)></div>",
                                "<body onload=alert(1)>", None) is True


def test_case_mix_preserves_js_identifiers():
    for v in mutate.variants("<svg onload=alert(1)>"):
        if v != v.lower() and "<" in v:
            assert "alert" in v, v
    for v in mutate.variants("<img src=x onerror=alert(String.fromCharCode(88))>"):
        assert "fromcharcode" not in v.lower() or "fromCharCode" in v


def test_backslash_escape_payload_present():
    sc = payloads.CONTEXT_PAYLOADS["script"]
    assert any(p.startswith("\\'") or p.startswith('\\"') for p in sc)


def test_noembed_noframes_are_rcdata():
    for body in ("<noembed>MARK</noembed>", "<noframes>MARK</noframes>"):
        r = detect.reflections(body, "MARK")
        assert r and r[0]["context"] == "rcdata", body


def test_attribute_has_onerror_and_jsbreak():
    at = payloads.CONTEXT_PAYLOADS["attribute"]
    assert any("onerror=" in p for p in at)
    assert any(p.startswith("');") or p.startswith('");') for p in at)


def test_confirm_template_maps_to_csti():
    out = confirm._payloads_for("template", "M")
    assert any("constructor" in p for p in out)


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


def test_noscript_xmp_are_rcdata():
    for body in ("<noscript>MARK</noscript>", "<xmp>MARK</xmp>"):
        r = detect.reflections(body, "MARK")
        assert r and r[0]["context"] == "rcdata", body


def test_rcdata_payloads_cover_noscript_xmp():
    rc = payloads.CONTEXT_PAYLOADS["rcdata"]
    assert any("</noscript>" in p for p in rc)
    assert any("</xmp>" in p for p in rc)


def test_script_block_comment_breakouts_present():
    sc = payloads.CONTEXT_PAYLOADS["script"]
    assert any(p.startswith("*/") for p in sc)
    assert "</script><script>alert(1)</script>" in sc


def test_default_has_polyglot():
    joined = "\n".join(payloads.DEFAULT)
    assert "</title></style></textarea></script></xmp>" in joined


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

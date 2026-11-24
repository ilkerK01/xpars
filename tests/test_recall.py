from __future__ import annotations

from xpars import detect, http, scanner


def _client():
    return http.Client(timeout=5)


def test_all_indices_cap_param():
    body = "x" * 0
    marker = "mk"
    body = ("a" + marker) * 120
    assert len(detect._all_indices(body, marker)) == 50
    assert len(detect._all_indices(body, marker, cap=400)) == 120


def test_char_survival_window_param_catches_far_char():
    mk = "xqaa11bbqx"
    body = "<div>" + mk + ("y" * 40) + '"></div>'
    assert detect.char_survival(body, mk)['"'] is False
    assert detect.char_survival(body, mk, window=200)['"'] is True


def test_reflections_js_doc_encoded_in_normal():
    mk = "xqaa11bbqx"
    body = 'var u="/x?v=' + mk + '";'
    refs = detect.reflections(body, mk, "application/javascript")
    assert refs and refs[0]["context"] == "encoded"


def test_reflections_js_doc_script_in_recall():
    mk = "xqaa11bbqx"
    body = 'var u="/x?v=' + mk + '";'
    refs = detect.reflections(body, mk, "application/javascript", recall=True)
    assert refs and refs[0]["context"] == "script"


def test_normal_mode_safe_route_not_flagged(server):
    from xpars import payloads
    result = scanner.scan(_client(), [server + "/safe?q=1"], threads=2,
                          payloads_list=payloads.DEFAULT)
    assert result["findings"] == []


def test_recall_keeps_encoded_reflection(server):
    from xpars import payloads
    result = scanner.scan(_client(), [server + "/safe?q=1"], threads=2,
                          payloads_list=payloads.DEFAULT, recall=True)
    fs = [f for f in result["findings"] if f["param"] == "q"]
    assert fs
    assert fs[0]["how"] == "recall-reflection"
    assert fs[0]["confidence"] == "reflected"


def test_recall_still_confirms_real_reflection(server):
    from xpars import payloads
    result = scanner.scan(_client(), [server + "/reflect?q=1"], threads=2,
                          payloads_list=payloads.DEFAULT, recall=True)
    fs = [f for f in result["findings"] if f["param"] == "q"]
    assert fs
    assert any("svg" in p for p in fs[0]["working_payloads"])


def test_recall_error_page_not_prefiltered(server):
    result = scanner.scan(_client(), [server + "/wafblock?q=1"], threads=2,
                          recall=True)
    assert isinstance(result["findings"], list)

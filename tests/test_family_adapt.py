from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from xpars import adapt, http, mutate, payloads, scanner


class Resp:
    def __init__(self, status=200, text="", ctype="text/html"):
        self.status_code = status
        self.text = text
        self.headers = {"Content-Type": ctype}
        self.cookies = []


@pytest.fixture(autouse=True)
def clean():
    adapt.reset()
    adapt.ENABLED = True
    scanner._WAF_CUTS.clear()
    scanner._WAF_T.clear()
    yield
    adapt.reset()
    adapt.ENABLED = True
    scanner._WAF_CUTS.clear()
    scanner._WAF_T.clear()


def test_family_separates_what_a_waf_separates():
    assert adapt.family("javascript:alert(1)") != adapt.family("javascript:alert`1`")
    assert adapt.family("javascript:alert(1)") != adapt.family("javascript:alert%281%29")
    assert adapt.family("<svg onload=alert(1)>") != adapt.family("javascript:alert(1)")
    assert adapt.family('" onmouseover=alert(1) x="').startswith("attr-handler/")
    assert adapt.family("<svg onload=alert(1)>") == adapt.family('"><svg/onload=alert(1)>')
    assert adapt.family("<details open ontoggle=alert(1)>") != adapt.family("<svg onload=alert(1)>")
    assert adapt.shape("&#106;avascript:alert(1)") == "scheme"
    assert adapt.shape("java\tscript:alert(1)") == "scheme"


def _drive(sc, host, rule):
    seen = []
    while True:
        text = sc.probe()
        if text is not None:
            bad = rule(text)
            adapt.learn(host, text, bad)
            sc.probe_feedback(bad)
            continue
        it = sc.next()
        if it is None:
            break
        seen.append(it[1])
        bad = rule(it[1])
        adapt.learn(host, it[1], bad)
        sc.feedback("block" if bad else "land", True)
    return seen


def test_scout_learns_the_blocked_token_and_stops_sending_it():
    items = [("html", "<svg onload=alert(%d)>" % i) for i in range(30)]
    items += [("uri", "javascript:alert`%d`" % i) for i in range(4)]
    items += [("attribute", '" onmouseover=alert(1) x="')]
    adapt.learn("h", "<svg onload=alert(99)>", True)
    sc = adapt.Scout(items, "h")
    seen = _drive(sc, "h", lambda p: "<" in p)
    assert len([p for p in seen if "<svg" in p]) <= adapt.RECHECK
    assert len([p for p in seen if p.startswith("javascript:")]) == 4
    assert '" onmouseover=alert(1) x="' in seen
    assert adapt.predicted_block("h", "<img src=x onerror=alert(1)>")
    assert not adapt.predicted_block("h", "javascript:confirm(1)")


def test_passing_payload_clears_its_tokens_and_narrows_the_suspects():
    adapt.learn("h", "<svg onload=alert(1)>", True)
    assert adapt.predicted_block("h", '"><svg onload=alert(1)>')
    assert not adapt.predicted_block("h", "<svg onload=confirm(1)>")
    adapt.learn("h", "<svg onload=confirm(1)>", False)
    assert adapt.predicted_block("h", "<details open ontoggle=alert(1)>")
    assert not adapt.predicted_block("h", "<details open ontoggle=\\u0061lert(1)>")
    assert adapt.model("other")[3] == []


def test_keyword_waf_is_bypassed_on_the_first_parameter():
    words = ("alert", "onerror", "<svg", "<img", "script", "prompt", "confirm", "javascript")
    log = []

    def send(p):
        bad = any(k in p.lower() for k in words)
        log.append(bad)
        if bad:
            return Resp(403, "Request blocked by WAF")
        return Resp(200, "<html><body><p>" + p + "</p></body></html>")

    cm = {c: True for c in "<>'\"`();/{}=&\\"}
    stats = {}
    working, _b = scanner._probe_payloads(None, send, payloads.load(), ["html"], cm, False,
                                          stats=stats, host="h", canary="xqcanaryqx")
    assert working
    assert all(not any(k in p.lower() for k in words) for p in working)
    assert stats["scout_blocked"] <= adapt.SCOUT_BLOCKS
    del log[:]
    stats = {}
    working, _b = scanner._probe_payloads(None, send, payloads.load(), ["html"], cm, False,
                                          stats=stats, host="h", canary="xqcanaryqx")
    assert working
    assert stats["scout_blocked"] <= adapt.SCOUT_BLOCKS // 2


def test_probe_texts_isolate_one_rule():
    assert adapt.tokens(adapt.probe_text("walert")) == frozenset(["walert"])
    assert "tsvg" in adapt.tokens(adapt.probe_text("tsvg"))
    assert "honload" in adapt.tokens(adapt.probe_text("honload"))
    assert adapt.tokens(adapt.probe_text("c<")) == frozenset(["c<"])


def test_family_ledger_marks_dead_family():
    for _ in range(adapt.HOST_DEAD):
        adapt.note("h", adapt.family("<svg onload=alert(1)>"), "block")
    assert adapt.host_dead("h", adapt.family("<svg onload=alert(1)>"))
    adapt.note("h", adapt.family("<svg onload=alert(1)>"), "pass")
    assert not adapt.host_dead("h", adapt.family("<svg onload=alert(1)>"))
    assert adapt.Scout([("html", "<svg onload=alert(1)>")], "other").skipped_dead == []


def test_ledger_roundtrip(tmp_path):
    path = str(tmp_path / "s.jsonl.defter.json")
    adapt.bind(path)
    adapt.note("h", "scheme/tick", "land")
    adapt.note("h", "tag-handler:svg/paren", "block")
    adapt.learn("h", "<svg onload=alert(1)>", True)
    adapt.learn("h", "<svg onload=confirm(1)>", False)
    assert adapt.save()
    saved = json.load(open(path, encoding="utf-8"))
    assert saved["fam"]["h"]["scheme/tick"]["land"] == 1
    adapt.reset()
    assert not adapt.hot("h")
    assert not adapt.predicted_block("h", "<details open ontoggle=alert(1)>")
    assert adapt.bind(path, resume=True) == 2
    assert adapt.hot("h")
    assert adapt.predicted_block("h", "<details open ontoggle=alert(1)>")
    assert adapt.score("h", "scheme/tick") > adapt.score("h", "tag-handler:svg/paren")
    adapt.reset()
    adapt.bind(path, resume=False)
    assert not adapt.hot("h")


def _href_page(v):
    return '<html><body><a href="%s">geri</a></body></html>' % v.replace('"', "&quot;")


def _run(send, contexts, evade=True, require_tag=True, host="h"):
    stats = {}
    working, blocked = scanner._probe_payloads(
        None, send, list(payloads.DEFAULT), contexts,
        {c: False for c in "<>'\"`();/{}=&\\"}, evade, require_tag=require_tag,
        stats=stats, host=host)
    return working, blocked, stats


def _old(send, contexts, **kw):
    adapt.reset()
    adapt.ENABLED = False
    scanner._WAF_CUTS.clear()
    try:
        return _run(send, contexts, **kw)
    finally:
        adapt.ENABLED = True
        adapt.reset()
        scanner._WAF_CUTS.clear()


def test_angle_blocking_waf_no_longer_hides_scheme_bypass():
    def send(p):
        if "<" in p or "%3c" in p.lower():
            return Resp(403, "Request Rejected")
        return Resp(200, _href_page(p))

    working, _blocked, stats = _run(send, list(scanner.WAF_EVADE_CONTEXTS))
    assert any(w.lower().startswith("javascript:") for w in working)
    assert stats["scout_blocked"] <= adapt.SCOUT_BLOCKS
    old_working, _b, old_stats = _old(send, list(scanner.WAF_EVADE_CONTEXTS))
    assert not old_working
    assert old_stats.get("waf_cutoff")


def test_paren_and_tick_blocking_waf_needs_percent_variant():
    def send(p):
        if "<" in p or "(" in p or "`" in p or "%3c" in p.lower():
            return Resp(403, "Request Rejected")
        return Resp(200, _href_page(p))

    working, _blocked, _stats = _run(send, ["uri"], evade=False, require_tag=False)
    assert any("%28" in w for w in working)


WAF_RULES = {
    "alert-digit": lambda p: __import__("re").search(r"alert\W*\d", p) is not None,
    "call-word": lambda p: __import__("re").search(r"(alert|confirm|prompt)\W*\w", p)
    is not None,
    "tag-space-handler": lambda p: __import__("re").search(r"<\w+\s[^>]*on\w+=", p)
    is not None,
    "angle": lambda p: "<" in p,
    "paren": lambda p: "(" in p,
    "keyword-alert": lambda p: "alert" in p.lower(),
}
PAGES = {
    "html": lambda v: "<html><body><div>" + v + "</div></body></html>",
    "href": _href_page,
    "attr": lambda v: '<html><body><input value="' + v + '"></body></html>',
}
PAGE_CTX = {"html": ["html"], "href": ["uri"], "attr": ["attribute"]}


@pytest.mark.parametrize("rule", sorted(WAF_RULES))
@pytest.mark.parametrize("page", sorted(PAGES))
def test_never_finds_less_than_fixed_order(rule, page):
    def send(p):
        if WAF_RULES[rule](p):
            return Resp(403, "Request Rejected")
        return Resp(200, PAGES[page](p))

    for evade in (False, True):
        new_w, _b, _s = _run(send, PAGE_CTX[page], evade=evade, require_tag=False)
        old_w, _ob, _os = _old(send, PAGE_CTX[page], evade=evade, require_tag=False)
        missing = [w for w in old_w if w not in new_w]
        assert not missing or len(new_w) >= 20, (rule, page, evade, missing[:3])


def test_main_lane_sends_exactly_what_fixed_order_sends():
    def make():
        log = []

        def send(p):
            log.append(p)
            if "<" in p:
                return Resp(403, "Request Rejected")
            return Resp(200, "<html><body>yok</body></html>")
        return log, send

    new_log, new_send = make()
    _run(new_send, ["html", "uri"], evade=False, require_tag=False)
    old_log, old_send = make()
    _old(old_send, ["html", "uri"], evade=False, require_tag=False)
    assert [p for p in old_log if p not in new_log] == []


def test_scout_extra_blocks_are_bounded_and_shrink_on_same_host():
    def send(p):
        if "<" in p or "(" in p or "`" in p or "%" in p or "&" in p or "\\" in p:
            return Resp(403, "Request Rejected")
        return Resp(200, "<html><body>yok</body></html>")

    first = {}
    scanner._probe_payloads(None, send, list(payloads.DEFAULT), ["html", "uri"],
                            {c: True for c in "<>'\"`();/{}=&\\"}, False, stats=first,
                            host="h")
    assert first["scout_blocked"] <= adapt.SCOUT_BLOCKS
    last = {}
    for _ in range(8):
        last = {}
        scanner._probe_payloads(None, send, list(payloads.DEFAULT), ["html", "uri"],
                                {c: True for c in "<>'\"`();/{}=&\\"}, False, stats=last,
                                host="h")
    assert last.get("scout_blocked", 0) <= adapt.RECHECK


def test_predicted_blocks_are_rechecked_a_little_and_can_be_revived():
    adapt.learn("h", "javascript:alert`1`", True)
    sc = adapt.Scout([("uri", "javascript:alert`1`"), ("uri", "javascript:alert`2`"),
                      ("uri", "javascript:alert`3`"), ("uri", "javascript:alert`4`")], "h")
    assert len(sc.skipped_dead) == 4
    got = []
    while True:
        it = sc.next()
        if it is None:
            break
        got.append(it[1])
        sc.feedback("block", True)
    assert len(got) == adapt.RECHECK
    adapt.unlearn("h", ["javascript:alert`1`"])
    assert not adapt.predicted_block("h", "javascript:alert`2`")


def test_old_ledger_file_format_still_loads(tmp_path):
    path = str(tmp_path / "s.jsonl.defter.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"h": {"scheme/tick": {"block": 2, "pass": 0, "land": 1}}}, fh)
    assert adapt.bind(path, resume=True) == 1
    assert adapt.hot("h")


def test_ip_level_block_stops_everything_and_does_not_poison_ledger():
    sent = []
    state = {"n": 0}

    def send(p):
        sent.append(p)
        state["n"] += 1
        if state["n"] > 3:
            return Resp(403, "Access Denied")
        if "<" in p:
            return Resp(403, "Request Rejected")
        return Resp(200, "<html><body>yok</body></html>")

    stats = {}
    scanner._probe_payloads(None, send, list(payloads.DEFAULT), ["html", "uri"],
                            {c: True for c in "<>'\"`();/{}=&\\"}, False, stats=stats,
                            host="h", canary="xqcanaryqx")
    assert stats.get("host_blocked")
    assert sent.count("xqcanaryqx") == 1
    assert stats.get("waf_cutoff") == scanner.WAF_STREAK
    assert len(sent) <= 3 + scanner.WAF_STREAK + adapt.CANARY_AFTER + 3
    assert not adapt.model("h")[3]
    left = sum(v["block"] for v in adapt.snapshot().get("h", {}).values())
    assert left <= 3


def test_payload_only_block_passes_canary_and_keeps_scouting():
    sent = []

    def send(p):
        sent.append(p)
        if "<" in p or "(" in p or "%3c" in p.lower():
            return Resp(403, "Request Rejected")
        return Resp(200, _href_page(p))

    stats = {}
    working, _b = scanner._probe_payloads(None, send, list(payloads.DEFAULT), ["uri"],
                                          {c: False for c in "<>'\"`();/{}=&\\"}, False,
                                          stats=stats, host="h", canary="xqcanaryqx")
    assert not stats.get("host_blocked")
    assert working


def test_scout_pauses_when_host_took_too_many_blocks():
    for _ in range(adapt.HOST_WINDOW_BLOCKS):
        adapt.scout_blocked("h")
    assert not adapt.scout_allowed("h")
    assert adapt.scout_allowed("h", now=__import__("time").time() + adapt.HOST_WINDOW + 1)
    for _ in range(adapt.HOST_WINDOW_BLOCKS):
        adapt.scout_blocked("h")

    def send(p):
        if "<" in p:
            return Resp(403, "Request Rejected")
        return Resp(200, _href_page(p))

    _w, _b, stats = _run(send, list(scanner.WAF_EVADE_CONTEXTS))
    assert "scout_sent" not in stats


def test_dropped_connections_neither_cut_nor_teach():
    sent = []

    def send(p):
        sent.append(p)
        return None

    working, _blocked, stats = _run(send, ["html"], evade=False, require_tag=False)
    assert not working
    assert not stats.get("waf_cutoff")
    assert not stats.get("scout_sent") and not stats.get("scout_probes")
    for h in adapt.learned_hosts():
        assert not adapt.model(h)[3]


def test_no_waf_host_order_unchanged():
    seen = []

    def send(p):
        seen.append(p)
        return Resp(200, "<html><body>yok</body></html>")

    _run(send, ["html"], evade=False, require_tag=False)
    first = list(seen)
    seen.clear()
    _old(send, ["html"], evade=False, require_tag=False)
    assert first == seen


def test_new_variants_generated_only_under_evade():
    plain = payloads.for_context("uri", evade=False)
    evaded = payloads.for_context("uri", evade=True)
    assert "javascript:alert%281%29" not in plain
    assert "javascript:alert%281%29" in evaded
    assert "javascript:%61lert%281%29" in evaded
    assert "javascript://%0aalert`1`" in evaded
    assert mutate._unicode_ident("<svg onload=alert(1)>") == "<svg onload=\\u0061lert(1)>"
    assert mutate._scheme_bypass("<a href=javascript:alert(1)>") == []


def test_marker_variants_keep_the_bypass_shape():
    from xpars import confirm
    m = "xqmarkqx"
    for p, bad in (("javascript:alert%281%29", "("), ("javascript:%61lert%281%29", "("),
                   ("javascript:alert`1`", None), ("javascript://%0aalert`1`", None),
                   ("<svg onload=\\u0061lert(1)>", None)):
        first = confirm._marker_variants([p], m)[0]
        assert m in first
        if bad:
            assert bad not in first
        if "`" in p:
            assert "(" not in first
        if "\\u0061" in p:
            assert "\\u0061lert" in first


class WafHandler(BaseHTTPRequestHandler):
    HITS = []

    def log_message(self, *a):
        pass

    def do_GET(self):
        parts = urlsplit(self.path)
        v = parse_qs(parts.query, keep_blank_values=True).get("returnUrl", [""])[0]
        WafHandler.HITS.append(v)
        if any(c in v for c in "<>(`"):
            body = b"<html><body>Request Rejected</body></html>"
            self.send_response(403)
        else:
            body = _href_page(v).encode("utf-8")
            self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def waf_srv():
    WafHandler.HITS = []
    srv = HTTPServer(("127.0.0.1", 0), WafHandler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield "http://127.0.0.1:%d" % srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def test_end_to_end_waf_bypass_found_and_verified_by_confirm(waf_srv):
    pytest.importorskip("playwright.sync_api")
    from xpars import confirm
    client = http.Client(timeout=5, rps=0, retries=0, adapt=False)
    url = waf_srv + "/Content/EventCalendar?returnUrl=x"
    findings, _ = scanner.scan_url(client, url, payloads_list=list(payloads.DEFAULT))
    assert findings, "WAF arkasindaki href yansimasi bulunamadi"
    f = findings[0]
    assert f["working_payloads"], f
    assert any(not any(c in w for c in "<>(`") for w in f["working_payloads"])
    before = len(WafHandler.HITS)
    confirm.run(findings, headless=True)
    assert f.get("verified") is True, f
    browser_hits = WafHandler.HITS[before:]
    browser_blocked = [h for h in browser_hits if any(c in h for c in "<>(`")]
    assert len(browser_blocked) < len(browser_hits)


def test_taint_pages_keep_the_old_pick_and_add_leads_and_new_templates():
    from xpars import confirm
    pages = [{"url": "http://h/p%d" % i, "params": [], "lead": 0, "sig": "same"}
             for i in range(50)]
    pages.append({"url": "http://h/ozel", "params": [], "lead": 3, "sig": "baska"})
    pages.append({"url": "http://h/yeni", "params": [], "lead": 0, "sig": "ucuncu"})
    picked = [p["url"] for p in confirm._pick_pages(pages, 5)]
    assert picked[:5] == ["http://h/p%d" % i for i in range(5)]
    assert picked[5:] == ["http://h/ozel", "http://h/yeni"]
    assert len(confirm._pick_pages(pages, 0)) == 52
    old = [{"url": "http://h/a%d" % i, "params": []} for i in range(9)]
    assert [p["url"] for p in confirm._pick_pages(old, 4)] == [p["url"] for p in old[:4]]


def test_rate_limit_burst_does_not_end_the_fixed_order():
    state = {"n": 0}

    def send(p):
        state["n"] += 1
        if 3 <= state["n"] <= 12:
            return Resp(429, "Too Many Requests")
        return Resp(200, "<html><body><p>" + p + "</p></body></html>")

    cm = {c: True for c in "<>'\"`();/{}=&\\"}
    working, _b = scanner._probe_payloads(None, send, list(payloads.DEFAULT), ["html"], cm,
                                          False, host="h", canary="xqcanaryqx")
    assert len(working) == 20
    assert not adapt.model("h")[3]


def test_scout_hits_do_not_take_the_place_of_fixed_order_hits():
    def send(p):
        if "<svg" in p or "<img" in p:
            return Resp(403, "Request Rejected")
        return Resp(200, "<html><body><p>" + p + "</p></body></html>")

    cm = {c: True for c in "<>'\"`();/{}=&\\"}
    new, _b = scanner._probe_payloads(None, send, list(payloads.DEFAULT), ["html"], cm,
                                      False, host="h", canary="xqcanaryqx")
    adapt.ENABLED = False
    old, _b = scanner._probe_payloads(None, send, list(payloads.DEFAULT), ["html"], cm,
                                      False, host="h2", canary="xqcanaryqx")
    assert old and new[:len(old)] == old


def test_no_scouting_or_probes_outside_get():
    sent = []

    def send(p):
        sent.append(p)
        if "alert" in p:
            return Resp(403, "Request Rejected")
        return Resp(200, "<html><body><p>" + p + "</p></body></html>")

    cm = {c: True for c in "<>'\"`();/{}=&\\"}
    stats = {}
    scanner._probe_payloads(None, send, list(payloads.DEFAULT), ["html"], cm, False,
                            stats=stats, host="h", canary="xqcanaryqx", scout_ok=False)
    assert "scout_sent" not in stats and "scout_probes" not in stats
    assert "alert" not in sent and "xqcanaryqx" not in sent


def test_marker_variants_for_odd_call_shapes():
    from xpars import confirm
    assert confirm._styled_variants("<svg onload=alert&#40;1&#41;>", "xqmq") == \
        ["<svg onload=alert&#40;/xqmq/.source&#41;>"]
    assert confirm._styled_variants("';alert?.(1)//", "xqmq") == ["';alert?.(/xqmq/.source)//"]
    assert confirm._styled_variants("';(alert)(1)//", "xqmq") == ["';(alert)(/xqmq/.source)//"]


def test_entity_keyword_variant_is_evade_only_and_keeps_its_shape_in_confirm():
    from xpars import confirm
    v = mutate._entity_ident("<svg onload=alert(1)>")
    assert v == "<svg onload=&#97;lert(1)>"
    assert mutate._entity_ident("javascript:alert(1)") is None
    assert mutate._entity_ident("';alert(1)//") is None
    plain = payloads.for_context("html", list(payloads.DEFAULT), evade=False)
    assert not any("&#97;lert" in p for p in plain)
    assert any("&#97;lert" in p for p in
               payloads.for_context("html", list(payloads.DEFAULT), evade=True))
    assert confirm._styled_variants(v, "xqmq") == ["<svg onload=&#97;lert(/xqmq/.source)>"]

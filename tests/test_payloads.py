from __future__ import annotations

from xpars import payloads


def test_default_has_core_vectors():
    assert '"><svg onload=alert(1)>' in payloads.DEFAULT
    assert '<img src=x onerror=alert(1)>' in payloads.DEFAULT


def test_for_context_prioritizes_context():
    out = payloads.for_context("script")
    assert out[0] in payloads.CONTEXT_PAYLOADS["script"]
    assert '"><svg onload=alert(1)>' in out


def test_load_full_is_large_and_clean():
    pl = payloads.load_full()
    assert len(pl) > 4000
    assert all("xss0r" not in p.lower() for p in pl)
    assert any("svg onload=alert(1)" in p.lower() for p in pl)


def test_load_full_no_oob_to_vendor():
    pl = payloads.load_full()
    assert not any("xss0r.com" in p.lower() for p in pl)


def test_load_full_no_external_exfil_host():
    import re
    url_re = re.compile(r"https?://([a-zA-Z0-9.\-]+)")
    rel_re = re.compile(r"(?<![a-zA-Z0-9/:])//([a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})")

    def exempt(host):
        h = host.lower().rstrip(".")
        if h in ("localhost", "127.0.0.1"):
            return True
        if h == "w3.org" or h.endswith(".w3.org"):
            return True
        return h.endswith(".invalid") or h.endswith(".test") or h.endswith(".local")

    offenders = []
    for p in payloads.load_full():
        hosts = url_re.findall(p) + rel_re.findall(p)
        if any(not exempt(h) for h in hosts):
            offenders.append(p)
    assert offenders == [], offenders[:5]

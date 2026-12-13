from __future__ import annotations

from xpars import confirm


def test_available_is_bool():
    assert isinstance(confirm.available(), bool)


def test_confirm_empty_is_safe():
    res = confirm.run([])
    assert res["confirmed"] == 0
    assert res["candidates"] == 0

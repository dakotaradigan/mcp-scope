from datetime import timedelta

import pytest

from conftest import NOW, SERVER, make_slip
from mcp_scope import ArgCap, Scope, SlipError, describe, resolve_expiry


def test_name_injection_is_refused(keys):
    with pytest.raises(SlipError):
        make_slip(keys, tools=('x"); allow if true; check if ("',))


def test_scope_validation():
    exp = NOW + timedelta(hours=1)
    with pytest.raises(SlipError):
        Scope(tools=(), expires=exp, issuer="d", server=SERVER)
    with pytest.raises(SlipError):
        Scope(tools=("a",), expires=exp.replace(tzinfo=None), issuer="d", server=SERVER)
    with pytest.raises(SlipError, match="server"):
        Scope(tools=("a",), expires=exp, issuer="d", server="")
    with pytest.raises(SlipError, match="not in the slip"):
        Scope(tools=("a",), expires=exp, issuer="d", server=SERVER, caps=(ArgCap("b", "x", 1),))


def test_resolve_expiry():
    assert resolve_expiry(now=NOW) == NOW + timedelta(hours=24)
    assert resolve_expiry(ttl=timedelta(hours=2), now=NOW) == NOW + timedelta(hours=2)
    assert resolve_expiry(ttl=timedelta(days=30), now=NOW) == NOW + timedelta(days=30)
    with pytest.raises(SlipError, match="past"):
        resolve_expiry(until=NOW - timedelta(seconds=1), now=NOW)
    with pytest.raises(SlipError, match="30 days"):
        resolve_expiry(ttl=timedelta(days=31), now=NOW)
    with pytest.raises(SlipError, match="not both"):
        resolve_expiry(until=NOW + timedelta(hours=1), ttl=timedelta(hours=1), now=NOW)


def test_arg_cap_parse():
    assert ArgCap.parse("book_flight.amount=500") == ArgCap("book_flight", "amount", 500, 0)
    assert ArgCap.parse("t.x=-10..10") == ArgCap("t", "x", 10, -10)
    for bad in ["amount=500", "a.b=x", "a.b", "a.b=5..1"]:
        with pytest.raises(SlipError):
            ArgCap.parse(bad)


def test_describe_plain_english(keys):
    slip = make_slip(
        keys,
        tools=("analyze_fit", "get_resume"),
        subject="acme-recruiter",
        caps=(ArgCap("analyze_fit", "pages", 3, 1),),
    )
    text = describe(slip, keys.public_key).to_text()
    assert "Signature: verified" in text
    assert "Approved by dakota" in text
    assert "For acme-recruiter" in text
    assert f"Only on server {SERVER}" in text
    assert "Tools: analyze_fit, get_resume" in text
    assert "Expires 2026-12-20T12:00:00Z" in text
    assert "analyze_fit: pages from 1 to 3" in text
    assert "(raw)" not in text


def test_describe_without_key_is_marked_unverified(keys):
    assert "NOT checked" in describe(make_slip(keys)).to_text()


def test_tampered_slip_rejected(keys):
    slip = make_slip(keys)
    broken = slip[:40] + ("A" if slip[40] != "A" else "B") + slip[41:]
    with pytest.raises(SlipError):
        describe(broken, keys.public_key)

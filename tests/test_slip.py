from datetime import datetime, timedelta, timezone

import biscuit_auth as bsc
import pytest

from conftest import authorize
from mcp_scope import ArgCap, Scope, SigningKeys, SlipError, describe, mint, resolve_expiry

NOW = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)


def make(keys, **kw):
    base = {"tools": ("analyze_fit",), "expires": NOW + timedelta(days=1), "issuer": "dakota"}
    base.update(kw)
    return mint(Scope(**base), keys.private_key)


def test_allows_listed_tool_only(keys):
    slip = make(keys)
    assert authorize(slip, keys.public_key, "analyze_fit", now=NOW)
    assert not authorize(slip, keys.public_key, "ask", now=NOW)


def test_expiry(keys):
    slip = make(keys)
    assert not authorize(slip, keys.public_key, "analyze_fit", now=NOW + timedelta(days=2))


def test_arg_cap_blocks_600_allows_400(keys):
    slip = make(keys, tools=("book_flight", "search"), caps=(ArgCap("book_flight", "amount", 500),))
    pk = keys.public_key
    assert authorize(slip, pk, "book_flight", {"amount": 400}, now=NOW)
    assert not authorize(slip, pk, "book_flight", {"amount": 600}, now=NOW)
    assert not authorize(slip, pk, "book_flight", {}, now=NOW)  # missing arg fails closed
    assert authorize(slip, pk, "search", {}, now=NOW)  # cap only applies to its tool


def test_wrong_key_rejected(keys):
    slip = make(keys)
    other = SigningKeys.generate()
    with pytest.raises(bsc.BiscuitValidationError):
        authorize(slip, other.public_key, "analyze_fit", now=NOW)


def test_tampered_slip_rejected(keys):
    slip = make(keys)
    broken = slip[:40] + ("A" if slip[40] != "A" else "B") + slip[41:]
    with pytest.raises(SlipError):
        describe(broken, keys.public_key)


def test_name_injection_is_refused(keys):
    with pytest.raises(SlipError):
        make(keys, tools=('x"); allow if true; check if ("',))


def test_scope_validation():
    exp = NOW + timedelta(hours=1)
    with pytest.raises(SlipError):
        Scope(tools=(), expires=exp, issuer="d")
    with pytest.raises(SlipError):
        Scope(tools=("a",), expires=exp.replace(tzinfo=None), issuer="d")
    with pytest.raises(SlipError):
        Scope(tools=("a",), expires=exp, issuer="d", max_calls=0)
    with pytest.raises(SlipError, match="not in the slip"):
        Scope(tools=("a",), expires=exp, issuer="d", caps=(ArgCap("b", "x", 1),))


def test_resolve_expiry():
    assert resolve_expiry(now=NOW) == NOW + timedelta(hours=24)
    assert resolve_expiry(ttl=timedelta(hours=2), now=NOW) == NOW + timedelta(hours=2)
    with pytest.raises(SlipError, match="past"):
        resolve_expiry(until=NOW - timedelta(seconds=1), now=NOW)
    with pytest.raises(SlipError, match="days away"):
        resolve_expiry(ttl=timedelta(days=400), now=NOW)
    with pytest.raises(SlipError, match="not both"):
        resolve_expiry(until=NOW + timedelta(hours=1), ttl=timedelta(hours=1), now=NOW)


def test_arg_cap_parse():
    assert ArgCap.parse("book_flight.amount=500") == ArgCap("book_flight", "amount", 500)
    for bad in ["amount=500", "a.b=x", "a.b"]:
        with pytest.raises(SlipError):
            ArgCap.parse(bad)


def test_describe_plain_english(keys):
    slip = make(
        keys,
        tools=("analyze_fit", "get_resume"),
        subject="acme-recruiter",
        max_calls=20,
        caps=(ArgCap("analyze_fit", "pages", 3),),
    )
    text = describe(slip, keys.public_key).to_text()
    assert "Signature: verified" in text
    assert "Approved by dakota" in text
    assert "For acme-recruiter" in text
    assert "At most 20 calls" in text
    assert "Tools: analyze_fit, get_resume" in text
    assert "Expires 2026-12-20T12:00:00Z" in text
    assert "analyze_fit: pages at most 3" in text
    assert "(raw)" not in text


def test_describe_without_key_is_marked_unverified(keys):
    assert "NOT checked" in describe(make(keys)).to_text()


def test_revocation_ids_present(keys):
    assert len(describe(make(keys), keys.public_key).revocation_ids) == 1

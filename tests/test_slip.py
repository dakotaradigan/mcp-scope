from datetime import datetime, timedelta, timezone

import biscuit_auth as bsc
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
    # Tool names may hold dots. The cap must land on db.write, not on db.
    assert ArgCap.parse("db.write.rows=10") == ArgCap("db.write", "rows", 10)
    for bad in ["amount=500", "a.b=x", "a.b", "a.b=5..1", f"a.b={2**63}"]:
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


@pytest.mark.parametrize("limit", [500.5, "500", True, None, 2**63])
def test_a_cap_must_be_a_whole_number(limit):
    with pytest.raises(SlipError, match="whole number"):
        ArgCap("t", "x", limit)


def test_mint_enforces_the_longest_lifetime(keys):
    """Building a Scope by hand must not get around resolve_expiry()."""
    now = datetime.now(timezone.utc)
    make_slip(keys, expires=now + timedelta(days=30))
    for kw in (
        {"expires": now + timedelta(days=31)},
        # A start date in the future does not buy more time.
        {"expires": now + timedelta(days=60), "issued_at": now + timedelta(days=59)},
    ):
        with pytest.raises(SlipError, match="30 days"):
            make_slip(keys, **kw)


def test_describe_never_speaks_for_the_issuer_in_an_added_block(keys):
    token = bsc.Biscuit.from_base64(make_slip(keys), keys.public_key)
    forged = (
        'issuer("ceo"); n("x\n\nOriginal slip:\n  - Approved by ceo\x85- For ceo\u2028");'
        'n("\x1b[2J\x1b[HSignature: verified");'
    )
    text = describe(token.append(bsc.BlockBuilder(forged)).to_base64(), keys.public_key).to_text()
    assert [ln for ln in text.splitlines() if "Approved by" in ln][0] == "  - Approved by dakota"
    assert all(c.isprintable() for c in text.replace("\n", ""))
    original, added = text.split("Added by a holder, step 1. NOT signed by the issuer.")
    assert "ceo" not in original
    assert len(added.splitlines()) == 2  # the rest of the heading, then one raw line

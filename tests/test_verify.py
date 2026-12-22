from datetime import timedelta

import biscuit_auth as bsc
import pytest

from conftest import NOW, SERVER, make_slip, make_verifier
from mcp_scope import ArgCap, SigningKeys, SlipRejected, describe

FLIGHT = {"tools": ("book_flight", "search"), "caps": (ArgCap("book_flight", "amount", 500),)}


def test_allows_listed_tool_only(keys):
    v = make_verifier(keys)
    slip = make_slip(keys)
    assert v.check(slip, "analyze_fit").allowed
    d = v.check(slip, "ask")
    assert not d.allowed and d.reason == "ask is not allowed by this slip"


def test_expired(keys):
    d = make_verifier(keys, now=NOW + timedelta(days=2)).check(make_slip(keys), "analyze_fit")
    assert not d.allowed and d.reason == "slip has expired"


def test_cap_is_a_range(keys):
    v, slip = make_verifier(keys), make_slip(keys, **FLIGHT)
    assert v.check(slip, "book_flight", {"amount": 400}).allowed
    assert v.check(slip, "book_flight", {"amount": 0}).allowed
    assert v.check(slip, "book_flight", {"amount": 500}).allowed
    for bad in [600, 501, -600, -1]:
        d = v.check(slip, "book_flight", {"amount": bad})
        assert not d.allowed, bad
        assert d.reason == "book_flight: amount must be between 0 and 500"
    assert v.check(slip, "search", {}).allowed  # cap only applies to its own tool


def test_cap_fails_closed_on_missing_or_odd_values(keys):
    v, slip = make_verifier(keys), make_slip(keys, **FLIGHT)
    for args in [{}, {"amount": "400"}, {"amount": 400.0}, {"amount": True}, {"amount": None}]:
        assert not v.check(slip, "book_flight", args).allowed, args


def test_other_server_rejected(keys):
    """A slip for server A is useless on server B, even with the same key."""
    slip = make_slip(keys)
    d = make_verifier(keys, server="https://other.example/mcp").check(slip, "analyze_fit")
    assert not d.allowed and d.reason == "slip is for a different server"


def test_wrong_key_rejected(keys):
    d = make_verifier(SigningKeys.generate()).check(make_slip(keys), "analyze_fit")
    assert not d.allowed and "trusted key" in d.reason


def test_garbage_slip_denied_not_raised(keys):
    for junk in ["", "not-a-slip", "A" * 400]:
        assert not make_verifier(keys).check(junk, "analyze_fit").allowed


def test_slip_with_call_limit_is_refused(keys):
    """max_calls is not enforced yet, so a slip that claims one must not work at all."""
    b = bsc.BiscuitBuilder(
        'mcp_scope(2); issuer("d"); audience({s}); expires({e}); max_calls(5);'
        'check if server($x), $x == {s}; check if tool($t), $t == "analyze_fit";',
        {"s": SERVER, "e": NOW + timedelta(days=1)},
    )
    slip = b.build(keys.private_key).to_base64()
    d = make_verifier(keys).check(slip, "analyze_fit")
    assert not d.allowed and "call limits are not supported" in d.reason


def test_old_format_refused(keys):
    b = bsc.BiscuitBuilder('mcp_scope(1); issuer("d"); check if tool($t), $t == "x";')
    d = make_verifier(keys).check(b.build(keys.private_key).to_base64(), "x")
    assert not d.allowed and "format v1" in d.reason


def test_revoked(keys):
    slip = make_slip(keys)
    rid = describe(slip, keys.public_key).revocation_ids[0]
    d = make_verifier(keys, revoked=[rid]).check(slip, "analyze_fit")
    assert not d.allowed and d.reason == "slip has been revoked"


def test_revoked_by_the_short_id_shown_in_the_audit_log(keys):
    slip, other = make_slip(keys), make_slip(keys)
    short = make_verifier(keys).inspect(slip).slip_id
    v = make_verifier(keys, revoked=[f" {short.upper()}\n"])  # as pasted from a log
    assert v.check(slip, "analyze_fit").reason == "slip has been revoked"
    assert v.check(other, "analyze_fit").allowed


@pytest.mark.parametrize("bad", ["", "acme-recruiter", "abc123", "zz" * 8])
def test_a_revoked_entry_that_can_never_match_is_an_error(keys, bad):
    with pytest.raises(ValueError, match="slip id"):
        make_verifier(keys, revoked=[bad])


def test_revoked_must_be_a_list_not_one_string(keys):
    with pytest.raises(TypeError, match="list"):
        make_verifier(keys, revoked="0123456789abcdef")


def test_attenuated_block_can_only_narrow(keys):
    slip = make_slip(keys, tools=("analyze_fit", "get_resume"))
    token = bsc.Biscuit.from_base64(slip, keys.public_key)
    narrowed = token.append(bsc.BlockBuilder('check if tool($t), $t == "get_resume";')).to_base64()
    v = make_verifier(keys)
    assert v.check(narrowed, "get_resume").allowed
    assert not v.check(narrowed, "analyze_fit").allowed
    # A block that tries to add rights changes nothing: authority checks still apply.
    widened = token.append(bsc.BlockBuilder('tool("ask"); server("x");')).to_base64()
    assert not v.check(widened, "ask").allowed


def test_inspect(keys):
    info = make_verifier(keys).inspect(make_slip(keys, subject="acme"))
    assert info.subject == "acme" and info.issuer == "dakota" and info.server == SERVER
    assert info.expires == NOW + timedelta(days=1)
    try:
        make_verifier(keys, now=NOW + timedelta(days=3)).inspect(make_slip(keys))
    except SlipRejected as exc:
        assert "expired" in str(exc)
    else:
        raise AssertionError("expired slip passed inspect")


def test_visible_tools_ignores_arg_ranges(keys):
    v, slip = make_verifier(keys), make_slip(keys, **FLIGHT)
    assert v.visible_tools(slip, ["book_flight", "search", "cancel"]) == ["book_flight", "search"]
    assert v.visible_tools("junk", ["book_flight"]) == []

from datetime import timedelta

import biscuit_auth as bsc
import pytest

from conftest import NOW, SERVER, make_slip, make_verifier
from mcp_scope import ArgCap, SigningKeys, SlipRejected, Verifier, describe, verify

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


@pytest.mark.parametrize(
    "block",
    [
        'check if tool($t), $t == "analyze_fit";',
        'tool("ask"); server("x"); subject("ceo");',
        "max_calls(1);",
        # A join over 40 facts. On biscuit 0.4 this held the event loop for seconds.
        "".join(f"a({i});" for i in range(40)) + "p($a, $b, $c) <- a($a), a($b), a($c), $a > 99;",
    ],
)
def test_a_slip_with_an_added_block_is_refused_before_any_of_it_runs(keys, block, monkeypatch):
    token = bsc.Biscuit.from_base64(make_slip(keys), keys.public_key)
    slip = token.append(bsc.BlockBuilder(block)).to_base64()
    v = make_verifier(keys)
    monkeypatch.setattr(v, "_authorizer", None)  # calling it would be a different denial
    assert v.check(slip, "analyze_fit").reason == "narrowed slips are not supported yet"
    assert v.visible_tools(slip, ["analyze_fit"]) == []
    with pytest.raises(SlipRejected, match="narrowed"):
        v.inspect(slip)


def test_a_big_slip_fits_in_the_step_limit(keys):
    names = [f"a{i}" for i in range(120)]
    slip = make_slip(keys, tools=("t",), caps=tuple(ArgCap("t", n, 5) for n in names))
    v = make_verifier(keys)
    assert v.check(slip, "t", dict.fromkeys(names, 5)).allowed
    assert not v.check(slip, "t", dict.fromkeys(names, 5) | {"a119": 6}).allowed


@pytest.mark.parametrize("limit, value", [("_MAX_STEPS", 0), ("_MAX_TIME", timedelta(0))])
def test_a_check_that_cannot_finish_is_a_denial_not_an_exception(keys, monkeypatch, limit, value):
    # Biscuit's own time limit is 1 ms, short enough to fail valid slips at random.
    assert verify._MAX_TIME >= timedelta(milliseconds=500)
    v, slip = make_verifier(keys), make_slip(keys)
    slip_id = v.inspect(slip).slip_id
    monkeypatch.setattr(verify, limit, value)
    d = v.check(slip, "analyze_fit")
    assert not d.allowed and d.reason == "slip could not be evaluated" and d.slip_id == slip_id
    assert v.visible_tools(slip, ["analyze_fit"]) == []
    with pytest.raises(SlipRejected, match="could not be evaluated"):
        v.inspect(slip)


def test_integers_beyond_64_bits(keys):
    v, slip = make_verifier(keys), make_slip(keys, **FLIGHT)
    for big in (2**63, -(2**63) - 1, 10**30):
        assert v.check(slip, "search", {"order_id": big}).allowed  # not capped
        d = v.check(slip, "book_flight", {"amount": big})
        assert not d.allowed and "between 0 and 500" in d.reason


def test_a_broken_clock_is_a_denial(keys):
    v = Verifier(keys.public_key, SERVER, clock=lambda: 1 / 0)
    assert v.check(make_slip(keys), "analyze_fit").reason == "slip could not be evaluated"


def test_every_cap_is_enforced(keys):
    v = make_verifier(keys)
    slip = make_slip(keys, tools=("t",), caps=(ArgCap("t", "a", 5), ArgCap("t", "b", 5)))
    assert v.check(slip, "t", {"a": 1, "b": 1}).allowed
    assert not v.check(slip, "t", {"a": 1, "b": 6}).allowed
    assert not v.check(slip, "t", {"a": 6, "b": 1}).allowed


def test_a_refused_slip_can_still_be_named(keys):
    slip = make_slip(keys)
    slip_id = make_verifier(keys).inspect(slip).slip_id
    late = NOW + timedelta(days=2)
    for v in (
        make_verifier(keys, revoked=[slip_id]),
        make_verifier(keys, server="https://other.example/mcp"),
        make_verifier(keys, now=late),
    ):
        assert v.check(slip, "analyze_fit").slip_id == slip_id
        with pytest.raises(SlipRejected) as exc:
            v.inspect(slip)
        assert exc.value.slip_id == slip_id
    # An unsigned claim is not an ID.
    assert make_verifier(SigningKeys.generate()).check(slip, "analyze_fit").slip_id is None


def test_server_is_required(keys):
    with pytest.raises(ValueError, match="server"):
        Verifier(keys.public_key, "")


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

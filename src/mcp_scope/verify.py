"""Check a slip against one tool call. Fail closed: any doubt means no.

    verifier = Verifier(public_key, server="https://example.com/mcp")
    decision = verifier.check(slip, "book_flight", {"amount": 600})
    decision.allowed  # False
    decision.reason   # "book_flight: amount must be between 0 and 500"

This module has no MCP dependency. :mod:`mcp_scope.server` plugs it into an
MCP server.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import biscuit_auth as bsc

from .slip import FORMAT_VERSION, SLIP_ID_LENGTH, is_int64, parse

# Biscuit's defaults are 1000 engine steps and 1 ms of wall-clock time. One badly
# timed OS pause uses up 1 ms, so valid slips failed at random on a busy machine.
# Steps count work, not time, so they are the limit that stops a hostile slip.
_MAX_STEPS = 10_000
_MAX_TIME = timedelta(seconds=1)

_REVOKED_RE = re.compile(rf"[0-9a-f]{{{SLIP_ID_LENGTH},}}")


@dataclass(frozen=True)
class SlipInfo:
    """What a valid slip says about itself. Only built after the signature checks out."""

    issuer: str
    subject: str | None
    server: str
    expires: datetime
    slip_id: str  # first revocation id, shortened; stable for the life of the slip
    revocation_ids: tuple[str, ...]
    blocks: int


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    tool: str | None
    slip: SlipInfo | None = None
    arguments: Mapping[str, Any] = field(default_factory=dict)
    slip_id: str | None = None  # also set when a genuine slip is refused, e.g. a revoked one


class SlipRejected(Exception):
    """The slip itself is bad (not the call). Carries a short, safe reason.

    ``slip_id`` is set once the signature has checked out, so a log can name a
    revoked or expired slip that someone still tries to use.
    """

    def __init__(self, reason: str, slip_id: str | None = None) -> None:
        super().__init__(reason)
        self.slip_id = slip_id


def _fact_values(authorizer: bsc.Authorizer, predicate: str) -> list[Any]:
    rule = bsc.Rule(f"v($x) <- {predicate}($x)")
    return [f.terms[0] for f in authorizer.query(rule)]


def _one(authorizer: bsc.Authorizer, predicate: str) -> Any:
    values = _fact_values(authorizer, predicate)
    if len(values) != 1:
        raise SlipRejected(f"slip must have exactly one '{predicate}'")
    return values[0]


_REASONS = [
    (re.compile(r"check if server\("), "slip is for a different server"),
    (
        re.compile(r'arg\("([^"]+)", \$v\), \$v >= (-?\d+), \$v <= (-?\d+)'),
        "{tool}: {0} must be between {1} and {2}",
    ),
    (re.compile(r"check if tool\("), "{tool} is not allowed by this slip"),
    (re.compile(r"check if time\("), "slip has expired"),
]


def _revoked_prefixes(entries: Iterable[str]) -> tuple[str, ...]:
    """Check a revocation list. An entry that could never match a slip is an error."""
    if isinstance(entries, str):
        raise TypeError("revoked must be a list of slip ids, not one string")
    prefixes = tuple(entry.strip().lower() for entry in entries)
    for prefix in prefixes:
        if not _REVOKED_RE.fullmatch(prefix):
            raise ValueError(
                f"revoked entry {prefix!r} is not a slip id: use the slip_id from the "
                "audit log or from 'mcp-scope inspect'"
            )
    return prefixes


def _friendly(error: str, tool: str) -> str:
    for pattern, template in _REASONS:
        m = pattern.search(error)
        if m:
            return template.format(*m.groups(), tool=tool)
    return "blocked by a rule in the slip"


class Verifier:
    """Checks slips for one server.

    ``server`` must match the server the slip was granted for, so a slip made
    for one server is useless on another, even if both trust the same key.

    ``revoked`` lists slips to refuse. Each entry is a ``slip_id`` as shown in
    the audit log and by ``mcp-scope inspect``, or a full revocation id.
    """

    def __init__(
        self,
        public_key: bsc.PublicKey,
        server: str,
        *,
        clock: Callable[[], datetime] | None = None,
        revoked: Iterable[str] = (),
    ) -> None:
        if not server:
            raise ValueError("server is required: the URL or name slips are granted for")
        self.public_key = public_key
        self.server = server
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._revoked = _revoked_prefixes(revoked)
        self.protecting = False  # set by mcp_scope.server.protect()

    # -- the slip on its own -------------------------------------------------

    def _authorizer(
        self, token: bsc.Biscuit, tool: str | None, args: Mapping[str, Any], listing: bool
    ) -> bsc.Authorizer:
        az = bsc.AuthorizerBuilder("allow if true;")
        limits = az.limits()
        limits.max_steps, limits.max_time = _MAX_STEPS, _MAX_TIME
        az.set_limits(limits)
        az.add_fact(bsc.Fact("server({s})", {"s": self.server}))
        az.add_fact(bsc.Fact("time({t})", {"t": self._clock()}))
        if tool is not None:
            az.add_fact(bsc.Fact("tool({t})", {"t": tool}))
        if listing:
            az.add_fact(bsc.Fact("listing(true)", {}))
        for name, value in args.items():
            # Only 64-bit whole numbers become facts. bool is an int in Python; skip
            # it. Anything else is absent, so a cap on it fails closed.
            if isinstance(name, str) and type(value) is int and is_int64(value):
                az.add_fact(bsc.Fact("arg({k}, {v})", {"k": name, "v": value}))
        return az.build(token)

    def _open(
        self, slip: str, tool: str | None = None, args: Mapping[str, Any] | None = None
    ) -> tuple[bsc.Biscuit, bsc.Authorizer, SlipInfo]:
        """Read a slip and check all that does not depend on the call.

        Raises SlipRejected and nothing else, so no caller can miss a bad slip.
        """
        try:
            token = parse(slip, self.public_key)
        except Exception:  # noqa: BLE001 - whatever it is, it is not a slip
            raise SlipRejected("slip is not valid or not signed by the trusted key") from None
        slip_id = token.revocation_ids[0][:SLIP_ID_LENGTH]
        try:
            if any(rid.startswith(self._revoked) for rid in token.revocation_ids):
                raise SlipRejected("slip has been revoked")
            if token.block_count() != 1:
                # Any holder can add a block, with any rules in it, and no key. Until
                # `narrow` ships there is no honest use for one, so none of it runs.
                raise SlipRejected("narrowed slips are not supported yet")
            az = self._authorizer(token, tool, args or {}, listing=False)
            return token, az, self._info(token, az)
        except SlipRejected as exc:
            raise SlipRejected(str(exc), slip_id) from None
        except Exception:  # noqa: BLE001 - run limits, a broken clock: fail closed
            raise SlipRejected("slip could not be evaluated", slip_id) from None

    def _info(self, token: bsc.Biscuit, az: bsc.Authorizer) -> SlipInfo:
        version = _one(az, "mcp_scope")
        if version != FORMAT_VERSION:
            raise SlipRejected(f"slip format v{version} is not supported; make a new slip")
        if _fact_values(az, "max_calls"):
            # Call counting does not exist yet. A call limit that is not
            # enforced is worse than none, so such slips are refused outright.
            raise SlipRejected("call limits are not supported yet; make a slip without one")
        server = _one(az, "audience")
        if server != self.server:
            raise SlipRejected("slip is for a different server")
        subjects = _fact_values(az, "subject")
        ids = tuple(token.revocation_ids)
        return SlipInfo(
            issuer=_one(az, "issuer"),
            subject=subjects[0] if subjects else None,
            server=server,
            expires=_one(az, "expires"),
            slip_id=ids[0][:SLIP_ID_LENGTH],
            revocation_ids=ids,
            blocks=token.block_count(),
        )

    def inspect(self, slip: str) -> SlipInfo:
        """Validate a slip without a tool call: signature, format, server, expiry.

        Raises SlipRejected with a short reason if anything is wrong.
        """
        _, _, info = self._open(slip)
        if info.expires < self._clock():
            raise SlipRejected("slip has expired", info.slip_id)
        return info

    # -- one call ------------------------------------------------------------

    def check(self, slip: str, tool: str, arguments: Mapping[str, Any] | None = None) -> Decision:
        """Decide one tool call. Never raises for a bad slip or an odd argument: denies.

        Pass only arguments the tool really reads. A cap is met by any argument
        with the right name, so one that the tool ignores would satisfy it.
        :func:`mcp_scope.server.protect` filters them by the tool's schema.
        """
        args = dict(arguments or {})
        try:
            _, az, info = self._open(slip, tool, args)
        except SlipRejected as exc:
            return Decision(False, str(exc), tool, None, args, exc.slip_id)
        allowed, reason = False, "slip could not be evaluated"
        try:
            az.authorize()
            allowed, reason = True, "allowed"
        except bsc.UnauthorizedError as exc:
            reason = _friendly(str(exc), tool)
        except Exception:  # noqa: BLE001, S110 - run limits, Datalog errors: stay denied
            pass
        return Decision(allowed, reason, tool, info, args, info.slip_id)

    def visible_tools(self, slip: str, tools: Iterable[str]) -> list[str]:
        """The subset of ``tools`` this slip could ever call (argument ranges ignored)."""
        try:
            token, _, _ = self._open(slip)
        except SlipRejected:
            return []
        out = []
        for name in tools:
            try:
                self._authorizer(token, name, {}, listing=True).authorize()
                out.append(name)
            except Exception:  # noqa: BLE001, S112 - anything but allow hides the tool
                continue
        return out

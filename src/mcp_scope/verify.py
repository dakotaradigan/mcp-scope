"""Check a slip against one tool call. Fail closed: any doubt means no.

    verifier = Verifier(public_key, server="https://example.com/mcp")
    decision = verifier.check(slip, "book_flight", {"amount": 600})
    decision.allowed  # False
    decision.reason   # "book_flight: amount is out of range"

This module has no MCP dependency. :mod:`mcp_scope.server` plugs it into an
MCP server.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import biscuit_auth as bsc

from .slip import FORMAT_VERSION, SLIP_ID_LENGTH, SlipError, parse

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
    tool: str
    slip: SlipInfo | None = None
    arguments: Mapping[str, Any] = field(default_factory=dict)


class SlipRejected(Exception):
    """The slip itself is bad (not the call). Carries a short, safe reason."""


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

    # -- the slip on its own -------------------------------------------------

    def _authorizer(
        self, token: bsc.Biscuit, tool: str | None, args: Mapping[str, Any], listing: bool
    ) -> bsc.Authorizer:
        az = bsc.AuthorizerBuilder("allow if true;")
        az.add_fact(bsc.Fact("server({s})", {"s": self.server}))
        az.add_fact(bsc.Fact("time({t})", {"t": self._clock()}))
        if tool is not None:
            az.add_fact(bsc.Fact("tool({t})", {"t": tool}))
        if listing:
            az.add_fact(bsc.Fact("listing(true)", {}))
        for name, value in args.items():
            # Only whole numbers become facts. bool is an int in Python; skip it.
            # Anything else is absent, so a cap on it fails closed.
            if isinstance(name, str) and isinstance(value, int) and not isinstance(value, bool):
                az.add_fact(bsc.Fact("arg({k}, {v})", {"k": name, "v": value}))
        return az.build(token)

    def _token(self, slip: str) -> bsc.Biscuit:
        try:
            token = parse(slip, self.public_key)
        except SlipError:
            raise SlipRejected("slip is not valid or not signed by the trusted key") from None
        if any(rid.startswith(self._revoked) for rid in token.revocation_ids):
            raise SlipRejected("slip has been revoked")
        return token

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
        token = self._token(slip)
        az = self._authorizer(token, None, {}, listing=False)
        info = self._info(token, az)
        if info.expires < self._clock():
            raise SlipRejected("slip has expired")
        return info

    # -- one call ------------------------------------------------------------

    def check(self, slip: str, tool: str, arguments: Mapping[str, Any] | None = None) -> Decision:
        """Decide one tool call. Never raises for a bad slip: returns a denial."""
        args = dict(arguments or {})
        try:
            token = self._token(slip)
            az = self._authorizer(token, tool, args, listing=False)
            info = self._info(token, az)
        except SlipRejected as exc:
            return Decision(False, str(exc), tool, None, args)
        try:
            az.authorize()
        except bsc.AuthorizationError as exc:
            return Decision(False, _friendly(str(exc), tool), tool, info, args)
        except Exception:  # noqa: BLE001 - limits, Datalog errors: fail closed
            return Decision(False, "slip could not be evaluated", tool, info, args)
        return Decision(True, "allowed", tool, info, args)

    def visible_tools(self, slip: str, tools: Iterable[str]) -> list[str]:
        """The subset of ``tools`` this slip could ever call (argument ranges ignored)."""
        try:
            token = self._token(slip)
            self._info(token, self._authorizer(token, None, {}, listing=False))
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

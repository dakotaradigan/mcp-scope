"""Permission slips: what an agent may do, on which server, until when, and who said so.

A slip is a Biscuit token. Its first block (the authority block) is signed by
the issuer's private key. It holds:

* facts that describe the slip (format version, who issued it, who it is for,
  which server it is for);
* checks that every tool call must pass (right server, allowed tool, not
  expired, arguments inside their ranges).

At call time the server adds facts about the call, such as
``server("https://example.com/mcp")``, ``tool("ask")``,
``time(2026-12-19T06:00:00Z)`` and ``arg("amount", 600)``, and runs the
checks. Any failed check blocks the call. See :mod:`mcp_scope.verify`.

Every value goes into Datalog as a bound parameter, never by string pasting,
so a tool or subject name cannot inject extra rules.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import biscuit_auth as bsc

FORMAT_VERSION = 2
DEFAULT_TTL = timedelta(hours=24)
# Kept short on purpose: until a slip is bound to its holder (see the roadmap in
# the README), a stolen slip works for whoever holds it until it expires.
MAX_TTL = timedelta(days=30)
# How much of a slip's first revocation id is shown to people: 64 bits.
SLIP_ID_LENGTH = 16

_NAME_RE = re.compile(r"^[A-Za-z0-9_.:\-/@]{1,128}$")
_SERVER_RE = re.compile(r"^[A-Za-z0-9_.:\-/@%?=&~+]{1,512}$")


class SlipError(ValueError):
    """A slip could not be built or read."""


@dataclass(frozen=True)
class ArgCap:
    """An allowed range for one integer argument of one tool.

    Both ends are inclusive. A cap of ``book_flight.amount=500`` means
    0 <= amount <= 500, so a negative amount cannot slip under the cap.
    """

    tool: str
    arg: str
    max: int
    min: int = 0

    def __post_init__(self) -> None:
        _name(self.tool, "tool")
        _name(self.arg, "argument")
        for limit in (self.min, self.max):
            if type(limit) is not int or not is_int64(limit):
                raise SlipError(f"cap on {self.tool}.{self.arg}: {limit!r} is not a whole number")
        if self.min > self.max:
            raise SlipError(f"cap on {self.tool}.{self.arg}: low end is above high end")

    @classmethod
    def parse(cls, text: str) -> ArgCap:
        """Parse ``TOOL.ARG=MAX`` (range 0..MAX) or ``TOOL.ARG=MIN..MAX``.

        Tool names may contain dots, so the last dot is the one that splits.
        """
        m = re.fullmatch(r"\s*([^=\s]+)\.([^.=\s]+)\s*=\s*(?:(-?\d+)\.\.)?(-?\d+)\s*", text)
        if not m:
            raise SlipError(
                f"bad cap '{text}': use TOOL.ARG=MAX or TOOL.ARG=MIN..MAX, "
                "e.g. book_flight.amount=500"
            )
        low = int(m.group(3)) if m.group(3) is not None else 0
        return cls(m.group(1), m.group(2), int(m.group(4)), low)


@dataclass(frozen=True)
class Scope:
    """What a slip allows. Build one, then pass it to :func:`mint`."""

    tools: tuple[str, ...]
    expires: datetime
    issuer: str
    server: str
    subject: str | None = None
    caps: tuple[ArgCap, ...] = field(default_factory=tuple)
    issued_at: datetime | None = None

    def __post_init__(self) -> None:
        if not self.tools:
            raise SlipError("a slip must name at least one tool")
        for t in self.tools:
            _name(t, "tool")
        _name(self.issuer, "issuer")
        if not isinstance(self.server, str) or not _SERVER_RE.fullmatch(self.server):
            raise SlipError(
                "a slip must name the one server it is for, e.g. https://example.com/mcp"
            )
        if self.subject is not None:
            _name(self.subject, "subject")
        if self.expires.tzinfo is None:
            raise SlipError("expiry must include a time zone")
        for cap in self.caps:
            if cap.tool not in self.tools:
                raise SlipError(f"cap on '{cap.tool}' but that tool is not in the slip")


def is_int64(value: int) -> bool:
    """Biscuit integers are 64-bit. A larger one cannot become a fact."""
    return -(2**63) <= value < 2**63


def _name(value: str, kind: str) -> str:
    if not isinstance(value, str) or not _NAME_RE.fullmatch(value):
        raise SlipError(f"bad {kind} name {value!r}: use 1-128 letters, digits or _ . : - / @")
    return value


def resolve_expiry(
    until: datetime | None = None,
    ttl: timedelta | None = None,
    now: datetime | None = None,
) -> datetime:
    """Pick the expiry time for a new slip.

    An explicit ``until`` wins, then ``ttl`` from now, then DEFAULT_TTL.
    Expiry must be in the future and no further than MAX_TTL away, so a
    forgotten or stolen slip does not live long.
    """
    now = now or datetime.now(timezone.utc)
    if until is not None and ttl is not None:
        raise SlipError("give an expiry time or a duration, not both")
    if until is not None:
        expires = until if until.tzinfo else until.replace(tzinfo=timezone.utc)
    else:
        expires = now + (ttl if ttl is not None else DEFAULT_TTL)
    if expires <= now:
        raise SlipError("expiry is in the past")
    if expires - now > MAX_TTL:
        raise SlipError(f"expiry is more than {MAX_TTL.days} days away")
    return expires.astimezone(timezone.utc).replace(microsecond=0)


def mint(scope: Scope, private_key: bsc.PrivateKey) -> str:
    """Sign a new slip and return it as a base64 string."""
    now = datetime.now(timezone.utc).replace(microsecond=0)
    issued_at = (scope.issued_at or now).replace(microsecond=0)
    if scope.expires.replace(microsecond=0) - min(issued_at, now) > MAX_TTL:
        raise SlipError(f"expiry is more than {MAX_TTL.days} days away")
    builder = bsc.BiscuitBuilder()

    builder.add_fact(bsc.Fact("mcp_scope({v})", {"v": FORMAT_VERSION}))
    builder.add_fact(bsc.Fact("issuer({who})", {"who": scope.issuer}))
    builder.add_fact(bsc.Fact("issued_at({t})", {"t": issued_at}))
    builder.add_fact(bsc.Fact("audience({s})", {"s": scope.server}))
    builder.add_fact(bsc.Fact("expires({t})", {"t": scope.expires}))
    if scope.subject:
        builder.add_fact(bsc.Fact("subject({s})", {"s": scope.subject}))

    builder.add_check(bsc.Check("check if server($s), $s == {s}", {"s": scope.server}))
    builder.add_check(
        bsc.Check("check if tool($t), {tools}.contains($t)", {"tools": set(scope.tools)})
    )
    builder.add_check(bsc.Check("check if time($now), $now <= {exp}", {"exp": scope.expires}))
    for cap in scope.caps:
        # Passes for other tools. For the capped tool the argument must be
        # present and inside the range; a missing argument fails closed.
        # listing(true) is set only by the verifier when it works out which
        # tools to show in tools/list, never on a real call.
        builder.add_check(
            bsc.Check(
                "check if tool($t), $t != {tool} or listing(true) "
                "or arg({arg}, $v), $v >= {min}, $v <= {max}",
                {"tool": cap.tool, "arg": cap.arg, "min": cap.min, "max": cap.max},
            )
        )

    return builder.build(private_key).to_base64()


# ---------------------------------------------------------------------------
# Reading slips back as plain English
# ---------------------------------------------------------------------------

_HIDDEN = "\x00"  # lines that repeat another line in plainer words

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^mcp_scope\((\d+)\);$"), _HIDDEN),
    (re.compile(r'^issuer\("(.+)"\);$'), "Approved by {0}"),
    (re.compile(r'^subject\("(.+)"\);$'), "For {0}"),
    (re.compile(r'^audience\("(.+)"\);$'), "Only on server {0}"),
    (re.compile(r"^issued_at\((\S+)\);$"), "Issued {0}"),
    (re.compile(r"^expires\((\S+)\);$"), _HIDDEN),
    (re.compile(r'^check if server\(\$s\), \$s == "(.+)";$'), _HIDDEN),
    (re.compile(r"^check if tool\(\$t\), \{(.+)\}\.contains\(\$t\);$"), "Tools: {0}"),
    (re.compile(r"^check if time\(\$now\), \$now <= (\S+);$"), "Expires {0}"),
    (
        re.compile(
            r'^check if tool\(\$t\), \$t != "(.+)" or listing\(true\) or arg\("(.+)", \$v\), '
            r"\$v >= (-?\d+), \$v <= (-?\d+);$"
        ),
        "{0}: {1} from {2} to {3}",
    ),
]


def _describe_line(line: str) -> str:
    for pattern, template in _PATTERNS:
        m = pattern.match(line)
        if m:
            groups = [g.replace('"', "") for g in m.groups()]
            if template.startswith("Tools:"):
                groups = [", ".join(sorted(x.strip() for x in groups[0].split(",")))]
            return template.format(*groups)
    return f"(raw) {line}"


def _printable(text: str) -> str:
    """Escape control characters, so a slip cannot rewrite the terminal that shows it."""
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in text)


@dataclass(frozen=True)
class SlipSummary:
    verified: bool
    blocks: list[list[str]]
    revocation_ids: list[str]

    def to_text(self) -> str:
        out = [
            "Signature: verified"
            if self.verified
            else "Signature: NOT checked (no public key given)",
            f"Slip ID: {self.revocation_ids[0][:SLIP_ID_LENGTH]}",
        ]
        for i, lines in enumerate(self.blocks):
            out.append(
                "\nOriginal slip:"
                if i == 0
                else f"\nAdded by a holder, step {i}. NOT signed by the issuer. "
                "Servers refuse this slip:"
            )
            out.extend(f"  - {_printable(line)}" for line in lines if line != _HIDDEN)
        return "\n".join(out)


def parse(slip: str, public_key: bsc.PublicKey | None) -> bsc.Biscuit | bsc.UnverifiedBiscuit:
    """Decode a slip. With a public key the signature chain is checked."""
    try:
        if public_key is None:
            return bsc.UnverifiedBiscuit.from_base64(slip.strip())
        return bsc.Biscuit.from_base64(slip.strip(), public_key)
    except (bsc.BiscuitValidationError, bsc.BiscuitSerializationError, ValueError) as exc:
        raise SlipError(f"not a valid slip: {exc}") from None


def describe(slip: str, public_key: bsc.PublicKey | None = None) -> SlipSummary:
    """Read a slip and describe each block in plain English.

    With a public key, the signature chain is checked first. Without one the
    content is shown but marked as unverified: never trust it for access.
    Blocks added by a holder are shown raw.
    """
    token = parse(slip, public_key)
    lines = [ln.strip() for ln in token.block_source(0).split("\n") if ln.strip()]
    blocks = [[_describe_line(ln) for ln in lines]]
    # Anyone who holds a slip can add a block with any text in it. Show it as one
    # raw line: in plain English it could pass for something the issuer said.
    for i in range(1, token.block_count()):
        blocks.append([f"(raw) {token.block_source(i).strip()}"])
    return SlipSummary(public_key is not None, blocks, list(token.revocation_ids))

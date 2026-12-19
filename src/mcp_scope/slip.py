"""Permission slips: what an agent may do, until when, and who said so.

A slip is a Biscuit token. Its first block (the authority block) is signed by
the issuer's private key. It holds:

* facts that describe the slip (who issued it, who it is for, call budget);
* checks that every tool call must pass (allowed tools, expiry, argument caps).

At call time the server adds facts about the call, such as ``tool("ask")``,
``time(2026-12-19T06:00:00Z)`` and ``arg("amount", 600)``, and runs the
checks. Any failed check blocks the call.

Every value goes into Datalog as a bound parameter, never by string pasting,
so a tool or subject name cannot inject extra rules.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import biscuit_auth as bsc

FORMAT_VERSION = 1
DEFAULT_TTL = timedelta(hours=24)
MAX_TTL = timedelta(days=365)

_NAME_RE = re.compile(r"^[A-Za-z0-9_.:\-/@]{1,128}$")


class SlipError(ValueError):
    """A slip could not be built or read."""


@dataclass(frozen=True)
class ArgCap:
    """An upper bound on one integer argument of one tool, e.g. book_flight.amount <= 500."""

    tool: str
    arg: str
    max: int

    @classmethod
    def parse(cls, text: str) -> ArgCap:
        """Parse ``TOOL.ARG=N``, e.g. ``book_flight.amount=500``."""
        m = re.fullmatch(r"\s*([^.=\s]+)\.([^=\s]+)\s*=\s*(-?\d+)\s*", text)
        if not m:
            raise SlipError(f"bad cap '{text}': use TOOL.ARG=NUMBER, e.g. book_flight.amount=500")
        return cls(_name(m.group(1), "tool"), _name(m.group(2), "argument"), int(m.group(3)))


@dataclass(frozen=True)
class Scope:
    """What a slip allows. Build one, then pass it to :func:`mint`."""

    tools: tuple[str, ...]
    expires: datetime
    issuer: str
    subject: str | None = None
    max_calls: int | None = None
    caps: tuple[ArgCap, ...] = field(default_factory=tuple)
    issued_at: datetime | None = None

    def __post_init__(self) -> None:
        if not self.tools:
            raise SlipError("a slip must name at least one tool")
        for t in self.tools:
            _name(t, "tool")
        _name(self.issuer, "issuer")
        if self.subject is not None:
            _name(self.subject, "subject")
        if self.expires.tzinfo is None:
            raise SlipError("expiry must include a time zone")
        if self.max_calls is not None and self.max_calls < 1:
            raise SlipError("max calls must be 1 or more")
        for cap in self.caps:
            if cap.tool not in self.tools:
                raise SlipError(f"cap on '{cap.tool}' but that tool is not in the slip")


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
    forgotten slip cannot live forever.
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
    issued_at = (scope.issued_at or datetime.now(timezone.utc)).replace(microsecond=0)
    builder = bsc.BiscuitBuilder()

    builder.add_fact(bsc.Fact("mcp_scope({v})", {"v": FORMAT_VERSION}))
    builder.add_fact(bsc.Fact("issuer({who})", {"who": scope.issuer}))
    builder.add_fact(bsc.Fact("issued_at({t})", {"t": issued_at}))
    if scope.subject:
        builder.add_fact(bsc.Fact("subject({s})", {"s": scope.subject}))
    if scope.max_calls is not None:
        builder.add_fact(bsc.Fact("max_calls({n})", {"n": scope.max_calls}))

    builder.add_check(
        bsc.Check("check if tool($t), {tools}.contains($t)", {"tools": set(scope.tools)})
    )
    builder.add_check(bsc.Check("check if time($now), $now <= {exp}", {"exp": scope.expires}))
    for cap in scope.caps:
        # Passes for other tools; for the capped tool the argument must be
        # present and at most the cap. A missing argument fails closed.
        builder.add_check(
            bsc.Check(
                "check if tool($t), $t != {tool} or arg({arg}, $v), $v <= {max}",
                {"tool": cap.tool, "arg": cap.arg, "max": cap.max},
            )
        )

    return builder.build(private_key).to_base64()


# ---------------------------------------------------------------------------
# Reading slips back as plain English
# ---------------------------------------------------------------------------

_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"^mcp_scope\((\d+)\);$"), "format v{0}"),
    (re.compile(r'^issuer\("(.+)"\);$'), "Approved by {0}"),
    (re.compile(r'^subject\("(.+)"\);$'), "For {0}"),
    (re.compile(r'^delegated_to\("(.+)"\);$'), "Handed on to {0}"),
    (re.compile(r"^issued_at\((\S+)\);$"), "Issued {0}"),
    (re.compile(r"^max_calls\((\d+)\);$"), "At most {0} calls"),
    (re.compile(r"^check if tool\(\$t\), \{(.+)\}\.contains\(\$t\);$"), "Tools: {0}"),
    (re.compile(r"^check if time\(\$now\), \$now <= (\S+);$"), "Expires {0}"),
    (
        re.compile(r'^check if tool\(\$t\), \$t != "(.+)" or arg\("(.+)", \$v\), \$v <= (-?\d+);$'),
        "{0}: {1} at most {2}",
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


@dataclass(frozen=True)
class SlipSummary:
    verified: bool
    blocks: list[list[str]]
    revocation_ids: list[str]

    def to_text(self) -> str:
        out = []
        out.append(
            "Signature: verified"
            if self.verified
            else "Signature: NOT checked (no public key given)"
        )
        for i, lines in enumerate(self.blocks):
            title = "Original slip" if i == 0 else f"Narrowed, step {i}"
            out.append(f"\n{title}:")
            out.extend(f"  - {line}" for line in lines if not line.startswith("format v"))
        return "\n".join(out)


def describe(slip: str, public_key: bsc.PublicKey | None = None) -> SlipSummary:
    """Read a slip and describe each block in plain English.

    With a public key, the signature chain is checked first. Without one the
    content is shown but marked as unverified: never trust it for access.
    """
    try:
        token = (
            bsc.Biscuit.from_base64(slip.strip(), public_key)
            if public_key is not None
            else bsc.UnverifiedBiscuit.from_base64(slip.strip())
        )
    except (bsc.BiscuitValidationError, bsc.BiscuitSerializationError, ValueError) as exc:
        raise SlipError(f"not a valid slip: {exc}") from None

    blocks = []
    for i in range(token.block_count()):
        source = token.block_source(i)
        lines = [ln.strip() for ln in source.splitlines() if ln.strip()]
        blocks.append([_describe_line(ln) for ln in lines])
    return SlipSummary(public_key is not None, blocks, list(token.revocation_ids))

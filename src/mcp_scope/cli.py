"""Command line: mcp-scope keygen | grant | inspect."""

from __future__ import annotations

import argparse
import re
import sys
from datetime import datetime, timedelta, timezone

from . import __version__
from .keys import (
    KeyFormatError,
    SigningKeys,
    load_private_key,
    load_public_key,
    write_private_key_file,
)
from .slip import ArgCap, Scope, SlipError, describe, mint, resolve_expiry

_DURATION_RE = re.compile(r"^(\d+)([mhdw])$")
_UNITS = {"m": "minutes", "h": "hours", "d": "days", "w": "weeks"}


def parse_duration(text: str) -> timedelta:
    m = _DURATION_RE.fullmatch(text.strip())
    if not m:
        raise argparse.ArgumentTypeError("use a number and a unit, e.g. 30m, 12h, 7d, 2w")
    return timedelta(**{_UNITS[m.group(2)]: int(m.group(1))})


def parse_until(text: str) -> datetime:
    try:
        value = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    except ValueError:
        raise argparse.ArgumentTypeError(
            "use an ISO date or time, e.g. 2027-01-31 or 2027-01-31T17:00:00Z"
        ) from None
    if len(text.strip()) == 10:  # a bare date means the end of that day, UTC
        value = value.replace(hour=23, minute=59, second=59)
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def _cmd_keygen(args: argparse.Namespace) -> int:
    keys = SigningKeys.generate()
    if args.out:
        write_private_key_file(args.out, keys)
        print(f"Private key written to {args.out} (mode 0600). Keep it secret.", file=sys.stderr)
    else:
        print(
            "Private key (keep secret, e.g. in a secrets manager or MCP_SCOPE_PRIVATE_KEY):",
            file=sys.stderr,
        )
        print(keys.private_text())
    print(
        "Public key (safe to share; give it to your MCP server as MCP_SCOPE_PUBLIC_KEY):",
        file=sys.stderr,
    )
    print(keys.public_text())
    return 0


def _cmd_grant(args: argparse.Namespace) -> int:
    private_key = load_private_key(path=args.key_file)
    scope = Scope(
        tools=tuple(dict.fromkeys(args.tool)),
        expires=resolve_expiry(until=args.until, ttl=args.ttl),
        issuer=args.issuer,
        server=args.server,
        subject=args.subject,
        caps=tuple(ArgCap.parse(c) for c in args.cap),
    )
    print(mint(scope, private_key))
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    slip = args.slip if args.slip != "-" else sys.stdin.read()
    public_key = None
    if args.public_key or args.public_key_file:
        public_key = load_public_key(value=args.public_key, path=args.public_key_file)
    print(describe(slip, public_key).to_text())
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mcp-scope",
        description="Signed, scoped, expiring permission slips for MCP tool calls. "
        "Experimental: not for production use.",
    )
    p.add_argument("--version", action="version", version=f"mcp-scope {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    k = sub.add_parser("keygen", help="make a new signing key pair")
    k.add_argument("--out", help="write the private key to this new file instead of stdout")
    k.set_defaults(func=_cmd_keygen)

    g = sub.add_parser("grant", help="sign a new permission slip")
    g.add_argument(
        "--tool",
        action="append",
        required=True,
        help="a tool the slip allows; repeat for more tools",
    )
    g.add_argument("--issuer", required=True, help="who approves this slip, e.g. your name")
    g.add_argument(
        "--server",
        required=True,
        help="the one MCP server this slip works on, e.g. https://example.com/mcp",
    )
    g.add_argument("--for", dest="subject", help="who the slip is for, e.g. acme-recruiter")
    when = g.add_mutually_exclusive_group()
    when.add_argument("--until", type=parse_until, help="expiry, e.g. 2027-01-31")
    when.add_argument(
        "--ttl", type=parse_duration, help="lifetime, e.g. 12h or 7d (default 24h, at most 30d)"
    )
    g.add_argument(
        "--cap",
        action="append",
        default=[],
        help="allowed range TOOL.ARG=MAX (means 0..MAX) or TOOL.ARG=MIN..MAX, "
        "e.g. book_flight.amount=500",
    )
    g.add_argument("--key-file", help="private key file (default: $MCP_SCOPE_PRIVATE_KEY)")
    g.set_defaults(func=_cmd_grant)

    i = sub.add_parser("inspect", help="show what a slip allows, in plain English")
    i.add_argument("slip", help="the slip, or - to read it from stdin")
    i.add_argument("--public-key", help="check the signature with this public key")
    i.add_argument("--public-key-file", help="check the signature with the key in this file")
    i.set_defaults(func=_cmd_inspect)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (SlipError, KeyFormatError, FileExistsError, FileNotFoundError) as exc:
        print(f"mcp-scope: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())

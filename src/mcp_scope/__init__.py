"""mcp-scope: signed, scoped, expiring permission slips for MCP tool calls.

Experimental. Not for production use: see the known gaps in SECURITY.md.
"""

from .keys import (
    KeyFormatError,
    SigningKeys,
    load_private_key,
    load_public_key,
    private_key_from_text,
    public_key_from_text,
)
from .slip import ArgCap, Scope, SlipError, SlipSummary, describe, mint, resolve_expiry
from .verify import Decision, SlipInfo, SlipRejected, Verifier

__version__ = "0.1.0.dev0"

__all__ = [
    "ArgCap",
    "Decision",
    "KeyFormatError",
    "Scope",
    "SigningKeys",
    "SlipError",
    "SlipInfo",
    "SlipRejected",
    "SlipSummary",
    "__version__",
    "describe",
    "load_private_key",
    "load_public_key",
    "mint",
    "private_key_from_text",
    "public_key_from_text",
    "resolve_expiry",
    "Verifier",
]

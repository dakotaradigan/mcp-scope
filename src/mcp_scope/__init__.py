"""mcp-scope: signed, scoped, expiring permission slips for MCP tool calls."""

from .keys import (
    KeyFormatError,
    SigningKeys,
    load_private_key,
    load_public_key,
    private_key_from_text,
    public_key_from_text,
)
from .slip import ArgCap, Scope, SlipError, SlipSummary, describe, mint, resolve_expiry

__version__ = "0.0.1"

__all__ = [
    "ArgCap",
    "KeyFormatError",
    "Scope",
    "SigningKeys",
    "SlipError",
    "SlipSummary",
    "__version__",
    "describe",
    "load_private_key",
    "load_public_key",
    "mint",
    "private_key_from_text",
    "public_key_from_text",
    "resolve_expiry",
]

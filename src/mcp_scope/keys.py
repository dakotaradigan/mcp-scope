"""Signing keys.

A slip is signed with a private key and checked with the matching public key.
Only the issuer (you) holds the private key. MCP servers need only the public
key, so a leaked server config cannot be used to mint new slips.

Text formats (both are single lines, safe for env vars):

    public:  ed25519/<64 hex chars>
    private: ed25519-private/<64 hex chars>
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import biscuit_auth as bsc

PRIVATE_KEY_ENV = "MCP_SCOPE_PRIVATE_KEY"
PUBLIC_KEY_ENV = "MCP_SCOPE_PUBLIC_KEY"

_PUBLIC_PREFIX = "ed25519/"
_PRIVATE_PREFIX = "ed25519-private/"


class KeyFormatError(ValueError):
    """A key could not be read. The message never contains key material."""


@dataclass(frozen=True)
class SigningKeys:
    private_key: bsc.PrivateKey
    public_key: bsc.PublicKey

    @classmethod
    def generate(cls) -> SigningKeys:
        kp = bsc.KeyPair()
        return cls(kp.private_key, kp.public_key)

    @classmethod
    def from_private(cls, private_key: bsc.PrivateKey) -> SigningKeys:
        kp = bsc.KeyPair.from_private_key(private_key)
        return cls(kp.private_key, kp.public_key)

    def private_text(self) -> str:
        return private_key_to_text(self.private_key)

    def public_text(self) -> str:
        return public_key_to_text(self.public_key)


def public_key_to_text(key: bsc.PublicKey) -> str:
    return _PUBLIC_PREFIX + key.to_bytes().hex()


def private_key_to_text(key: bsc.PrivateKey) -> str:
    return _PRIVATE_PREFIX + key.to_bytes().hex()


def _decode_hex(text: str, prefix: str, kind: str) -> bytes:
    text = text.strip()
    if not text.startswith(prefix):
        raise KeyFormatError(f"{kind} key must start with '{prefix}'")
    try:
        raw = bytes.fromhex(text[len(prefix) :])
    except ValueError:
        raise KeyFormatError(f"{kind} key is not valid hex") from None
    if len(raw) != 32:
        raise KeyFormatError(f"{kind} key must be 32 bytes")
    return raw


def public_key_from_text(text: str) -> bsc.PublicKey:
    raw = _decode_hex(text, _PUBLIC_PREFIX, "public")
    return bsc.PublicKey.from_bytes(raw, bsc.Algorithm.Ed25519)


def private_key_from_text(text: str) -> bsc.PrivateKey:
    if text.strip().startswith(_PUBLIC_PREFIX):
        raise KeyFormatError("got a public key where a private key is needed")
    raw = _decode_hex(text, _PRIVATE_PREFIX, "private")
    return bsc.PrivateKey.from_bytes(raw, bsc.Algorithm.Ed25519)


def _read_value(value: str | None, path: str | os.PathLike | None, env: str) -> str | None:
    if value:
        return value
    if path:
        return Path(path).read_text(encoding="utf-8").strip()
    return os.environ.get(env) or None


def load_private_key(
    value: str | None = None, path: str | os.PathLike | None = None
) -> bsc.PrivateKey:
    """Load a private key from a value, a file, or $MCP_SCOPE_PRIVATE_KEY, in that order."""
    text = _read_value(value, path, PRIVATE_KEY_ENV)
    if not text:
        raise KeyFormatError(f"no private key: pass --key-file or set {PRIVATE_KEY_ENV}")
    return private_key_from_text(text)


def load_public_key(
    value: str | None = None, path: str | os.PathLike | None = None
) -> bsc.PublicKey:
    """Load a public key from a value, a file, or $MCP_SCOPE_PUBLIC_KEY, in that order."""
    text = _read_value(value, path, PUBLIC_KEY_ENV)
    if not text:
        raise KeyFormatError(f"no public key: pass --public-key or set {PUBLIC_KEY_ENV}")
    return public_key_from_text(text)


def write_private_key_file(path: str | os.PathLike, keys: SigningKeys) -> None:
    """Write the private key to a new file readable only by the owner (mode 0600)."""
    p = Path(path)
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(keys.private_text() + "\n")

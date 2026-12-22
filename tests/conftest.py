from datetime import datetime, timedelta, timezone

import pytest

from mcp_scope import Scope, SigningKeys, Verifier, mint

SERVER = "https://travel.example/mcp"
NOW = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)


@pytest.fixture
def keys() -> SigningKeys:
    # Throwaway keys made at test time. Never commit real keys.
    return SigningKeys.generate()


def make_slip(keys: SigningKeys, **kw) -> str:
    base = {
        "tools": ("analyze_fit",),
        "expires": NOW + timedelta(days=1),
        "issuer": "dakota",
        "server": SERVER,
    }
    base.update(kw)
    return mint(Scope(**base), keys.private_key)


def make_verifier(keys: SigningKeys, now: datetime = NOW, **kw) -> Verifier:
    return Verifier(keys.public_key, kw.pop("server", SERVER), clock=lambda: now, **kw)

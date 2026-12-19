from datetime import datetime, timezone

import biscuit_auth as bsc
import pytest

from mcp_scope import SigningKeys


@pytest.fixture
def keys() -> SigningKeys:
    # Throwaway keys made at test time. Never commit real keys.
    return SigningKeys.generate()


def authorize(slip: str, public_key, tool: str, args: dict | None = None, now=None) -> bool:
    """Minimal stand-in for the milestone 2 verifier, to test slip semantics."""
    token = bsc.Biscuit.from_base64(slip, public_key)
    az = bsc.AuthorizerBuilder("allow if true;")
    az.add_fact(bsc.Fact("tool({t})", {"t": tool}))
    az.add_fact(bsc.Fact("time({n})", {"n": now or datetime.now(timezone.utc)}))
    for k, v in (args or {}).items():
        az.add_fact(bsc.Fact("arg({k}, {v})", {"k": k, "v": v}))
    try:
        az.build(token).authorize()
        return True
    except bsc.AuthorizationError:
        return False

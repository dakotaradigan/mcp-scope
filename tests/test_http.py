"""The README setup over real Streamable HTTP: slips arrive as bearer tokens."""

from datetime import timedelta

import anyio
import pytest

from mcp_scope import ArgCap, Scope, SigningKeys, Verifier, mint, resolve_expiry
from mcp_scope.server import protect, slip_auth

httpx = pytest.importorskip("httpx")

try:  # mcp 2.x
    from mcp.server.mcpserver import MCPServer as Server
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as Server

URL = "http://localhost:8000/mcp"
HEADERS = {"accept": "application/json, text/event-stream", "content-type": "application/json"}
INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "1"},
    },
}


def slip_for(keys, server):
    scope = Scope(
        tools=("book_flight",),
        expires=resolve_expiry(ttl=timedelta(hours=1)),
        issuer="d",
        server=server,
        caps=(ArgCap("book_flight", "amount", 500),),
    )
    return mint(scope, keys.private_key)


async def run(keys):
    verifier = Verifier(keys.public_key, URL)
    mcp = Server("travel", **slip_auth(verifier))

    @mcp.tool()
    def book_flight(amount: int) -> str:
        return f"booked {amount}"

    protect(mcp, verifier)
    app = mcp.streamable_http_app()
    out = {}
    transport = httpx.ASGITransport(app=app)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://localhost:8000") as c,
    ):
        cases = [
            ("none", None),
            ("forged", "xyz"),
            ("other_server", slip_for(keys, "http://other:8000/mcp")),
        ]
        for name, token in cases:
            h = dict(HEADERS, **({"authorization": f"Bearer {token}"} if token else {}))
            out[name] = (await c.post("/mcp", json=INIT, headers=h)).status_code

        h = dict(HEADERS, authorization=f"Bearer {slip_for(keys, URL)}")
        r = await c.post("/mcp", json=INIT, headers=h)
        out["good"] = r.status_code
        if sid := r.headers.get("mcp-session-id"):
            h["mcp-session-id"] = sid
        h["mcp-protocol-version"] = "2025-06-18"
        await c.post(
            "/mcp", json={"jsonrpc": "2.0", "method": "notifications/initialized"}, headers=h
        )
        for amount in (400, 600):
            call = {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "book_flight", "arguments": {"amount": amount}},
            }
            out[amount] = (await c.post("/mcp", json=call, headers=h)).text
    return out


def test_http_bearer_slips():
    out = anyio.run(run, SigningKeys.generate())
    assert out["none"] == 401 and out["forged"] == 401 and out["other_server"] == 401
    assert out["good"] == 200
    assert "booked 400" in out[400]
    assert "amount must be between 0 and 500" in out[600]

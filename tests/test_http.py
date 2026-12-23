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


def slip_for(keys, server, tool="book_flight"):
    scope = Scope(
        tools=(tool,),
        expires=resolve_expiry(ttl=timedelta(hours=1)),
        issuer="d",
        server=server,
        subject="travel-agent",
        caps=(ArgCap("book_flight", "amount", 500),) if tool == "book_flight" else (),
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


async def calls_in_one_session(keys, opener, callers, **protect_kw):
    """Open a session with one slip, then send tools/list and tools/call with others."""
    verifier = Verifier(keys.public_key, URL)
    mcp = Server("travel", **({} if protect_kw else slip_auth(verifier)))

    @mcp.tool()
    def read_booking() -> str:
        return "read ran"

    @mcp.tool()
    def delete_booking() -> str:
        return "delete ran"

    records = []
    protect(mcp, verifier, audit=records.append, **protect_kw)
    app = mcp.streamable_http_app()
    out = {}
    transport = httpx.ASGITransport(app=app)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://localhost:8000") as c,
    ):

        def headers(slip):  # a slip, None, or the raw headers to send
            if isinstance(slip, str):
                slip = {"authorization": f"Bearer {slip}"}
            return httpx.Headers([*HEADERS.items(), *httpx.Headers(slip).multi_items()])

        r = await c.post("/mcp", json=INIT, headers=headers(opener))
        session = {"mcp-protocol-version": "2025-06-18"}
        if sid := r.headers.get("mcp-session-id"):
            session["mcp-session-id"] = sid
        for name, slip in callers.items():
            h = headers(slip)
            h.update(session)
            listing = {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}
            out[name, "list"] = (await c.post("/mcp", json=listing, headers=h)).text
            for tool in ("read_booking", "delete_booking"):
                call = {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": tool, "arguments": {}},
                }
                out[name, tool] = (await c.post("/mcp", json=call, headers=h)).text
    return out, records


def test_each_call_uses_its_own_slip_not_the_one_that_opened_the_session(keys):
    # Both slips name the same agent, so the SDK lets them share a session.
    strong = slip_for(keys, URL, "delete_booking")
    weak = slip_for(keys, URL, "read_booking")
    out, records = anyio.run(calls_in_one_session, keys, strong, {"strong": strong, "weak": weak})

    assert "delete ran" in out["strong", "delete_booking"]
    assert "read ran" in out["weak", "read_booking"]
    assert "not allowed by this slip" in out["weak", "delete_booking"]
    assert "delete_booking" not in out["weak", "list"]

    ids = [Verifier(keys.public_key, URL).inspect(s).slip_id for s in (strong, weak)]
    assert [r["slip_id"] for r in records] == [ids[0], ids[0], ids[1], ids[1]]


def test_anonymous_mode_over_http_still_checks_a_slip_that_is_sent(keys):
    weak = slip_for(keys, URL, "read_booking")
    out, records = anyio.run(
        lambda: calls_in_one_session(
            keys, None, {"nobody": None, "weak": weak, "forged": "junk"}, allow_anonymous=True
        )
    )
    assert "delete ran" in out["nobody", "delete_booking"]
    assert "read ran" in out["weak", "read_booking"]
    assert "not allowed by this slip" in out["weak", "delete_booking"]
    assert "delete_booking" not in out["weak", "list"]
    for tool in ("read_booking", "delete_booking"):
        assert "slip is not valid" in out["forged", tool]
    assert [r["anonymous"] for r in records] == [True, True, False, False, False, False]


async def first_status(server, headers):
    app = server.streamable_http_app()
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://localhost:8000") as c,
    ):
        return (await c.post("/mcp", json=INIT, headers=HEADERS | headers)).status_code


def test_a_slip_refused_at_the_door_is_recorded(keys):
    slip = slip_for(keys, URL)
    slip_id = Verifier(keys.public_key, URL).inspect(slip).slip_id
    verifier, records = Verifier(keys.public_key, URL, revoked=[slip_id]), []
    server = Server("travel", **slip_auth(verifier, audit=records.append))
    protect(server, verifier)
    assert anyio.run(first_status, server, {"authorization": f"Bearer {slip}"}) == 401
    (record,) = records
    assert record["reason"] == "slip has been revoked" and record["slip_id"] == slip_id
    assert not record["allowed"]


def test_slip_auth_without_protect_serves_nobody(keys):
    server = Server("travel", **slip_auth(Verifier(keys.public_key, URL)))
    slip = {"authorization": f"Bearer {slip_for(keys, URL)}"}
    assert anyio.run(first_status, server, slip) == 500


def test_a_badly_sent_slip_is_not_anonymous(keys):
    """Only a request with no Authorization header at all is anonymous."""
    weak = slip_for(keys, URL, "read_booking")
    callers = {
        "no scheme": weak,
        "other scheme": f"Token {weak}",
        "tab": f"Bearer\t{weak}",
        "colon": f"Bearer: {weak}",
        "empty": "Bearer ",
        "blank": "",
    }

    def headers(value):
        return {"authorization": value}

    out, records = anyio.run(
        lambda: calls_in_one_session(
            keys, None, {k: headers(v) for k, v in callers.items()}, allow_anonymous=True
        )
    )
    for name in callers:
        assert "blocked this call" in out[name, "delete_booking"], name
        assert "read_booking" not in out[name, "list"], name
    assert not any(r["allowed"] or r["anonymous"] for r in records)


def test_two_authorization_headers_are_not_anonymous(keys):
    weak = slip_for(keys, URL, "read_booking")
    twice = [("authorization", "Basic eA=="), ("authorization", f"Bearer {weak}")]
    out, _ = anyio.run(
        lambda: calls_in_one_session(keys, None, {"twice": twice}, allow_anonymous=True)
    )
    assert "blocked this call" in out["twice", "delete_booking"]

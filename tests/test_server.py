"""End to end through a real MCP server and client, in process."""

from contextlib import asynccontextmanager

import anyio
import pytest

from conftest import make_slip, make_verifier
from mcp_scope import ArgCap
from mcp_scope.server import SlipTokenVerifier, protect, slip_auth

try:  # mcp 2.x
    from mcp import Client
    from mcp.server.mcpserver import MCPServer as Server

    @asynccontextmanager
    async def connect(server):
        async with Client(server) as client:
            yield client

    def is_error(result):
        return result.is_error

except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as Server
    from mcp.shared.memory import create_connected_server_and_client_session

    @asynccontextmanager
    async def connect(server):
        async with create_connected_server_and_client_session(server._mcp_server) as client:
            yield client

    def is_error(result):
        return result.isError


def build(keys, slip, **kw):
    server = Server("travel")

    @server.tool()
    def book_flight(amount: int) -> str:
        return f"booked for ${amount}"

    @server.tool()
    def delete_account() -> str:
        return "deleted"

    records = []
    protect(server, make_verifier(keys), slip_source=lambda: slip, audit=records.append, **kw)
    return server, records


def text(result):
    return result.content[0].text


async def scenario(keys):
    slip = make_slip(
        keys,
        tools=("book_flight",),
        subject="travel-agent",
        caps=(ArgCap("book_flight", "amount", 500),),
    )
    server, records = build(keys, slip)
    async with connect(server) as client:
        names = [t.name for t in (await client.list_tools()).tools]
        ok = await client.call_tool("book_flight", {"amount": 400})
        over = await client.call_tool("book_flight", {"amount": 600})
        neg = await client.call_tool("book_flight", {"amount": -600})
        other = await client.call_tool("delete_account", {})
    return names, ok, over, neg, other, records


def test_end_to_end(keys):
    names, ok, over, neg, other, records = anyio.run(scenario, keys)
    assert names == ["book_flight"]  # delete_account is hidden
    assert not is_error(ok) and text(ok) == "booked for $400"
    for r in (over, neg):
        assert is_error(r) and "amount must be between 0 and 500" in text(r)
    assert is_error(other) and "not allowed" in text(other)
    assert [r["allowed"] for r in records] == [True, False, False, False]
    assert records[0]["subject"] == "travel-agent" and records[0]["arg_names"] == ["amount"]


async def no_slip(keys, slip, **kw):
    server, records = build(keys, slip, **kw)
    async with connect(server) as client:
        names = [t.name for t in (await client.list_tools()).tools]
        result = await client.call_tool("delete_account", {})
    return names, result, records


def test_no_slip_is_denied_by_default(keys):
    names, result, _ = anyio.run(no_slip, keys, None)
    assert names == [] and is_error(result) and "no slip presented" in text(result)


def test_anonymous_mode_allows_when_no_slip(keys):
    names, result, records = anyio.run(lambda: no_slip(keys, None, allow_anonymous=True))
    assert len(names) == 2 and not is_error(result) and records[0]["anonymous"]


def test_bad_slip_is_denied_even_in_anonymous_mode(keys):
    names, result, _ = anyio.run(lambda: no_slip(keys, "forged", allow_anonymous=True))
    assert names == [] and is_error(result)


def test_broken_audit_sink_does_not_open_the_gate(keys):
    def sink(_):
        raise RuntimeError("disk full")

    server = Server("x")

    @server.tool()
    def delete_account() -> str:
        return "deleted"

    protect(server, make_verifier(keys), slip_source=lambda: None, audit=sink)

    async def go():
        async with connect(server) as client:
            return await client.call_tool("delete_account", {})

    assert is_error(anyio.run(go))


def test_protect_twice_is_an_error(keys):
    server, _ = build(keys, None)
    with pytest.raises(TypeError):
        protect(server, make_verifier(keys))


def test_token_verifier(keys):
    tv = SlipTokenVerifier(make_verifier(keys))
    good = anyio.run(tv.verify_token, make_slip(keys, subject="acme"))
    assert good.client_id == "acme" and good.resource == "https://travel.example/mcp"
    assert anyio.run(tv.verify_token, "forged") is None


def test_slip_auth_builds_server(keys):
    Server("travel", **slip_auth(make_verifier(keys)))

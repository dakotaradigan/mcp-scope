"""The $600 demo: an agent with a $500 slip tries to overspend and is blocked.

Run, from a clone:  pip install -e '.[mcp]'  &&  python examples/flight_demo.py

Everything runs in one process: a real MCP server, a real MCP client, and
throwaway keys. Nothing is sent over the network.
"""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from datetime import timedelta

from mcp_scope import ArgCap, Scope, SigningKeys, Verifier, describe, mint, resolve_expiry
from mcp_scope.server import protect

SERVER_URL = "https://travel.example/mcp"
logging.getLogger("mcp").setLevel(logging.ERROR)  # keep the SDK quiet for the demo

try:  # mcp 2.x
    from mcp import Client
    from mcp.server.mcpserver import MCPServer as Server

    @asynccontextmanager
    async def connect(server):
        async with Client(server) as client:
            yield client

    def failed(result):
        return result.is_error
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as Server
    from mcp.shared.memory import create_connected_server_and_client_session

    @asynccontextmanager
    async def connect(server):
        async with create_connected_server_and_client_session(server._mcp_server) as client:
            yield client

    def failed(result):
        return result.isError


# 1. An ordinary MCP server with two tools.
travel = Server("travel")


@travel.tool()
def book_flight(destination: str, amount: int) -> str:
    """Book a flight. amount is in US dollars."""
    return f"Booked a flight to {destination} for ${amount}."


@travel.tool()
def cancel_all_bookings() -> str:
    """Cancel every booking on the account."""
    return "All bookings cancelled."


async def main() -> None:
    # 2. You (the issuer) make keys and sign a slip for your travel agent.
    keys = SigningKeys.generate()
    slip = mint(
        Scope(
            tools=("book_flight",),
            caps=(ArgCap("book_flight", "amount", 500),),
            expires=resolve_expiry(ttl=timedelta(hours=1)),
            issuer="dakota",
            subject="travel-agent",
            server=SERVER_URL,
        ),
        keys.private_key,
    )
    print("The slip you gave the agent:")
    print(describe(slip, keys.public_key).to_text())

    # 3. The server owner adds one line. The server only needs the public key.
    log = []
    protect(
        travel, Verifier(keys.public_key, SERVER_URL), slip_source=lambda: slip, audit=log.append
    )

    # 4. The agent tries a few things.
    async with connect(travel) as agent:
        tools = [t.name for t in (await agent.list_tools()).tools]
        print(f"\nTools the agent can see: {', '.join(tools)}\n")
        attempts = [
            ("book_flight", {"destination": "Denver", "amount": 420}),
            ("book_flight", {"destination": "Tokyo", "amount": 600}),
            ("book_flight", {"destination": "Paris", "amount": -600}),
            ("cancel_all_bookings", {}),
        ]
        for tool, args in attempts:
            result = await agent.call_tool(tool, args)
            mark = "BLOCKED" if failed(result) else "OK     "
            print(f"{mark} {tool}({args})\n        -> {result.content[0].text}")

    print("\nAudit log:")
    for r in log:
        print(f"  {r['subject']}  {r['tool']:<20} allowed={r['allowed']!s:<5}  {r['reason']}")


if __name__ == "__main__":
    asyncio.run(main())

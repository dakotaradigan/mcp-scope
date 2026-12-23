"""End to end through a real MCP server and client, in process."""

import json
import logging
from contextlib import asynccontextmanager
from typing import Annotated

import anyio
import pytest
from pydantic import BaseModel, Field

from conftest import make_slip, make_verifier
from mcp_scope import ArgCap
from mcp_scope.server import SlipTokenVerifier, protect, slip_auth

try:  # mcp 2.x
    from mcp import Client
    from mcp.server.mcpserver import MCPServer as Server
    from mcp_types import PromptReference

    @asynccontextmanager
    async def connect(server):
        async with Client(server) as client:
            yield client

    def is_error(result):
        return result.is_error

except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as Server
    from mcp.shared.memory import create_connected_server_and_client_session
    from mcp.types import PromptReference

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
    with pytest.raises(TypeError, match="already protected"):
        protect(server, make_verifier(keys))


def test_only_the_official_server_class_is_accepted(keys):
    class LookAlike:  # like the separate fastmcp package, which routes calls elsewhere
        _tool_manager = Server("x")._tool_manager

    with pytest.raises(TypeError, match="'fastmcp' package is not supported"):
        protect(LookAlike(), make_verifier(keys))


def test_an_sdk_that_skips_the_tool_manager_is_refused(keys):
    class Drifted(Server):
        async def call_tool(self, name, arguments, *args, **kwargs):
            return await self._tool_manager.get_tool(name).run(arguments, None)

    with pytest.raises(RuntimeError, match="does not support this version"):
        protect(Drifted("x"), make_verifier(keys))


def guarded(keys, slip, tool, **kw):
    """Protect one tool. Returns a function that calls it, and a list of the calls that ran."""
    ran, server = [], Server("t")
    server.add_tool(tool(ran), name="pay")
    protect(server, make_verifier(keys), slip_source=lambda: slip, **kw)

    async def go(args):
        async with connect(server) as client:
            return await client.call_tool("pay", args)

    return (lambda **args: anyio.run(go, args)), ran


def plain(ran):
    def pay(amount: int, note: str = "") -> str:
        ran.append(amount)
        return "paid"

    return pay


class Order(BaseModel):
    amount: int


def nested(ran):
    def pay(order: Order) -> str:
        ran.append(order.amount)
        return "paid"

    return pay


def aliased(ran):
    def pay(amount: Annotated[int, Field(validation_alias="usd")]) -> str:
        ran.append(amount)
        return "paid"

    return pay


def test_a_blocked_tool_never_runs(keys):
    slip = make_slip(keys, tools=("pay",), caps=(ArgCap("pay", "amount", 5),))
    call, ran = guarded(keys, slip, plain)
    assert is_error(call(amount=6)) and ran == []
    assert not is_error(call(amount=5)) and ran == [5]


@pytest.mark.parametrize(
    "tool, cap, args",
    [
        (plain, "amout", {"amount": 99999, "amout": 1}),
        (nested, "order.amount", {"order": {"amount": 99999}, "order.amount": 1}),
        (aliased, "amount", {"usd": 99999, "amount": 1}),
    ],
)
def test_a_made_up_argument_cannot_satisfy_a_cap(keys, tool, cap, args):
    """The SDK drops arguments a tool does not declare, so they must not count."""
    slip = make_slip(keys, tools=("pay",), caps=(ArgCap("pay", cap, 500),))
    call, ran = guarded(keys, slip, tool)
    assert is_error(call(**args)) and ran == []


def test_a_cap_on_the_name_a_caller_sends_works_for_an_aliased_argument(keys):
    slip = make_slip(keys, tools=("pay",), caps=(ArgCap("pay", "usd", 500),))
    call, ran = guarded(keys, slip, aliased)
    assert is_error(call(usd=501)) and not is_error(call(usd=500)) and ran == [500]


def test_an_argument_beyond_64_bits_is_denied_and_recorded(keys):
    records = []
    slip = make_slip(keys, tools=("pay",), caps=(ArgCap("pay", "amount", 5),))
    call, ran = guarded(keys, slip, plain, audit=records.append)
    assert "between 0 and 5" in text(call(amount=2**63))
    assert ran == [] and [r["allowed"] for r in records] == [False]


def test_the_default_audit_line_has_names_not_values(keys, caplog):
    call, _ = guarded(keys, make_slip(keys, tools=("pay",)), plain)
    with caplog.at_level(logging.INFO, "mcp_scope.audit"):
        call(amount=1, note="SECRET-VALUE")
    (line,) = [r.getMessage() for r in caplog.records if r.name == "mcp_scope.audit"]
    record = json.loads(line)
    assert record["allowed"] and record["reason"] == "allowed" and record["method"] == "tools/call"
    assert record["arg_names"] == ["amount", "note"] and "SECRET-VALUE" not in line


@pytest.mark.parametrize("char", ["a", "\x00", '"', "\\", "\u4e2d"])
def test_a_caller_cannot_push_its_identity_out_of_the_log(keys, caplog, char):
    """mcp 2.x cuts log lines at 4096 characters."""
    call, _ = guarded(keys, make_slip(keys, tools=("pay",), subject="s" * 128), plain)
    with caplog.at_level(logging.INFO, "mcp_scope.audit"):
        call(amount=1, **{char * 5000 + str(i): 1 for i in range(50)})
    (line,) = [r.getMessage() for r in caplog.records if r.name == "mcp_scope.audit"]
    assert len(line) < 4096 and json.loads(line)["arg_names"][-1] == "+35 more"


def test_a_broken_audit_sink_does_not_break_an_allowed_call(keys):
    def sink(_):
        raise RuntimeError("disk full")

    call, ran = guarded(keys, make_slip(keys, tools=("pay",)), plain, audit=sink)
    assert not is_error(call(amount=1)) and ran == [1]


@pytest.mark.parametrize("source", [lambda: {}["MCP_SCOPE_SLIP"], lambda: ""])
def test_a_slip_that_cannot_be_read_is_not_anonymous(keys, source):
    records, server = [], Server("x")

    @server.tool()
    def delete_account() -> str:
        return "deleted"

    protect(
        server,
        make_verifier(keys),
        slip_source=source,
        allow_anonymous=True,
        audit=records.append,
    )

    async def go():
        async with connect(server) as client:
            return await client.call_tool("delete_account", {})

    assert is_error(anyio.run(go)) and [r["allowed"] for r in records] == [False]


def library(keys, slip, **kw):
    """Use a server that has more than tools. Returns what each method gave back."""
    server, records = Server("library"), []

    @server.tool()
    def search() -> str:
        return "found"

    @server.resource("customers://all")
    def customers() -> str:
        return "SECRET"

    @server.resource("customers://{name}")
    def customer(name: str) -> str:
        return "SECRET"

    @server.prompt()
    def playbook() -> str:
        return "SECRET"

    protect(server, make_verifier(keys), slip_source=lambda: slip, audit=records.append, **kw)

    @server.completion()  # registered after protect() on purpose
    async def complete(ref, argument, context):
        return None

    async def go():
        out = {}
        async with connect(server) as c:
            templates = (await c.list_resource_templates()).model_dump(by_alias=True)
            out["lists"] = (
                len((await c.list_resources()).resources)
                + len((await c.list_prompts()).prompts)
                + len(templates["resourceTemplates"])
            )
            for name, use in {
                "read": lambda: c.read_resource("customers://all"),
                "template": lambda: c.read_resource("customers://ann"),
                "prompt": lambda: c.get_prompt("playbook"),
                "complete": lambda: c.complete(
                    PromptReference(type="ref/prompt", name="playbook"), {"name": "x", "value": ""}
                ),
            }.items():
                try:
                    out[name] = "SECRET" if "SECRET" in str(await use()) else "ran"
                except Exception as exc:  # noqa: BLE001 - the two SDKs differ in type
                    out[name] = str(exc)
        return out

    return anyio.run(go), records


def test_a_slip_covers_tools_and_nothing_else(keys):
    out, records = library(keys, make_slip(keys, tools=("search",)))
    assert out.pop("lists") == 0
    assert all("mcp-scope blocked" in result for result in out.values()), out
    assert [(r["method"], r["allowed"]) for r in records] == [
        ("resources/read", False),
        ("resources/read", False),
        ("prompts/get", False),
        ("completion/complete", False),
    ]


def test_open_methods_still_need_a_valid_slip(keys):
    kw = {"open_methods": ["resources/list", "resources/read"]}
    out, records = library(keys, make_slip(keys, tools=("search",)), **kw)
    assert out["lists"] == 1 and out["read"] == out["template"] == "SECRET"
    assert "blocked" in out["prompt"] and records[0]["allowed"] and records[0]["slip_id"]
    for slip, reason in ((None, "no slip presented"), ("forged", "slip is not valid")):
        out, records = library(keys, slip, **kw)
        assert out["lists"] == 0 and "blocked" in out["read"]
        assert records[0]["reason"].startswith(reason)


def test_anonymous_callers_keep_everything_and_a_slip_does_not(keys):
    out, records = library(keys, None, allow_anonymous=True)
    assert out["lists"] == 3 and out["read"] == out["prompt"] == "SECRET"
    assert records[0]["anonymous"]
    out, _ = library(keys, make_slip(keys, tools=("search",)), allow_anonymous=True)
    assert out["lists"] == 0 and "blocked" in out["read"]


def test_open_methods_must_be_a_list(keys):
    with pytest.raises(TypeError, match="open_methods"):
        protect(Server("x"), make_verifier(keys), open_methods="resources/read")


def test_token_verifier(keys):
    records = []
    verifier = make_verifier(keys)
    tv = SlipTokenVerifier(verifier, records.append)
    with pytest.raises(RuntimeError, match="protect"):  # any slip would open every tool
        anyio.run(tv.verify_token, make_slip(keys))
    protect(Server("x"), verifier)
    good = anyio.run(tv.verify_token, make_slip(keys, subject="acme"))
    assert good.client_id == "acme" and good.resource == "https://travel.example/mcp"
    assert records == []
    assert anyio.run(tv.verify_token, "forged") is None
    assert records[0]["reason"].startswith("slip is not valid") and not records[0]["allowed"]


def test_slip_auth_builds_server(keys):
    Server("travel", **slip_auth(make_verifier(keys)))

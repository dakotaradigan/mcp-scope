"""Plug mcp-scope into an MCP server built with the official Python SDK.

Remote server (Streamable HTTP), where agents send the slip as a bearer token:

    from mcp_scope.server import protect, slip_auth

    verifier = Verifier(load_public_key(), server="https://example.com/mcp")
    mcp = MCPServer("travel", **slip_auth(verifier))   # FastMCP(...) on mcp 1.x
    protect(mcp, verifier)

``slip_auth`` makes the SDK reject a missing, forged, expired or wrong-server
slip with HTTP 401 before any tool runs. ``protect`` then checks every
``tools/call`` against the slip (tool, argument ranges, expiry) and hides
tools the slip cannot call from ``tools/list``.

Local server (stdio) or tests: pass ``slip_source``, a function that returns
the slip for the current call, e.g. ``lambda: os.environ["MCP_SCOPE_SLIP"]``.

Rules that never bend:

* No slip and ``allow_anonymous=False`` (the default): every call is denied.
* A slip that is present but bad is denied. It is never treated as "no slip".
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any

from .verify import Decision, SlipRejected, Verifier

audit_logger = logging.getLogger("mcp_scope.audit")

AuditSink = Callable[[dict[str, Any]], None]

_request: ContextVar[Any] = ContextVar("mcp_scope_request", default=None)


def _tool_error() -> type[Exception]:
    try:  # mcp 2.x
        from mcp.server.mcpserver.exceptions import ToolError
    except ImportError:  # mcp 1.x
        from mcp.server.fastmcp.exceptions import ToolError
    return ToolError


async def _note_request(ctx: Any, call_next: Callable[[Any], Any]) -> Any:
    """Server middleware (mcp 2.x): remember which HTTP request this message came in."""
    token = _request.set(ctx.request)
    try:
        return await call_next(ctx)
    finally:
        _request.reset(token)


def _current_request() -> Any:
    try:
        from mcp.server.lowlevel.server import request_ctx  # mcp 1.x only
    except ImportError:
        return _request.get()
    try:
        return getattr(request_ctx.get(), "request", None)
    except LookupError:
        return None


def _bearer_slip() -> str | None:
    """The slip sent with the call being handled right now.

    Read from the current HTTP request, not from the SDK's get_access_token().
    On mcp 1.x that returns the token that opened the session, so a weaker slip
    could borrow the rights of a stronger one. It is also always empty when
    slip_auth is not in use (allow_anonymous), which would ignore a bad slip.
    """
    request = _current_request()
    header = request.headers.get("authorization", "") if request is not None else ""
    scheme, _, slip = header.partition(" ")
    return slip.strip() if scheme.lower() == "bearer" else None


def default_audit(record: dict[str, Any]) -> None:
    """Write one JSON line per decision to the ``mcp_scope.audit`` logger."""
    audit_logger.info(json.dumps(record, default=str, sort_keys=True))


def _record(decision: Decision, *, anonymous: bool = False) -> dict[str, Any]:
    info = decision.slip
    return {
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tool": decision.tool,
        "allowed": decision.allowed,
        "reason": decision.reason,
        "anonymous": anonymous,
        "slip_id": info.slip_id if info else None,
        "issuer": info.issuer if info else None,
        "subject": info.subject if info else None,
        "chain_length": info.blocks if info else None,
        # Argument names only: values can be private.
        "arg_names": sorted(decision.arguments),
    }


def protect(
    server: Any,
    verifier: Verifier,
    *,
    slip_source: Callable[[], str | None] | None = None,
    allow_anonymous: bool = False,
    audit: AuditSink | None = default_audit,
) -> Any:
    """Check every tool call on ``server`` against the caller's slip. Returns ``server``.

    Works with ``MCPServer`` (mcp 2.x) and ``FastMCP`` (mcp 1.x). Call it after
    the tools are registered or before; it wraps the server's tool manager.
    """
    manager = getattr(server, "_tool_manager", None)
    if manager is None or getattr(manager, "_mcp_scope_protected", False):
        raise TypeError("protect() needs an MCPServer/FastMCP instance, protected only once")

    get_slip = slip_source or _bearer_slip
    tool_error = _tool_error()
    original_call = manager.call_tool
    original_list = manager.list_tools

    def log(record: dict[str, Any]) -> None:
        if audit is not None:
            try:
                audit(record)
            except Exception:  # noqa: BLE001 - a broken log sink must not open the gate
                audit_logger.exception("mcp-scope audit sink failed")

    async def call_tool(name: str, arguments: dict[str, Any], *args: Any, **kwargs: Any) -> Any:
        slip = get_slip()
        if not slip:
            if allow_anonymous:
                log(_record(Decision(True, "anonymous", name, None, arguments), anonymous=True))
                return await original_call(name, arguments, *args, **kwargs)
            decision = Decision(False, "no slip presented", name, None, arguments)
        else:
            decision = verifier.check(slip, name, arguments)
        log(_record(decision))
        if not decision.allowed:
            raise tool_error(f"mcp-scope blocked this call: {decision.reason}")
        return await original_call(name, arguments, *args, **kwargs)

    def list_tools() -> list[Any]:
        tools = original_list()
        slip = get_slip()
        if not slip:
            return tools if allow_anonymous else []
        allowed = set(verifier.visible_tools(slip, [t.name for t in tools]))
        return [t for t in tools if t.name in allowed]

    if slip_source is None and hasattr(server, "middleware"):  # mcp 2.x
        server.middleware.append(_note_request)
    manager.call_tool = call_tool
    manager.list_tools = list_tools
    manager._mcp_scope_protected = True
    return server


class SlipTokenVerifier:
    """An SDK ``TokenVerifier`` that accepts mcp-scope slips as bearer tokens."""

    def __init__(self, verifier: Verifier) -> None:
        self.verifier = verifier

    async def verify_token(self, token: str) -> Any:
        from mcp.server.auth.provider import AccessToken

        try:
            info = self.verifier.inspect(token)
        except SlipRejected:
            return None  # the SDK answers 401: a bad slip is never anonymous
        return AccessToken(
            token=token,
            client_id=info.subject or f"slip:{info.slip_id}",
            scopes=[],
            expires_at=int(info.expires.timestamp()),
            resource=info.server,
        )


def slip_auth(verifier: Verifier, *, issuer_url: str | None = None) -> dict[str, Any]:
    """Keyword arguments that make an MCP server require a valid slip on every request.

    ``issuer_url`` is where clients are told slips come from (OAuth metadata).
    It defaults to the server URL.
    """
    from mcp.server.auth.settings import AuthSettings

    settings: dict[str, Any] = {
        "issuer_url": issuer_url or verifier.server,
        "resource_server_url": verifier.server,
    }
    if "validate_token_resource" in AuthSettings.model_fields:  # mcp 2.x
        settings["validate_token_resource"] = True
    return {"token_verifier": SlipTokenVerifier(verifier), "auth": AuthSettings(**settings)}

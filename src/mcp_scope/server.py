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

A slip names tools and nothing else, so ``protect`` also refuses resources,
prompts, completions and any other MCP method, unless ``open_methods`` lists it.

Local server (stdio) or tests: pass ``slip_source``, a function that returns
the slip for the current call, e.g. ``lambda: os.environ["MCP_SCOPE_SLIP"]``.

Rules that never bend:

* No slip and ``allow_anonymous=False`` (the default): every call is denied.
* A slip that is present but bad is denied. It is never treated as "no slip".
  That includes an Authorization header that does not hold a clean bearer slip.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Awaitable, Callable, Iterable
from contextvars import ContextVar
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any, get_args

from .verify import Decision, SlipRejected, Verifier

audit_logger = logging.getLogger("mcp_scope.audit")

AuditSink = Callable[[dict[str, Any]], None]

_request: ContextVar[Any] = ContextVar("mcp_scope_request", default=None)


# What a caller needs to connect and to use tools. protect() checks tools itself.
_ALWAYS_OPEN = frozenset(
    {"initialize", "ping", "server/discover", "logging/setLevel", "tools/list", "tools/call"}
)
# Clients ask for these as soon as they connect. An empty list is a truer answer
# than an error, and keeps them quiet. Method -> the field that holds the list.
_LISTS = {
    "resources/list": "resources",
    "resources/templates/list": "resourceTemplates",
    "prompts/list": "prompts",
}


def _sdk() -> tuple[type, type[Exception], Callable[[str], Exception]]:
    """The SDK's server class, its tool error, and a maker of protocol errors."""
    code = -32600  # JSON-RPC "invalid request"
    try:  # mcp 2.x
        from mcp.server.mcpserver import MCPServer
        from mcp.server.mcpserver.exceptions import ToolError
        from mcp.shared.exceptions import MCPError

        return MCPServer, ToolError, lambda text: MCPError(code, text)
    except ImportError:  # mcp 1.x
        from mcp.server.fastmcp import FastMCP
        from mcp.server.fastmcp.exceptions import ToolError
        from mcp.shared.exceptions import McpError
        from mcp.types import ErrorData

        return FastMCP, ToolError, lambda text: McpError(ErrorData(code=code, message=text))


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
    """The slip sent with the call being handled right now. None means none was sent.

    Read from the current HTTP request, not from the SDK's get_access_token().
    On mcp 1.x that returns the token that opened the session, so a weaker slip
    could borrow the rights of a stronger one. It is also always empty when
    slip_auth is not in use (allow_anonymous), which would ignore a bad slip.
    """
    request = _current_request()
    header = request.headers.get("authorization") if request is not None else None
    if header is None:
        return None
    scheme, _, slip = header.partition(" ")
    # "" is never a valid slip, so a header we cannot use is denied, not anonymous.
    return slip.strip() if scheme.lower() == "bearer" else ""


class _GuardedHandlers(dict):
    """The request handlers of an mcp 1.x server, wrapped on the way out.

    1.x has no middleware. Wrapping on lookup also covers a handler that is
    registered after protect().
    """

    def __init__(self, handlers: dict[type, Any], wrap: Callable[[str, Any], Any]) -> None:
        super().__init__(handlers)
        self._wrap = wrap

    def __getitem__(self, kind: type) -> Any:
        (method,) = get_args(kind.model_fields["method"].annotation)
        return self._wrap(method, super().__getitem__(kind))

    def get(self, kind: type, default: Any = None) -> Any:
        return self[kind] if kind in self else default


def _check_wiring(server: Any, manager: Any) -> None:
    """Refuse to start if this SDK does not run tools through the manager we wrap.

    ``_tool_manager`` is private. If a new SDK stopped using it, protect() would
    do nothing and say nothing.
    """

    class Reached(BaseException):
        pass

    def probe(*_: Any, **__: Any) -> Any:
        raise Reached

    saved = manager.call_tool, manager.list_tools
    manager.call_tool = manager.list_tools = probe
    try:
        for start in (lambda: server.call_tool("wiring-check", {}), server.list_tools):
            coro = start()
            try:
                coro.send(None)  # runs up to the probe, so this needs no event loop
            except Reached:
                continue
            except Exception:  # noqa: BLE001, S110 - reported just below
                pass
            finally:
                coro.close()
            raise RuntimeError("protect() does not support this version of the mcp package")
    finally:
        manager.call_tool, manager.list_tools = saved


def default_audit(record: dict[str, Any]) -> None:
    """Write one JSON line per decision to the ``mcp_scope.audit`` logger."""
    audit_logger.info(json.dumps(record, default=str, sort_keys=True))


def _short(text: str, limit: int) -> str:
    """Text the caller controls, cut and in plain ASCII.

    Log formats cut long lines (mcp 2.x at 4096 characters), so an unlimited
    name would let a caller push its own slip_id off the end of the record.
    """
    text = ascii(text[: limit + 1])[1:-1]
    return text if len(text) <= limit else text[:limit] + "..."


def _record(
    decision: Decision, *, method: str | None = "tools/call", anonymous: bool = False
) -> dict[str, Any]:
    info = decision.slip
    names = sorted(decision.arguments)
    more = [f"+{len(names) - 16} more"] if len(names) > 16 else []
    return {
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "method": method,
        "tool": _short(decision.tool, 128) if decision.tool is not None else None,
        "allowed": decision.allowed,
        "reason": _short(decision.reason, 200),
        "anonymous": anonymous,
        "slip_id": decision.slip_id,
        "issuer": info.issuer if info else None,
        "subject": info.subject if info else None,
        "chain_length": info.blocks if info else None,
        # Argument names only: values can be private.
        "arg_names": [_short(name, 64) for name in names[:16]] + more,
    }


def _write(audit: AuditSink | None, record: dict[str, Any]) -> None:
    if audit is not None:
        try:
            audit(record)
        except Exception:  # noqa: BLE001 - a broken log sink must not open the gate
            audit_logger.exception("mcp-scope audit sink failed")


def protect(
    server: Any,
    verifier: Verifier,
    *,
    slip_source: Callable[[], str | None] | None = None,
    allow_anonymous: bool = False,
    open_methods: Iterable[str] = (),
    audit: AuditSink | None = default_audit,
) -> Any:
    """Check every tool call on ``server`` against the caller's slip. Returns ``server``.

    Works with ``MCPServer`` (mcp 2.x) and ``FastMCP`` (mcp 1.x). Call it after
    the tools are registered or before; it wraps the server's tool manager.

    Slips cover tools only. Any other method that serves content is refused, and
    lists come back empty. ``open_methods`` names methods that any valid slip may
    use, e.g. ``("resources/list", "resources/read")``.

    With ``allow_anonymous=True`` a caller without a slip may use everything, so
    a slip limits only the callers who choose to send it.
    """
    server_class, tool_error, protocol_error = _sdk()
    if not isinstance(server, server_class):
        raise TypeError(
            f"protect() needs the official SDK's {server_class.__name__} "
            f"(from {server_class.__module__}), not {type(server).__module__}. "
            "The separate 'fastmcp' package is not supported."
        )
    if isinstance(open_methods, str):
        raise TypeError("open_methods must be a list of method names, not one string")
    open_methods = frozenset(open_methods)
    manager = server._tool_manager
    if getattr(manager, "_mcp_scope_protected", False):
        raise TypeError("this server is already protected")
    _check_wiring(server, manager)

    original_call = manager.call_tool
    original_list = manager.list_tools

    def get_slip() -> str | None:
        try:
            return (slip_source or _bearer_slip)()
        except Exception:  # noqa: BLE001 - e.g. an unset variable: deny, never anonymous
            audit_logger.exception("mcp-scope could not read the slip")
            return ""

    async def call_tool(name: str, arguments: dict[str, Any], *args: Any, **kwargs: Any) -> Any:
        slip = get_slip()
        anonymous = slip is None and allow_anonymous
        if anonymous:
            decision = Decision(True, "anonymous", name, None, arguments)
        elif slip is None:
            decision = Decision(False, "no slip presented", name, None, arguments)
        else:
            # The SDK drops arguments that the tool does not declare. Hide them from
            # the check too, or a made-up one could satisfy a cap on a misspelled name.
            tool = manager.get_tool(name)
            declared = tool.parameters.get("properties", {}) if tool else {}
            seen = {k: v for k, v in arguments.items() if k in declared}
            decision = replace(verifier.check(slip, name, seen), arguments=arguments)
        _write(audit, _record(decision, anonymous=anonymous))
        if not decision.allowed:
            raise tool_error(f"mcp-scope blocked this call: {decision.reason}")
        return await original_call(name, arguments, *args, **kwargs)

    def list_tools() -> list[Any]:
        tools = original_list()
        slip = get_slip()
        if slip is None:
            return tools if allow_anonymous else []
        allowed = set(verifier.visible_tools(slip, [t.name for t in tools]))
        return [t for t in tools if t.name in allowed]

    def may_use(method: str) -> bool:
        """Decide a method that is not about tools."""
        slip = get_slip()
        anonymous = slip is None and allow_anonymous
        if anonymous:
            decision = Decision(True, "anonymous", None)
        elif method not in open_methods:
            decision = Decision(False, "slips do not cover this method", None)
        elif slip is None:
            decision = Decision(False, "no slip presented", None)
        else:
            try:
                info = verifier.inspect(slip)
                decision = Decision(True, "allowed", None, info, slip_id=info.slip_id)
            except SlipRejected as exc:
                decision = Decision(False, str(exc), None, slip_id=exc.slip_id)
        if method not in _LISTS:  # every client asks for the lists: not worth a line
            _write(audit, _record(decision, method=method, anonymous=anonymous))
        return decision.allowed

    async def guard(method: str, handle: Callable[[], Awaitable[Any]]) -> Any:
        if method in _ALWAYS_OPEN or may_use(method):
            return await handle()
        if method not in _LISTS:
            raise protocol_error(f"mcp-scope blocked {method}: not open to this caller")
        result = await handle()
        content = getattr(result, "root", result)  # mcp 1.x wraps results
        if isinstance(content, dict):
            return {**content, _LISTS[method]: []}
        setattr(content, _LISTS[method], [])
        return result

    if hasattr(server, "middleware"):  # mcp 2.x

        async def middleware(ctx: Any, call_next: Callable[[Any], Awaitable[Any]]) -> Any:
            token = _request.set(ctx.request)  # for _bearer_slip
            try:
                if ctx.request_id is None:  # a notification: nothing to answer
                    return await call_next(ctx)
                return await guard(ctx.method, lambda: call_next(ctx))
            finally:
                _request.reset(token)

        server.middleware.append(middleware)
    else:

        def wrap(method: str, handler: Any) -> Any:
            if method in _ALWAYS_OPEN:
                return handler
            return lambda request: guard(method, lambda: handler(request))

        lowlevel = server._mcp_server
        lowlevel.request_handlers = _GuardedHandlers(lowlevel.request_handlers, wrap)

    manager.call_tool = call_tool
    manager.list_tools = list_tools
    manager._mcp_scope_protected = True
    verifier.protecting = True
    return server


class SlipTokenVerifier:
    """An SDK ``TokenVerifier`` that accepts mcp-scope slips as bearer tokens."""

    def __init__(self, verifier: Verifier, audit: AuditSink | None = default_audit) -> None:
        self.verifier = verifier
        self.audit = audit

    async def verify_token(self, token: str) -> Any:
        from mcp.server.auth.provider import AccessToken

        if not self.verifier.protecting:
            # A valid slip would now open every tool. Fail loudly instead (HTTP 500).
            raise RuntimeError("slip_auth() needs protect(server, verifier), same verifier")
        try:
            info = self.verifier.inspect(token)
        except SlipRejected as exc:
            refused = Decision(False, str(exc), None, slip_id=exc.slip_id)
            _write(self.audit, _record(refused, method=None))
            return None  # the SDK answers 401: a bad slip is never anonymous
        return AccessToken(
            token=token,
            client_id=info.subject or f"slip:{info.slip_id}",
            scopes=[],
            expires_at=int(info.expires.timestamp()),
            resource=info.server,
        )


def slip_auth(
    verifier: Verifier, *, issuer_url: str | None = None, audit: AuditSink | None = default_audit
) -> dict[str, Any]:
    """Keyword arguments that make an MCP server require a valid slip on every request.

    Call :func:`protect` with the same verifier, or every request fails. A slip
    refused here never reaches ``protect``, so ``audit`` records it. Pass
    ``protect`` the same one. A request with no slip at all gets a 401 from the
    SDK and leaves no record.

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
    return {"token_verifier": SlipTokenVerifier(verifier, audit), "auth": AuthSettings(**settings)}

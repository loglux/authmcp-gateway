"""MCP 2026-07-28 on the client side of the gateway.

The revision has no handshake and no sessions: every request says which
version and capabilities it speaks, in ``_meta``, and repeats the parts that
route it in HTTP headers. This module checks that envelope, runs the method
through the same code the older revisions use (so permissions, routing and
logging are one thing), and gives the answer its modern shape. How backends are
spoken to is in ``backend_protocol.py``.

Off unless switched on: ``MCP_2026_07_28=true``, or ``system.mcp_2026_enabled``
in auth_settings.json, which takes precedence. Both are read at startup. While
off, requests are answered exactly as before, so modern clients fall back.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from typing import TYPE_CHECKING, Any, Awaitable, Callable, Dict, Optional

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from authmcp_gateway import __version__
from authmcp_gateway.settings_manager import get_settings_manager

from ._exceptions import PROXY_DISCOVERY_DB_ERRORS
from ._protocol import MODERN_PROTOCOL_VERSIONS
from .backend_protocol import (
    INPUT_METHODS,
    ClientContext,
    InvalidRequestState,
    client_context,
    open_state,
    seal_state,
)
from .cancellation import CANCELLABLE_METHODS, InFlightCall, current_call
from .param_headers import decode, mismatch
from .relay import RELAYED_METHODS, relay_for
from .relay import serve as serve_relayed

if TYPE_CHECKING:
    from .handler import McpHandler

logger = logging.getLogger(__name__)

_META = "io.modelcontextprotocol/"
VERSION_KEY = _META + "protocolVersion"
CAPABILITIES_KEY = _META + "clientCapabilities"
SERVER_INFO_KEY = _META + "serverInfo"

INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603
HEADER_MISMATCH = -32020
MISSING_CAPABILITY = -32021
UNSUPPORTED_VERSION = -32022
_LEGACY_RESOURCE_NOT_FOUND = -32002

#: Served here besides ``server/discover``. Everything else is a 404.
_METHODS = CANCELLABLE_METHODS | {
    "tools/list",
    "resources/list",
    "resources/templates/list",
    "prompts/list",
}
#: Results that must say how long they may be cached.
_CACHEABLE = frozenset(
    {"tools/list", "resources/list", "resources/templates/list", "resources/read", "prompts/list"}
)
#: ``Mcp-Name`` repeats this parameter of these methods.
_NAMED = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}
#: Capabilities this path serves; subscriptions and logging are not among them.
_CAPABILITIES = ("tools", "resources", "prompts", "completions")
# Never cached: lists depend on the user's permissions, and admin changes must
# show at once.
_CACHE_HINTS = {"ttlMs": 0, "cacheScope": "private"}


def modern_enabled() -> bool:
    """True if the 2026-07-28 path is switched on."""
    default = os.getenv("MCP_2026_07_28", "").strip().lower() in ("1", "true", "yes")
    try:
        return bool(get_settings_manager().get("system", "mcp_2026_enabled", default=default))
    except RuntimeError:  # settings not initialised (CLI, tests)
        return default


def is_modern(request: Request, data: Any) -> bool:
    """Does this message belong to the stateless revision?

    A version in ``_meta`` says so. So does the modern version header, which
    catches a modern request that forgot its ``_meta``; older clients send the
    header only with their own versions.
    """
    params = data.get("params") if isinstance(data, dict) else None
    meta = params.get("_meta") if isinstance(params, dict) else None
    if isinstance(meta, dict) and VERSION_KEY in meta:
        return True
    return request.headers.get("mcp-protocol-version") in MODERN_PROTOCOL_VERSIONS


async def serve(
    handler: "McpHandler", request: Request, data: Dict[str, Any], server_name: Optional[str]
) -> Response:
    """Answer one modern message."""
    request_id = data.get("id")
    if "id" not in data:
        return Response(status_code=202)  # a notification
    method = data.get("method")
    params = data.get("params", {})
    if not isinstance(method, str):
        return _error(request_id, INVALID_REQUEST, "Invalid Request: no method", 400)
    if not isinstance(params, dict):
        return _error(request_id, INVALID_PARAMS, "params must be an object", 400)

    rejection = _check_envelope(request, request_id, method, params)
    if rejection is not None:
        return rejection

    try:
        if method == "server/discover":
            return await _discover(handler, request, request_id, server_name)
        if method not in _METHODS:
            return _error(request_id, METHOD_NOT_FOUND, f"Method not found: {method}", 404)

        arguments = {key: value for key, value in params.items() if key != "_meta"}
        user_id = getattr(request.state, "user_id", None)
        context = ClientContext(capabilities=params["_meta"][CAPABILITIES_KEY])
        scope = f"{server_name}:{method}:{params.get(_NAMED.get(method, ''))}"
        if method in INPUT_METHODS:
            answers = arguments.pop("inputResponses", None)
            if answers is not None and not (
                isinstance(answers, dict) and all(isinstance(a, dict) for a in answers.values())
            ):
                return _error(request_id, INVALID_PARAMS, "Invalid inputResponses", 400)
            context.input_responses = answers
            state = arguments.pop("requestState", None)
            if state is not None:
                context.request_state, context.idempotency_key = open_state(state, user_id, scope)
        client_context.set(context)
        if method == "tools/call":
            tool = await handler.proxy.tool_definition(params.get("name"), user_id, server_name)
            header = mismatch(tool, params.get("arguments"), request.headers)
            if header is not None:
                return _error(
                    request_id,
                    HEADER_MISMATCH,
                    f"Header mismatch: {header} does not match the request body",
                    400,
                )

        async def run() -> Response:
            response = await handler.dispatch(
                request, server_name, request_id, method, arguments, user_id
            )
            return _modernise(response, method, arguments, context, user_id, scope)

        if method not in CANCELLABLE_METHODS:
            return await run()
        relay = relay_for(request, params, modern=True) if method in RELAYED_METHODS else None

        async def relayed() -> Response:
            if relay is None:
                return await run()
            call = current_call.get()

            async def abandon() -> None:
                if call is not None and call.backend:
                    await handler.proxy.notify_cancelled(
                        *call.backend, reason="client closed the connection"
                    )

            return await serve_relayed(relay, request_id, run, abandon)

        answer = await _until_disconnect(handler, request, relayed)
        if answer is None:  # the client went away; nobody to answer
            return Response(b"", media_type="text/event-stream")
        return answer
    except InvalidRequestState as e:
        return _error(request_id, INVALID_PARAMS, str(e), 200)
    except Exception as e:  # noqa: BLE001 — JSON-RPC last resort, as on the old path
        logger.exception("Error handling MCP %s request: %s", method, e)
        return _error(request_id, INTERNAL_ERROR, f"Internal error: {e}", 200)


def _error(
    request_id: Any, code: int, message: str, status: int, data: Optional[Dict[str, Any]] = None
) -> JSONResponse:
    error: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    logger.info("MCP-PROTO-REPLY modern status=%s code=%s message=%r", status, code, message[:120])
    return JSONResponse({"jsonrpc": "2.0", "id": request_id, "error": error}, status_code=status)


def _check_envelope(
    request: Request, request_id: Any, method: str, params: Dict[str, Any]
) -> Optional[JSONResponse]:
    """The required ``_meta`` and the headers that mirror the body."""
    meta = params.get("_meta")
    if (
        not isinstance(meta, dict)
        or not isinstance(meta.get(VERSION_KEY), str)
        or not isinstance(meta.get(CAPABILITIES_KEY), dict)
    ):
        return _error(
            request_id,
            INVALID_PARAMS,
            f"params._meta must carry {VERSION_KEY} and {CAPABILITIES_KEY}",
            400,
        )

    def mismatch(header: str) -> JSONResponse:
        return _error(request_id, HEADER_MISMATCH, f"Header mismatch: {header}", 400)

    version = meta[VERSION_KEY]
    if request.headers.get("mcp-protocol-version") != version:
        return mismatch("MCP-Protocol-Version does not match the request body")
    if version not in MODERN_PROTOCOL_VERSIONS:
        return _error(
            request_id,
            UNSUPPORTED_VERSION,
            "Unsupported protocol version",
            400,
            {"supported": list(MODERN_PROTOCOL_VERSIONS), "requested": version},
        )
    if request.headers.get("mcp-method") != method:
        return mismatch("Mcp-Method does not match the request body")
    named = _NAMED.get(method)
    if named is not None:
        header = request.headers.get("mcp-name")
        if header is None or decode(header) != params.get(named):
            return mismatch("Mcp-Name does not match the request body")
    return None


def _server_info(server_name: Optional[str]) -> Dict[str, str]:
    return {"name": server_name or "authmcp-gateway", "version": __version__}


async def _discover(
    handler: "McpHandler", request: Request, request_id: Any, server_name: Optional[str]
) -> JSONResponse:
    user_id = getattr(request.state, "user_id", None)
    try:
        offered = await handler.proxy.get_aggregated_capabilities(
            user_id=user_id, server_name=server_name
        )
    except PROXY_DISCOVERY_DB_ERRORS as e:
        logger.error("Failed to discover capabilities: %s", e)
        offered = {"tools": {}}
    handler._log_mcp(
        method="server/discover",
        user_id=user_id,
        success=True,
        request_id=request_id,
        request=request,
    )
    result = {
        "resultType": "complete",
        "supportedVersions": list(MODERN_PROTOCOL_VERSIONS),
        "capabilities": {name: {} for name in _CAPABILITIES if name in offered},
        "_meta": {SERVER_INFO_KEY: _server_info(server_name)},
        **_CACHE_HINTS,
    }
    return JSONResponse({"jsonrpc": "2.0", "id": request_id, "result": result})


def _modernise(
    response: Response,
    method: str,
    params: Dict[str, Any],
    context: ClientContext,
    user_id: Optional[int],
    scope: str,
) -> Response:
    """Turn an old-protocol answer into a modern one."""
    payload = json.loads(bytes(response.body))
    error = payload.get("error")
    if error is not None:
        status = response.status_code
        if error.get("code") == _LEGACY_RESOURCE_NOT_FOUND:
            error["code"] = INVALID_PARAMS
            error["data"] = {"uri": params.get("uri")}
        elif error.get("code") == METHOD_NOT_FOUND:
            status = 404
        elif error.get("code") == MISSING_CAPABILITY:
            status = 400
        return JSONResponse(payload, status_code=status)

    result = payload.get("result")
    if not isinstance(result, dict):
        return JSONResponse(payload, status_code=response.status_code)
    result.setdefault("resultType", "complete")
    if result["resultType"] == "input_required":
        state = result.get("requestState")
        if state is not None or context.idempotency_key:
            result["requestState"] = seal_state(state, context.idempotency_key, user_id, scope)
    else:
        # A backend's own cache hints describe its answer, not the gateway's.
        result.pop("ttlMs", None)
        result.pop("cacheScope", None)
    meta = result.get("_meta")
    meta = dict(meta) if isinstance(meta, dict) else {}
    meta[SERVER_INFO_KEY] = _server_info(None)
    result["_meta"] = meta
    if method in _CACHEABLE and result["resultType"] == "complete":
        # The gateway's answer, not the backend's: it is filtered per user.
        result.update(_CACHE_HINTS)
    return JSONResponse(payload, status_code=response.status_code)


async def _disconnected(request: Request) -> None:
    while True:
        message = await request.receive()
        if message["type"] == "http.disconnect":
            return
        await asyncio.sleep(0.05)


async def _until_disconnect(
    handler: "McpHandler", request: Request, run: Callable[[], Awaitable[Response]]
) -> Optional[Response]:
    """Run a backend call; closing the connection cancels it (None then)."""
    call = InFlightCall()
    token = current_call.set(call)
    try:
        task = asyncio.ensure_future(run())  # the task inherits `call`
    finally:
        current_call.reset(token)
    watcher = asyncio.ensure_future(_disconnected(request))
    try:
        done, _ = await asyncio.wait({task, watcher}, return_when=asyncio.FIRST_COMPLETED)
        if task in done:
            return task.result()
        task.cancel()
        await asyncio.wait({task})
        logger.info("Client closed the connection; call cancelled")
        if call.backend:
            await handler.proxy.notify_cancelled(
                *call.backend, reason="client closed the connection"
            )
        return None
    finally:
        watcher.cancel()
        task.cancel()

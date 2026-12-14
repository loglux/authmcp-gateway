"""MCP Protocol handler - Gateway endpoint for MCP requests.

Supports full MCP protocol: tools, resources, prompts, completions, ping.
"""

import json
import logging
import sqlite3
import time
from typing import Any, Awaitable, Callable, Dict, List, Optional, Union, cast

from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from authmcp_gateway import __version__
from authmcp_gateway.utils import get_request_ip

from ._exceptions import PROXY_DISCOVERY_DB_ERRORS
from ._protocol import (
    ASSUMED_PROTOCOL_VERSION,
    KNOWN_PROTOCOL_VERSIONS,
    LATEST_SERVED_PROTOCOL_VERSION,
    LEGACY_PROTOCOL_VERSIONS,
    MODERN_PROTOCOL_VERSIONS,
    SERVED_PROTOCOL_VERSIONS,
)
from .cancellation import CANCELLABLE_METHODS, CallRegistry, current_call
from .modern import is_modern, modern_enabled, serve
from .proxy import McpProxy, PromptNotFoundError, ResourceNotFoundError, ToolNotFoundError
from .relay import RELAYED_METHODS, relay_for
from .relay import serve as relay_serve

logger = logging.getLogger(__name__)


class McpHandler:
    """Handles MCP JSON-RPC requests and routes to backend servers."""

    def __init__(self, db_path: str, proxy: Optional[McpProxy] = None):
        self.db_path = db_path
        self.proxy = proxy or McpProxy(db_path)
        self._calls = CallRegistry()

    async def handle_request(self, request: Request, server_name: Optional[str] = None) -> Response:
        """Handle MCP JSON-RPC request.

        Returns a :class:`JSONResponse` for normal JSON-RPC results /
        errors, or a 202 :class:`Response` (no body) for notifications and
        client responses, as Streamable HTTP requires — hence the broader
        return type.
        """
        version = request.headers.get("mcp-protocol-version")
        if (
            version is not None
            and version not in KNOWN_PROTOCOL_VERSIONS
            # A modern request with a version we lack gets the modern error.
            and not (modern_enabled() and await self._claims_modern(request))
        ):
            logger.info(
                "MCP-PROTO-REPLY header=%r answered=400 supported=%s",
                version[:40],
                list(SERVED_PROTOCOL_VERSIONS),
            )
            return JSONResponse(
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": -32600,
                        "message": f"Unsupported MCP-Protocol-Version: {version[:40]!r}",
                        "data": {"supported": list(SERVED_PROTOCOL_VERSIONS)},
                    },
                },
                status_code=400,
            )

        try:
            data = await request.json()
        except (json.JSONDecodeError, UnicodeDecodeError):
            return self._error_response(None, -32700, "Parse error")
        if not isinstance(data, dict):
            return self._error_response(
                None,
                -32600,
                "Invalid Request: expected a JSON-RPC request object "
                "(batch requests are not supported)",
            )
        jsonrpc_id: Any = data.get("id")

        # A JSON-RPC response from the client (an answer to a server request,
        # which this gateway never sends) is accepted and ignored.
        if "method" not in data and ("result" in data or "error" in data):
            return Response(status_code=202)

        modern = modern_enabled() and is_modern(request, data)
        request.state.mcp_protocol = (
            MODERN_PROTOCOL_VERSIONS[-1] if modern else self._spoken_version(request, data)
        )
        if modern:
            return await serve(self, request, data, server_name)

        try:
            method: Any = data.get("method")
            raw_params: Any = data.get("params", {})
            if not isinstance(raw_params, dict):
                return self._error_response(jsonrpc_id, -32602, "params must be an object")
            params: Any = raw_params

            logger.debug(
                f"MCP request: method={method}, params={params}, server_name={server_name}"
            )

            user_id = getattr(request.state, "user_id", None)

            if (
                isinstance(method, str)
                and method in CANCELLABLE_METHODS
                and jsonrpc_id is not None
                and current_call.get() is None
            ):
                relay = None
                if method in RELAYED_METHODS:
                    relay = relay_for(request, params, modern=False)
                if relay is None:
                    return await self._serve_cancellable(request, server_name, jsonrpc_id, method)
                return await relay_serve(
                    relay,
                    jsonrpc_id,
                    lambda: self._serve_cancellable(request, server_name, jsonrpc_id, method),
                )

            return await self.dispatch(request, server_name, jsonrpc_id, method, params, user_id)

        except Exception as e:  # noqa: BLE001 — outer JSON-RPC last-resort
            # Top-level dispatcher backstop. Any exception that escapes the
            # per-method handlers below is logged and surfaced to the client
            # as JSON-RPC -32603 (internal error) so we never leak a Python
            # traceback through the MCP transport.
            logger.exception(f"Error handling MCP request: {e}")
            return self._error_response(jsonrpc_id, -32603, f"Internal error: {str(e)}")

    async def dispatch(
        self,
        request: Request,
        server_name: Optional[str],
        jsonrpc_id: Any,
        method: Any,
        params: Any,
        user_id: Optional[int],
    ) -> Response:
        """Run one method. Both protocol generations come through here."""
        if method == "initialize":
            return await self._handle_initialize(jsonrpc_id, params, user_id, server_name, request)

        elif method == "ping":
            return JSONResponse({"jsonrpc": "2.0", "id": jsonrpc_id, "result": {}})

        elif method in {"notifications/initialized", "initialized"}:
            if jsonrpc_id is not None:
                return JSONResponse({"jsonrpc": "2.0", "id": jsonrpc_id, "result": {}})
            # 202 with no body (spec: accepted, nothing to return)
            return Response(status_code=202)

        elif method == "notifications/cancelled" and jsonrpc_id is None:
            await self._cancel_call(request, params)
            return Response(status_code=202)

        elif method == "tools/list":
            return await self._handle_tools_list(jsonrpc_id, user_id, server_name, request)

        elif method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments", {})
            return await self._handle_tool_call(
                jsonrpc_id, tool_name, arguments, user_id, server_name, request
            )

        elif method == "resources/list":
            return await self._handle_resources_list(jsonrpc_id, user_id, server_name, request)

        elif method == "resources/read":
            return await self._handle_resource_read(
                jsonrpc_id, params, user_id, server_name, request
            )

        elif method == "resources/templates/list":
            return await self._handle_resource_templates_list(
                jsonrpc_id, user_id, server_name, request
            )

        elif method == "prompts/list":
            return await self._handle_prompts_list(jsonrpc_id, user_id, server_name, request)

        elif method == "prompts/get":
            return await self._handle_prompt_get(jsonrpc_id, params, user_id, server_name, request)

        elif method == "completion/complete":
            return await self._handle_completion(jsonrpc_id, params, user_id, server_name, request)

        elif method == "logging/setLevel":
            # Accept the level but we don't use it for backend routing
            logger.info(f"Client set log level: {params.get('level')}")
            return JSONResponse({"jsonrpc": "2.0", "id": jsonrpc_id, "result": {}})

        elif method and method.startswith("notifications/"):
            # Gracefully ignore any other notifications
            if jsonrpc_id is not None:
                return JSONResponse({"jsonrpc": "2.0", "id": jsonrpc_id, "result": {}})
            # 202 with no body: JSONResponse({}) would emit "{}" with
            # Content-Length: 2, which uvicorn/h11 rejects for an empty reply.
            return Response(status_code=202)

        else:
            # Codex-style direct JSON-RPC: tool name as method, params as arguments
            # See: https://github.com/openai/codex/pull/2264
            # Only for non-namespaced methods (no "/") — namespaced unknowns get -32601
            if method and "/" not in method:
                logger.info(f"Direct JSON-RPC tool call: {method} (Codex-style)")
                return await self._handle_tool_call(
                    jsonrpc_id, method, params, user_id, server_name, request, direct_call=True
                )

            logger.warning(f"Unknown MCP method: {method}")
            return self._error_response(jsonrpc_id, -32601, f"Method not found: {method}")

    # ========================================================================
    # INITIALIZE
    # ========================================================================

    async def _handle_initialize(
        self,
        jsonrpc_id: int,
        params: Dict[str, Any],
        user_id: Optional[int],
        server_name: Optional[str] = None,
        request: Optional[Request] = None,
    ) -> JSONResponse:
        """Handle initialize with dynamic capabilities from backends."""
        logger.info(f"Handling initialize request (server: {server_name or 'all'})")

        display_name = "authmcp-gateway"
        if server_name:
            display_name = server_name

        # Discover actual capabilities from backends
        try:
            capabilities = await self.proxy.get_aggregated_capabilities(
                user_id=user_id, server_name=server_name
            )
        except PROXY_DISCOVERY_DB_ERRORS as e:
            # Same exception domain as proxy._fetch_capabilities_from_server:
            # transport, parsing, and backend-state errors. We degrade to an
            # empty tools capability so the client can still initialise.
            logger.error(f"Failed to discover capabilities: {e}")
            capabilities = {"tools": {}}

        self._log_mcp(
            method="initialize",
            user_id=user_id,
            success=True,
            request_id=jsonrpc_id,
            request=request,
        )

        answered = self._negotiate_version(params)
        logger.info(
            "MCP-PROTO-REPLY method=initialize offered=%r answered=%r",
            params.get("protocolVersion"),
            answered,
        )

        return JSONResponse(
            {
                "jsonrpc": "2.0",
                "id": jsonrpc_id,
                "result": {
                    "protocolVersion": answered,
                    "capabilities": capabilities,
                    "serverInfo": {"name": display_name, "version": __version__},
                },
            }
        )

    # ========================================================================
    # CANCELLATION
    # ========================================================================

    async def _serve_cancellable(
        self, request: Request, server_name: Optional[str], jsonrpc_id: Any, method: str
    ) -> Response:
        """Serve a backend-bound request so that the caller can cancel it."""
        start_time = time.time()
        call, response = await self._calls.run(
            request, jsonrpc_id, lambda: self.handle_request(request, server_name)
        )
        if response is not None:
            return cast(Response, response)
        self._log_mcp(
            method=method,
            user_id=getattr(request.state, "user_id", None),
            success=False,
            error_message="cancelled by client",
            response_time_ms=self._elapsed(start_time),
            request_id=jsonrpc_id,
            request=request,
        )
        # A cancelled request gets no JSON-RPC response: an empty event stream.
        return Response(b"", media_type="text/event-stream")

    async def _cancel_call(self, request: Request, params: Dict[str, Any]) -> None:
        """Stop the caller's call named by ``params.requestId`` and tell the backend."""
        request_id = params.get("requestId")
        call = self._calls.find(request, request_id)
        if call is None or call.task is None or call.task.done():
            logger.info("Nothing to cancel for request %r", request_id)
            return
        call.cancelled_by_client = True
        backend = call.backend
        call.task.cancel()
        logger.info("Cancelled request %r", request_id)
        if backend:
            await self.proxy.notify_cancelled(*backend, reason=params.get("reason"))

    # ========================================================================
    # TOOLS
    # ========================================================================

    async def _handle_tools_list(
        self,
        jsonrpc_id: int,
        user_id: Optional[int],
        server_name: Optional[str] = None,
        request: Optional[Request] = None,
    ) -> JSONResponse:
        """Handle tools/list request."""

        def describe(tool: Dict[str, Any]) -> Dict[str, Any]:
            described = {
                "name": tool.get("name"),
                "description": tool.get("description"),
                "inputSchema": tool.get("inputSchema", {}),
            }
            for key, value in self._public_fields(tool).items():
                if key not in described and not (key == "annotations" and not value):
                    described[key] = value
            return described

        record = self._recorder("tools/list", jsonrpc_id, user_id, request)
        return await self._answer_list(
            "tools",
            lambda: self.proxy.list_tools(user_id=user_id, server_name=server_name),
            record,
            jsonrpc_id,
            describe,
        )

    async def _handle_tool_call(
        self,
        jsonrpc_id: int,
        tool_name: str,
        arguments: Dict[str, Any],
        user_id: Optional[int],
        server_name: Optional[str] = None,
        request: Optional[Request] = None,
        direct_call: bool = False,
    ) -> JSONResponse:
        """Handle tools/call request.

        ``direct_call`` marks Codex-style requests where the tool name is the
        JSON-RPC method itself: an unknown name is then an unknown method
        (-32601), whereas an unknown tool in ``tools/call`` is -32602.
        """
        if not tool_name:
            return self._error_response(jsonrpc_id, -32602, "Missing required parameter: name")

        logger.info(f"Calling tool: {tool_name} (server: {server_name or 'any'})")
        record = self._recorder("tools/call", jsonrpc_id, user_id, request, tool_name)

        try:
            result, server = await self.proxy.call_tool(
                tool_name=tool_name,
                arguments=arguments,
                user_id=user_id,
                server_name=server_name,
            )
            return self._relayed(
                result, server, record, jsonrpc_id, "Invalid response from backend server"
            )
        except ToolNotFoundError as e:
            logger.warning(f"Tool not found: {tool_name}")
            return self._failed(record, jsonrpc_id, -32601 if direct_call else -32602, e)
        except PermissionError as e:
            logger.warning(f"Permission denied: {e}")
            return self._failed(record, jsonrpc_id, -32000, e)
        except ValueError as e:
            logger.warning(f"Invalid params: {e}")
            return self._failed(record, jsonrpc_id, -32602, e)
        except Exception as e:  # noqa: BLE001 — per-method JSON-RPC last-resort backstop
            logger.exception(f"Error calling tool '{tool_name}': {e}")
            return self._failed(record, jsonrpc_id, -32603, e)

    # ========================================================================
    # RESOURCES
    # ========================================================================

    async def _handle_resources_list(
        self,
        jsonrpc_id: int,
        user_id: Optional[int],
        server_name: Optional[str] = None,
        request: Optional[Request] = None,
    ) -> JSONResponse:
        """Handle resources/list request."""
        record = self._recorder("resources/list", jsonrpc_id, user_id, request)
        return await self._answer_list(
            "resources",
            lambda: self.proxy.list_resources(user_id=user_id, server_name=server_name),
            record,
            jsonrpc_id,
        )

    async def _handle_resource_read(
        self,
        jsonrpc_id: int,
        params: Dict[str, Any],
        user_id: Optional[int],
        server_name: Optional[str] = None,
        request: Optional[Request] = None,
    ) -> JSONResponse:
        """Handle resources/read request."""
        uri = params.get("uri")
        if not uri:
            return self._error_response(jsonrpc_id, -32602, "Missing required parameter: uri")

        record = self._recorder("resources/read", jsonrpc_id, user_id, request)

        try:
            data, server = await self.proxy.read_resource(
                uri=uri, user_id=user_id, server_name=server_name
            )
            return self._relayed(data, server, record, jsonrpc_id)
        except ResourceNotFoundError as e:
            logger.warning(f"Resource not found: {uri}")
            return self._failed(record, jsonrpc_id, -32002, e)
        except PermissionError as e:
            return self._failed(record, jsonrpc_id, -32000, e)
        except Exception as e:  # noqa: BLE001 — per-method JSON-RPC last-resort backstop
            logger.exception(f"Error reading resource '{uri}': {e}")
            return self._failed(record, jsonrpc_id, -32603, e)

    async def _handle_resource_templates_list(
        self,
        jsonrpc_id: int,
        user_id: Optional[int],
        server_name: Optional[str] = None,
        request: Optional[Request] = None,
    ) -> JSONResponse:
        """Handle resources/templates/list request."""
        record = self._recorder("resources/templates/list", jsonrpc_id, user_id, request)
        return await self._answer_list(
            "resourceTemplates",
            lambda: self.proxy.list_resource_templates(user_id=user_id, server_name=server_name),
            record,
            jsonrpc_id,
        )

    # ========================================================================
    # PROMPTS
    # ========================================================================

    async def _handle_prompts_list(
        self,
        jsonrpc_id: int,
        user_id: Optional[int],
        server_name: Optional[str] = None,
        request: Optional[Request] = None,
    ) -> JSONResponse:
        """Handle prompts/list request."""
        record = self._recorder("prompts/list", jsonrpc_id, user_id, request)
        return await self._answer_list(
            "prompts",
            lambda: self.proxy.list_prompts(user_id=user_id, server_name=server_name),
            record,
            jsonrpc_id,
        )

    async def _handle_prompt_get(
        self,
        jsonrpc_id: int,
        params: Dict[str, Any],
        user_id: Optional[int],
        server_name: Optional[str] = None,
        request: Optional[Request] = None,
    ) -> JSONResponse:
        """Handle prompts/get request."""
        name = params.get("name")
        if not name:
            return self._error_response(jsonrpc_id, -32602, "Missing required parameter: name")

        record = self._recorder("prompts/get", jsonrpc_id, user_id, request)

        try:
            data, server = await self.proxy.get_prompt(
                name=name,
                arguments=params.get("arguments"),
                user_id=user_id,
                server_name=server_name,
            )
            return self._relayed(data, server, record, jsonrpc_id)
        except PromptNotFoundError as e:
            logger.warning(f"Prompt not found: {name}")
            return self._failed(record, jsonrpc_id, -32602, e)
        except PermissionError as e:
            return self._failed(record, jsonrpc_id, -32000, e)
        except Exception as e:  # noqa: BLE001 — per-method JSON-RPC last-resort backstop
            logger.exception(f"Error getting prompt '{name}': {e}")
            return self._failed(record, jsonrpc_id, -32603, e)

    # ========================================================================
    # COMPLETION
    # ========================================================================

    async def _handle_completion(
        self,
        jsonrpc_id: int,
        params: Dict[str, Any],
        user_id: Optional[int],
        server_name: Optional[str] = None,
        request: Optional[Request] = None,
    ) -> JSONResponse:
        """Handle completion/complete request."""
        ref = params.get("ref")
        argument = params.get("argument")
        if not ref or not argument:
            return self._error_response(
                jsonrpc_id, -32602, "Missing required parameters: ref, argument"
            )

        record = self._recorder("completion/complete", jsonrpc_id, user_id, request)

        try:
            context = params.get("context")
            data, server = await self.proxy.complete(
                ref=ref,
                argument=argument,
                user_id=user_id,
                server_name=server_name,
                context=context if isinstance(context, dict) else None,
            )
            return self._relayed(data, server, record, jsonrpc_id)
        except (ResourceNotFoundError, PromptNotFoundError) as e:
            return self._failed(record, jsonrpc_id, -32602, e)
        except Exception as e:  # noqa: BLE001 — per-method JSON-RPC last-resort backstop
            logger.exception(f"Error in completion/complete: {e}")
            return self._failed(record, jsonrpc_id, -32603, e)

    # ========================================================================
    # HELPERS
    # ========================================================================

    @staticmethod
    def _negotiate_version(params: Dict[str, Any]) -> str:
        """Answer with the client's version if served, else the newest served one."""
        offered = params.get("protocolVersion")
        if isinstance(offered, str) and offered in SERVED_PROTOCOL_VERSIONS:
            return offered
        return LATEST_SERVED_PROTOCOL_VERSION

    @classmethod
    def _spoken_version(cls, request: Request, data: Dict[str, Any]) -> Optional[str]:
        """The handshake revision this request is served in; None if not served."""
        if data.get("method") == "initialize":
            params = data.get("params")
            return cls._negotiate_version(params if isinstance(params, dict) else {})
        header = request.headers.get("mcp-protocol-version")
        if header is None:
            return ASSUMED_PROTOCOL_VERSION
        return header if header in LEGACY_PROTOCOL_VERSIONS else None

    @staticmethod
    def _public_fields(item: Dict[str, Any]) -> Dict[str, Any]:
        """Drop the gateway's own ``_server_*`` bookkeeping, keep spec fields.

        ``_meta`` is a protocol field owned by the backend and must pass
        through; any other underscore-prefixed key is internal.
        """
        return {k: v for k, v in item.items() if not k.startswith("_") or k == "_meta"}

    def _recorder(
        self,
        method: str,
        jsonrpc_id: Any,
        user_id: Optional[int],
        request: Optional[Request],
        tool_name: Optional[str] = None,
    ) -> Callable[..., None]:
        """A function that writes how this request ended to the activity log.

        Timing starts here. Call it without arguments for success, with the error
        text for a failure; ``server_id`` names the backend that answered.
        """
        start_time = time.time()

        def record(error: Optional[str] = None, server_id: Optional[int] = None) -> None:
            self._log_mcp(
                method=method,
                tool_name=tool_name,
                user_id=user_id,
                mcp_server_id=server_id,
                success=error is None,
                error_message=error,
                response_time_ms=self._elapsed(start_time),
                request_id=jsonrpc_id,
                request=request,
            )

        return record

    @staticmethod
    def _result(jsonrpc_id: Any, result: Any) -> JSONResponse:
        return JSONResponse({"jsonrpc": "2.0", "id": jsonrpc_id, "result": result})

    def _failed(
        self, record: Callable[..., None], jsonrpc_id: Any, code: int, error: Exception
    ) -> JSONResponse:
        record(str(error))
        return self._error_response(jsonrpc_id, code, str(error))

    async def _answer_list(
        self,
        key: str,
        fetch: Callable[[], Awaitable[List[Dict[str, Any]]]],
        record: Callable[..., None],
        jsonrpc_id: Any,
        present: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
    ) -> JSONResponse:
        """Answer a */list request with what the backends offer."""
        try:
            items = [(present or self._public_fields)(item) for item in await fetch()]
            logger.info(f"Returning {len(items)} {key}")
            record()
            return self._result(jsonrpc_id, {key: items})
        except Exception as e:  # noqa: BLE001 — per-method JSON-RPC last-resort backstop
            logger.exception(f"Error listing {key}: {e}")
            return self._failed(record, jsonrpc_id, -32603, e)

    def _relayed(
        self,
        data: Dict[str, Any],
        server: Optional[Dict[str, Any]],
        record: Callable[..., None],
        jsonrpc_id: Any,
        invalid: str = "Invalid backend response",
    ) -> JSONResponse:
        """Pass a backend's answer, its result or its error, on to the client."""
        server_id = server.get("id") if server else None
        if "result" in data:
            record(server_id=server_id)
            return self._result(jsonrpc_id, data["result"])
        if "error" in data:
            record(str(data["error"]), server_id)
            return JSONResponse({"jsonrpc": "2.0", "id": jsonrpc_id, "error": data["error"]})
        record(invalid, server_id)
        return self._error_response(jsonrpc_id, -32603, invalid)

    @staticmethod
    def _elapsed(start_time: float) -> int:
        """Return elapsed milliseconds since start_time."""
        return int((time.time() - start_time) * 1000)

    def _log_mcp(
        self,
        method: str,
        user_id: Optional[int] = None,
        mcp_server_id: Optional[int] = None,
        tool_name: Optional[str] = None,
        success: bool = True,
        error_message: Optional[str] = None,
        response_time_ms: Optional[int] = None,
        request_id: Union[int, str, None] = None,
        request: Optional[Request] = None,
    ) -> None:
        """Log MCP request to security logger (best-effort)."""
        try:
            from authmcp_gateway.security.logger import log_mcp_request

            log_mcp_request(
                db_path=self.db_path,
                user_id=user_id,
                mcp_server_id=mcp_server_id,
                method=method,
                tool_name=tool_name,
                success=success,
                error_message=error_message,
                response_time_ms=response_time_ms,
                ip_address=get_request_ip(request),
                client_id=getattr(request.state, "client_id", None) if request else None,
                user_agent=request.headers.get("user-agent") if request else None,
                protocol_version=(
                    getattr(request.state, "mcp_protocol", None) if request else None
                ),
                request_id=str(request_id) if request_id is not None else None,
                path=request.url.path if request else None,
                event_kind="work" if method == "tools/call" else "system",
            )
        except (sqlite3.Error, OSError) as log_err:
            # log_mcp_request writes to SQLite and may also touch the
            # file-based logger; failures here must not abort the request.
            logger.error(f"Failed to log MCP request: {log_err}")

    @staticmethod
    async def _claims_modern(request: Request) -> bool:
        try:
            return is_modern(request, await request.json())
        except (json.JSONDecodeError, UnicodeDecodeError):
            return False

    def _error_response(self, jsonrpc_id: Any, code: int, message: str) -> JSONResponse:
        """Create JSON-RPC error response."""
        return JSONResponse(
            {"jsonrpc": "2.0", "id": jsonrpc_id, "error": {"code": code, "message": message}},
            status_code=200,
        )

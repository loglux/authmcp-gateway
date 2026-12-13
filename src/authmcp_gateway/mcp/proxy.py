"""MCP Proxy - Routes requests to backend MCP servers.

Supports full MCP protocol: tools, resources, prompts, completions.
"""

import asyncio
import hashlib
import json
import logging
import os
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple, Union, cast

import httpx

from ._exceptions import (
    PROXY_DISCOVERY_ERRORS,
    PROXY_TOKEN_REFRESH_ERRORS,
    PROXY_TRANSPORT_ERRORS,
)
from ._protocol import MCP_PROTOCOL_VERSION
from .backend_protocol import (
    INPUT_METHODS,
    LEGACY,
    MODERN,
    BackendEras,
    carried_capabilities,
    client_context,
    for_old_client,
    modern_request,
    probe,
    read_body,
    wants_input,
)
from .cancellation import CANCELLABLE_METHODS, current_call
from .modern import modern_enabled
from .param_headers import header_annotations, headers_for
from .relay import post as relay_post
from .store import (
    check_user_mcp_access,
    get_mcp_server,
    get_tool_mapping,
    list_mcp_servers,
    set_server_protocol,
    update_server_health,
)
from .uri_template import uri_template_matches

logger = logging.getLogger(__name__)
_MCP_DEBUG = os.getenv("MCP_DEBUG", "").lower() in ("1", "true", "yes", "on")
_IDEMPOTENCY_KEY_FIELD = "idempotency_key"
_IDEMPOTENCY_VALUES = frozenset({"unsupported", "supported", "required"})
_RETRY_VALUES = frozenset({"never", "safe", "safe_with_idempotency"})


# Upper bound on pages followed per list call; a backend that never stops
# returning nextCursor must not hold a request open forever.
_MAX_LIST_PAGES = 50
# A backend that stays silent on server/discover must not stall every request.
_PROBE_TIMEOUT = 5
# How often a modern backend may say "just send it again" to an older client.
_MAX_BARE_RETRIES = 3


def normalize_server_name(name: str) -> str:
    """Normalize server name for comparison (lowercase, no spaces/special chars)."""
    return name.lower().replace(" ", "").replace("-", "").replace("_", "")


def get_auth_headers(server: Dict[str, Any]) -> Dict[str, str]:
    """Get authentication headers for a backend MCP server."""
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}

    auth_type = server.get("auth_type", "none")
    auth_token = server.get("auth_token")

    if auth_type == "bearer" and auth_token:
        headers["Authorization"] = f"Bearer {auth_token}"
    elif auth_type == "basic" and auth_token:
        headers["Authorization"] = f"Basic {auth_token}"

    return headers


def parse_sse_response(response: httpx.Response) -> Dict[str, Any]:
    """Parse an HTTP response, handling both JSON and SSE (text/event-stream) content types.

    MCP Streamable HTTP backends may return text/event-stream even for single JSON-RPC
    responses. In that case the JSON payload is wrapped in SSE `data:` lines.

    Returns:
        Parsed JSON-RPC response dict.

    Raises:
        ValueError: If no valid JSON-RPC message found in response.
    """
    content_type = response.headers.get("content-type", "")

    # Normal JSON response — fast path
    if "application/json" in content_type:
        return cast(Dict[str, Any], response.json())

    # SSE response — parse data: lines to find JSON-RPC message
    if "text/event-stream" in content_type:
        text = response.text
        last_json_message = None
        all_jsonrpc = []

        for line in text.splitlines():
            line = line.strip()
            if line.startswith("data:"):
                data_str = line[5:].strip()
                if not data_str:
                    continue
                try:
                    parsed = json.loads(data_str)
                    # Collect all JSON-RPC responses (has "result" or "error")
                    if isinstance(parsed, dict) and ("result" in parsed or "error" in parsed):
                        all_jsonrpc.append(parsed)
                    else:
                        last_json_message = parsed
                except json.JSONDecodeError:
                    continue

        if len(all_jsonrpc) > 1:
            logger.warning(
                "SSE response contains %d JSON-RPC messages (returning last). IDs: %s",
                len(all_jsonrpc),
                [m.get("id") for m in all_jsonrpc],
            )
        # Return the LAST JSON-RPC response — earlier ones may be from
        # session warm-up (e.g. tools/list before tools/call)
        if all_jsonrpc:
            return all_jsonrpc[-1]

        # Return last valid JSON message if no explicit result/error found
        if last_json_message:
            return cast(Dict[str, Any], last_json_message)

        raise ValueError(f"No valid JSON-RPC message found in SSE response: {text[:200]}")

    # Unknown content type — try JSON anyway
    try:
        return cast(Dict[str, Any], response.json())
    except (json.JSONDecodeError, ValueError):
        raise ValueError(f"Unexpected content-type '{content_type}', body: {response.text[:200]}")


class McpProxy:
    """MCP Gateway proxy that routes requests to backend MCP servers."""

    def __init__(self, db_path: str, timeout: int = 30):
        self.db_path = db_path
        self.timeout = timeout
        # Caches: server_id → items
        self._tools_cache: Dict[int, List[Dict[str, Any]]] = {}
        self._resources_cache: Dict[int, List[Dict[str, Any]]] = {}
        self._prompts_cache: Dict[int, List[Dict[str, Any]]] = {}
        self._capabilities_cache: Dict[int, Dict[str, Any]] = {}
        self._cache_timestamp: Dict[int, datetime] = {}
        self._cache_ttl = 60  # seconds
        self._session_ids: Dict[int, str] = {}  # server_id → mcp-session-id
        self._request_id_counter: int = 0
        self._http_client: Optional[httpx.AsyncClient] = None
        self._dedup_cache: Dict[str, Tuple[float, Dict[str, Any]]] = {}
        self._dedup_ttl_seconds: int = 60
        self._dedup_inflight: Dict[str, asyncio.Future] = {}
        # Serialize stale-session recovery per backend to avoid concurrent
        # reinitialize races (especially with health checks + client traffic).
        self._session_recovery_locks: Dict[int, asyncio.Lock] = {}
        #: Which protocol revision each backend speaks (shared with health checks).
        self.eras = BackendEras()

    def _get_session_recovery_lock(self, server_id: int) -> asyncio.Lock:
        lock = self._session_recovery_locks.get(server_id)
        if lock is None:
            lock = asyncio.Lock()
            self._session_recovery_locks[server_id] = lock
        return lock

    async def _get_client(self) -> httpx.AsyncClient:
        """Get or create shared httpx.AsyncClient."""
        if self._http_client is None or self._http_client.is_closed:
            self._http_client = httpx.AsyncClient(timeout=self.timeout)
        return self._http_client

    async def close(self) -> None:
        """Close shared HTTP client."""
        if self._http_client and not self._http_client.is_closed:
            await self._http_client.aclose()
            self._http_client = None

    # ========================================================================
    # GENERIC JSON-RPC PROXY
    # ========================================================================

    async def notify_cancelled(
        self, server: Dict[str, Any], request_id: int, reason: Any = None
    ) -> None:
        """Tell a backend to stop a request we no longer wait for (best-effort)."""
        if self.eras.get(server) == MODERN:
            return  # there, closing the connection is the signal
        headers = self._get_auth_headers(server)
        session_id = self._session_ids.get(server["id"])
        if session_id:
            headers["mcp-session-id"] = session_id
        params: Dict[str, Any] = {"requestId": request_id}
        if isinstance(reason, str):
            params["reason"] = reason[:200]
        try:
            client = await self._get_client()
            await client.post(
                server["url"],
                json={"jsonrpc": "2.0", "method": "notifications/cancelled", "params": params},
                headers=headers,
                timeout=5,
            )
        except httpx.HTTPError as exc:
            logger.warning("Could not cancel request on %s: %s", server.get("name"), exc)

    async def _proxy_jsonrpc(
        self,
        server: Dict[str, Any],
        method: str,
        params: Optional[Dict[str, Any]] = None,
        allow_retry: bool = True,
        timeout_override_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Send a JSON-RPC request to a backend server and return parsed response.

        Includes 401 token-refresh retry logic.

        Returns:
            Parsed JSON response dict (with "result" or "error" key).

        Raises:
            httpx.HTTPError: On HTTP-level failure.
        """
        if await self._era(server) == MODERN:
            return await self._modern_jsonrpc(server, method, params, timeout_override_ms)

        server_url = server["url"]
        server_name = server["name"]
        server_id = server["id"]
        headers = self._get_auth_headers(server)

        # Per-server timeout override (DB field → global default)
        server_timeout = (
            timeout_override_ms / 1000 if timeout_override_ms is not None else server.get("timeout")
        ) or self.timeout

        # Include mcp-session-id if we have one (Streamable HTTP transport)
        session_id = self._session_ids.get(server_id)
        if session_id:
            headers["mcp-session-id"] = session_id

        self._request_id_counter += 1
        request_id = self._request_id_counter
        payload = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params or {}}
        call = current_call.get()
        if call is not None and method in CANCELLABLE_METHODS:
            call.backend = (server, request_id)

        client = await self._get_client()
        try:
            response = await relay_post(client, server_url, payload, headers, server_timeout)
        except httpx.TimeoutException:
            # Stale session can cause backends to hang instead of returning 400.
            # If we had a session, clear it and retry with fresh initialize.
            if allow_retry and session_id:
                logger.info(
                    f"Timeout with stale session for {server_name}/{method}, "
                    "retrying with fresh initialize"
                )
                async with self._get_session_recovery_lock(server_id):
                    # Another coroutine may have already recovered the session.
                    recovered_session = self._session_ids.get(server_id)
                    if not recovered_session or recovered_session == session_id:
                        self._session_ids.pop(server_id, None)
                        self._capabilities_cache.pop(server_id, None)
                        self._cache_timestamp.pop(server_id, None)
                        self._tools_cache.pop(server_id, None)
                        headers.pop("mcp-session-id", None)
                        await self._fetch_capabilities_from_server(server)
                        # Warm up: some backends require tools/list before tools/call
                        if method not in ("initialize", "tools/list"):
                            await self._fetch_tools_from_server(server)
                        recovered_session = self._session_ids.get(server_id)

                    headers.pop("mcp-session-id", None)
                    if recovered_session:
                        headers["mcp-session-id"] = recovered_session
                response = await relay_post(client, server_url, payload, headers, server_timeout)
            else:
                raise

        if _MCP_DEBUG:
            snippet = response.text[:300] if response.text else ""
            logger.debug(
                "MCP_DEBUG %s %s -> HTTP %s. Body: %s",
                method,
                server_url,
                response.status_code,
                snippet,
            )

        # Handle 401 with token refresh
        if response.status_code == 401 and server.get("refresh_token_hash"):
            logger.warning(f"Got 401 from {server_name} for {method}, attempting token refresh")
            try:
                from .token_manager import get_token_manager

                token_mgr = get_token_manager()
                # Shielded: a client cancelling its call must not interrupt a
                # refresh half way (the new refresh token would be lost).
                success, error = await asyncio.shield(
                    token_mgr.refresh_server_token(server_id, triggered_by="reactive_401")
                )
                if success:
                    refreshed = get_mcp_server(self.db_path, server_id)
                    if refreshed is None:
                        logger.error(
                            f"Server {server_name} disappeared from DB during token refresh"
                        )
                    else:
                        server = refreshed
                        headers = self._get_auth_headers(server)
                        if session_id:
                            headers["mcp-session-id"] = session_id
                        response = await relay_post(
                            client, server_url, payload, headers, server_timeout
                        )
                        logger.info(
                            f"Retry after token refresh succeeded for {method} on {server_name}"
                        )
                else:
                    logger.error(f"Token refresh failed for {server_name}: {error}")
            except PROXY_TOKEN_REFRESH_ERRORS as refresh_error:
                logger.error(f"Exception during token refresh: {refresh_error}")

        # Handle stale/missing session — need to (re-)initialize first.
        # Per MCP Streamable HTTP spec (§ Session Management) there are two
        # distinct cases, both recoverable the same way:
        #   400 + "session" in body — backend demands a session we didn't send.
        #   404 on a request that DID carry an Mcp-Session-Id — the backend
        #     terminated that session and the client "MUST start a new session".
        #     Without a session header a 404 just means "endpoint not found",
        #     so the header check keeps genuine routing errors intact.
        if allow_retry and method != "initialize":
            if response.status_code == 400:
                body_text = response.text[:200] if response.text else ""
                needs_reinit = "session" in body_text.lower()
            else:
                needs_reinit = response.status_code == 404 and bool(session_id)

            if needs_reinit:
                logger.info(
                    f"Session expired/missing for {server_name} "
                    f"(HTTP {response.status_code}), re-initializing"
                )
                async with self._get_session_recovery_lock(server_id):
                    current_session = self._session_ids.get(server_id)
                    if not current_session or current_session == session_id:
                        self._session_ids.pop(server_id, None)
                        self._capabilities_cache.pop(server_id, None)
                        self._cache_timestamp.pop(server_id, None)
                        self._tools_cache.pop(server_id, None)
                        await self._fetch_capabilities_from_server(server)
                        # Warm up: some backends require tools/list before tools/call
                        if method not in ("initialize", "tools/list"):
                            await self._fetch_tools_from_server(server)
                        current_session = self._session_ids.get(server_id)

                    headers.pop("mcp-session-id", None)
                    if current_session:
                        headers["mcp-session-id"] = current_session
                        response = await relay_post(
                            client, server_url, payload, headers, server_timeout
                        )

        response.raise_for_status()

        # Capture mcp-session-id from response (set on initialize, may update)
        resp_session_id = response.headers.get("mcp-session-id")
        if resp_session_id:
            self._session_ids[server_id] = resp_session_id
            if _MCP_DEBUG:
                logger.debug(f"Stored mcp-session-id for {server_name}: {resp_session_id}")

        return parse_sse_response(response)

    async def _era(self, server: Dict[str, Any]) -> str:
        """Which protocol to speak to this backend."""
        if not modern_enabled():
            return LEGACY
        return await probe(
            await self._get_client(),
            server,
            self._get_auth_headers(server),
            min(server.get("timeout") or self.timeout, _PROBE_TIMEOUT),
            self.eras,
        )

    async def _modern_jsonrpc(
        self,
        server: Dict[str, Any],
        method: str,
        params: Optional[Dict[str, Any]],
        timeout_override_ms: Optional[int],
    ) -> Dict[str, Any]:
        """One self-describing 2026-07-28 request to a backend."""
        params = dict(params or {})
        context = client_context.get()
        if context is not None and method in INPUT_METHODS:
            if context.input_responses is not None:
                params["inputResponses"] = context.input_responses
            if context.request_state is not None:
                params["requestState"] = context.request_state

        for _ in range(_MAX_BARE_RETRIES + 1):
            data = await self._post_modern(server, method, params, timeout_override_ms)
            if context is not None:
                return data
            if not wants_input(data):
                break
            result = data["result"]
            if result.get("inputRequests") or "requestState" not in result:
                break
            params["requestState"] = result["requestState"]

        # An older client cannot be asked a question.
        if wants_input(data):
            return {
                "jsonrpc": "2.0",
                "id": data.get("id"),
                "error": {
                    "code": -32603,
                    "message": "The server needs input that this client's protocol cannot give",
                },
            }
        error = data.get("error")
        if method == "resources/read" and isinstance(error, dict):
            if error.get("code") == -32602 and "uri" in (error.get("data") or {}):
                error["code"] = -32002
        return for_old_client(data)

    async def _post_modern(
        self,
        server: Dict[str, Any],
        method: str,
        params: Dict[str, Any],
        timeout_override_ms: Optional[int],
    ) -> Dict[str, Any]:
        server_id = server["id"]
        timeout = (
            timeout_override_ms / 1000 if timeout_override_ms is not None else server.get("timeout")
        ) or self.timeout
        self._request_id_counter += 1
        request_id = self._request_id_counter
        call = current_call.get()
        if call is not None and method in CANCELLABLE_METHODS:
            call.backend = (server, request_id)
        capabilities = carried_capabilities(method)
        extra: Dict[str, str] = {}
        if method == "tools/call":
            tool = await self._get_tool_definition(server, params["name"])
            extra = headers_for(tool, params.get("arguments"))
        headers, body_params = modern_request(
            {**self._get_auth_headers(server), **extra}, method, params, capabilities
        )
        payload = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": body_params}
        client = await self._get_client()
        response = await relay_post(client, server["url"], payload, headers, timeout)

        if response.status_code == 401 and server.get("refresh_token_hash"):
            refreshed = await self._refresh_backend_token(server, method)
            if refreshed is not None:
                headers, _ = modern_request(
                    {**self._get_auth_headers(refreshed), **extra}, method, params, capabilities
                )
                response = await relay_post(client, server["url"], payload, headers, timeout)

        if response.status_code >= 400:
            # Modern servers report protocol errors with an HTTP error status.
            body = read_body(response)
            error = body.get("error")
            if isinstance(error, dict) and response.status_code not in (401, 403):
                if error.get("code") not in (-32020, -32021, -32022, -32601, -32602):
                    self.eras.forget(server_id)
                return body
            self.eras.forget(server_id)
            response.raise_for_status()
        return parse_sse_response(response)

    async def _refresh_backend_token(
        self, server: Dict[str, Any], method: str
    ) -> Optional[Dict[str, Any]]:
        """Refresh a backend's token after a 401; the updated server, or None."""
        server_name = server["name"]
        logger.warning(f"Got 401 from {server_name} for {method}, attempting token refresh")
        try:
            from .token_manager import get_token_manager

            # Shielded: a client cancelling its call must not interrupt a
            # refresh half way (the new refresh token would be lost).
            success, error = await asyncio.shield(
                get_token_manager().refresh_server_token(server["id"], triggered_by="reactive_401")
            )
            if success:
                return get_mcp_server(self.db_path, server["id"])
            logger.error(f"Token refresh failed for {server_name}: {error}")
        except PROXY_TOKEN_REFRESH_ERRORS as refresh_error:
            logger.error(f"Exception during token refresh: {refresh_error}")
        return None

    def _get_servers(
        self, user_id: Optional[int] = None, server_name: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Get filtered list of enabled MCP servers."""
        servers = list_mcp_servers(self.db_path, enabled_only=True, user_id=user_id)
        if server_name:
            normalized = normalize_server_name(server_name)
            servers = [s for s in servers if normalize_server_name(s["name"]) == normalized]
        return servers

    def _is_cache_valid(self, server_id: int) -> bool:
        """Check if cache is still valid for a server."""
        if server_id not in self._cache_timestamp:
            return False
        age = (datetime.now(timezone.utc) - self._cache_timestamp[server_id]).total_seconds()
        return age < self._cache_ttl

    def _update_cache_timestamp(self, server_id: int) -> None:
        self._cache_timestamp[server_id] = datetime.now(timezone.utc)

    # ========================================================================
    # CAPABILITIES DISCOVERY
    # ========================================================================

    async def _fetch_capabilities_from_server(self, server: Dict[str, Any]) -> Dict[str, Any]:
        """Send initialize to a backend and extract its capabilities."""
        server_id = server["id"]
        server_name = server.get("name", str(server_id))

        # Capabilities are effectively static for a running backend process.
        # Re-sending initialize on TTL expiry causes avoidable 400s on servers
        # that reject duplicate initialize for an active session.
        if server_id in self._capabilities_cache:
            return self._capabilities_cache[server_id]

        if await self._era(server) == MODERN:
            advertised = self.eras.capabilities(server) or {"tools": {}}
            self._capabilities_cache[server_id] = advertised
            return advertised

        # If session already exists but capability snapshot was evicted, avoid
        # another initialize and fall back to minimal conservative capabilities.
        if server_id in self._session_ids:
            logger.debug(
                "Session exists for %s without cached capabilities; "
                "reusing conservative default capabilities",
                server_name,
            )
            caps: Dict[str, Any] = {"tools": {}}
            self._capabilities_cache[server_id] = caps
            return caps

        try:
            # The revision is agreed anew; initialize must not name the old one.
            self.eras.set_version(server, None)
            data = await self._proxy_jsonrpc(
                server,
                "initialize",
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "authmcp-gateway", "version": "2.0.0"},
                },
            )
            caps = cast(Dict[str, Any], data.get("result", {}).get("capabilities", {}))
            self._capabilities_cache[server_id] = caps
            version = data.get("result", {}).get("protocolVersion")
            if isinstance(version, str):
                self.eras.set_version(server, version)
                set_server_protocol(self.db_path, server_id, version)

            # Send initialized notification (fire-and-forget)
            try:
                client = await self._get_client()
                notify_headers = self._get_auth_headers(server)
                session_id = self._session_ids.get(server_id)
                if session_id:
                    notify_headers["mcp-session-id"] = session_id
                await client.post(
                    server["url"],
                    json={
                        "jsonrpc": "2.0",
                        "method": "notifications/initialized",
                    },
                    headers=notify_headers,
                )
            except httpx.HTTPError as notify_err:
                # Best-effort: backends that ignore the notification still
                # work; only transport-layer issues are interesting here.
                logger.debug(
                    "notifications/initialized to %s failed (best-effort): %s",
                    server.get("name"),
                    notify_err,
                )

            return caps
        except PROXY_DISCOVERY_ERRORS as e:
            message = str(e).lower()
            if "already initialized" in message:
                logger.info(
                    "Backend %s reported already initialized; "
                    "keeping conservative capabilities and continuing",
                    server_name,
                )
                caps = {"tools": {}}
                self._capabilities_cache[server_id] = caps
                return caps
            logger.debug(f"Failed to fetch capabilities from {server['name']}: {e}")
            return {}

    async def get_aggregated_capabilities(
        self,
        user_id: Optional[int] = None,
        server_name: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Query backends and merge capabilities.

        Returns the union: if ANY backend supports a capability, we advertise it.
        """
        servers = self._get_servers(user_id=user_id, server_name=server_name)
        if not servers:
            return {"tools": {}}

        tasks = [self._fetch_capabilities_from_server(s) for s in servers]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        merged: Dict[str, Any] = {}
        for result in results:
            if isinstance(result, BaseException):
                continue
            for cap_name, cap_value in result.items():
                if cap_name not in merged:
                    merged[cap_name] = cap_value if isinstance(cap_value, dict) else {}

        # Always advertise tools (our core feature)
        if "tools" not in merged:
            merged["tools"] = {}

        return merged

    # ========================================================================
    # TOOLS (existing logic, refactored to use _proxy_jsonrpc)
    # ========================================================================

    async def list_tools(
        self, user_id: Optional[int] = None, server_name: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Aggregate tools list from backend MCP servers."""
        servers = self._get_servers(user_id=user_id, server_name=server_name)
        if not servers:
            logger.warning("No enabled MCP servers found")
            return []

        tasks = [self._fetch_tools_from_server(s) for s in servers]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        all_tools: List[Dict[str, Any]] = []
        for i, result in enumerate(results):
            if isinstance(result, BaseException):
                logger.error(f"Failed to fetch tools from server {servers[i]['name']}: {result}")
                continue
            if result:
                aggregate_mode = server_name is None
                all_tools.extend(
                    self._format_tools_for_client(servers[i], result, aggregate_mode=aggregate_mode)
                )

        logger.info(f"Aggregated {len(all_tools)} tools from {len(servers)} servers")
        return all_tools

    def _client_tool_name(
        self, server: Dict[str, Any], backend_tool_name: str, *, aggregate_mode: bool
    ) -> str:
        """Return the tool name that should be exposed to MCP clients."""
        if not aggregate_mode:
            return backend_tool_name
        prefix = server.get("tool_prefix")
        if prefix:
            return f"{prefix}{backend_tool_name}"
        return backend_tool_name

    def _backend_tool_name(
        self, server: Dict[str, Any], client_tool_name: str, *, aggregate_mode: bool
    ) -> str:
        """Return the raw backend tool name corresponding to a client-facing name."""
        if not aggregate_mode:
            return client_tool_name
        prefix = server.get("tool_prefix")
        if prefix and client_tool_name.startswith(prefix):
            return client_tool_name[len(prefix) :]
        return client_tool_name

    def _format_tools_for_client(
        self, server: Dict[str, Any], tools: List[Dict[str, Any]], *, aggregate_mode: bool
    ) -> List[Dict[str, Any]]:
        """Return client-facing tool definitions without mutating cached backend tools."""
        formatted = []
        for tool in tools:
            client_tool = dict(tool)
            backend_name = tool.get("name")
            if isinstance(backend_name, str):
                client_tool["name"] = self._client_tool_name(
                    server, backend_name, aggregate_mode=aggregate_mode
                )
            formatted.append(client_tool)
        return formatted

    async def _ensure_session(self, server: Dict[str, Any]) -> None:
        """Ensure we have a valid session with the server (initialize if needed)."""
        server_id = server["id"]
        if server_id not in self._session_ids:
            await self._fetch_capabilities_from_server(server)

    async def _list_all_pages(
        self, server: Dict[str, Any], method: str, key: str
    ) -> Tuple[Dict[str, Any], Optional[List[Dict[str, Any]]]]:
        """Call a list method and follow ``nextCursor`` until the backend is done.

        Returns the first response (for error reporting) and the combined
        items, or None for the items when the first response is not a valid
        list result. Later-page failures keep what was already collected.
        """
        first = await self._proxy_jsonrpc(server, method)
        result = first.get("result")
        if not isinstance(result, dict) or key not in result:
            return first, None

        items = list(result[key])
        cursor = result.get("nextCursor")
        seen: set = set()
        pages = 1
        while isinstance(cursor, str) and pages < _MAX_LIST_PAGES:
            if cursor in seen:
                logger.warning("%s from %s repeated a cursor; stopping", method, server["name"])
                break
            seen.add(cursor)
            try:
                page = await self._proxy_jsonrpc(server, method, {"cursor": cursor})
            except PROXY_TRANSPORT_ERRORS as exc:
                logger.warning(
                    "%s page %d from %s failed: %s", method, pages + 1, server["name"], exc
                )
                break
            page_result = page.get("result")
            if not isinstance(page_result, dict) or key not in page_result:
                logger.warning("%s page %d from %s is invalid", method, pages + 1, server["name"])
                break
            items.extend(page_result[key])
            cursor = page_result.get("nextCursor")
            pages += 1
        else:
            if isinstance(cursor, str):
                logger.warning("%s from %s truncated after %d pages", method, server["name"], pages)

        return first, items

    def _usable_tools(self, server_name: str, tools: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Leave out tools whose header annotations cannot be honoured."""
        usable = []
        for tool in tools:
            if header_annotations(tool.get("inputSchema")) is None:
                logger.warning(
                    "Tool '%s' of %s left out: invalid x-mcp-header", tool.get("name"), server_name
                )
            else:
                usable.append(tool)
        return usable

    async def _fetch_tools_from_server(self, server: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Fetch tools list from a backend MCP server."""
        server_id = server["id"]
        server_name = server["name"]

        if self._is_cache_valid(server_id) and server_id in self._tools_cache:
            logger.debug(f"Using cached tools for server {server_name}")
            return self._tools_cache[server_id]

        # Ensure session exists before requesting tools
        await self._ensure_session(server)

        try:
            data, listed = await self._list_all_pages(server, "tools/list", "tools")

            if listed is not None:
                tools = cast(List[Dict[str, Any]], listed)
                if self.eras.get(server) == MODERN:
                    tools = self._usable_tools(server_name, tools)
                for tool in tools:
                    tool["_server_id"] = server_id
                    tool["_server_name"] = server_name

                self._tools_cache[server_id] = tools
                self._update_cache_timestamp(server_id)
                update_server_health(
                    self.db_path, server_id, status="online", tools_count=len(tools)
                )
                logger.info(f"Fetched {len(tools)} tools from {server_name}")
                return tools
            else:
                logger.warning(f"Invalid tools/list response from {server_name}: {data}")
                return []

        except httpx.HTTPError as e:
            logger.error(f"HTTP error fetching tools from {server_name}: {e}")
            update_server_health(self.db_path, server_id, status="error", error=str(e))
            return []
        except (json.JSONDecodeError, ValueError, KeyError, sqlite3.Error) as e:
            logger.error(f"Error fetching tools from {server_name}: {e}")
            update_server_health(self.db_path, server_id, status="error", error=str(e))
            return []

    async def call_tool(
        self,
        tool_name: str,
        arguments: Optional[Dict[str, Any]] = None,
        user_id: Optional[int] = None,
        server_name: Optional[str] = None,
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Route tool call to appropriate backend MCP server."""
        server = await self._route_tool_to_server(tool_name, user_id, server_name)

        if not server:
            scope = f" in server '{server_name}'" if server_name else " in any MCP server"
            raise ToolNotFoundError(f"Tool '{tool_name}' not found{scope}")

        if user_id and not check_user_mcp_access(self.db_path, user_id, server["id"]):
            raise PermissionError(f"User {user_id} doesn't have access to server {server['name']}")

        aggregate_mode = server_name is None
        backend_tool_name = self._backend_tool_name(
            server, tool_name, aggregate_mode=aggregate_mode
        )
        args = arguments or {}
        context = client_context.get()
        if context is not None and context.idempotency_key:
            # The retry of an asked question is the same operation.
            args = {**args, _IDEMPOTENCY_KEY_FIELD: context.idempotency_key}
        tool_definition = await self._get_tool_definition(server, backend_tool_name)
        execution_policy = self._get_execution_policy(tool_definition)
        args, idempotency_key, idempotency_generated = self._prepare_tool_arguments(
            execution_policy, args
        )
        if context is not None and idempotency_generated:
            context.idempotency_key = idempotency_key
        allow_retry = self._should_retry_tool_call(execution_policy, args)
        timeout_override_ms = execution_policy.get("timeout_ms")
        if idempotency_key:
            logger.info(
                "Using idempotency_key for tool '%s' (server: %s, generated=%s)",
                tool_name,
                server["name"],
                idempotency_generated,
            )
        else:
            logger.info(
                "Retry disabled for tool '%s' (server: %s): policy=%s",
                tool_name,
                server["name"],
                execution_policy["retry"],
            )

        dedup_key = self._build_dedup_key(server, tool_name, args)
        if dedup_key and context is not None:
            answered = [context.input_responses, context.request_state]
            if any(value is not None for value in answered):
                digest = hashlib.sha256(json.dumps(answered, sort_keys=True).encode()).hexdigest()
                dedup_key = f"{dedup_key}:{digest}"
        if dedup_key:
            cached = self._get_dedup_cached(dedup_key)
            if cached is not None:
                logger.info("Dedup hit for tool '%s' (server: %s)", tool_name, server["name"])
                data = cached
                # Add gateway metadata
                if "result" in data:
                    if "_meta" not in data["result"]:
                        data["result"]["_meta"] = {}
                    data["result"]["_meta"]["server_id"] = server["id"]
                    data["result"]["_meta"]["server_name"] = server["name"]
                    data["result"]["_meta"]["tool_name"] = tool_name
                return data, server

            inflight = self._dedup_inflight.get(dedup_key)
            if inflight is not None:
                logger.info("Dedup in-flight for tool '%s' (server: %s)", tool_name, server["name"])
                # Shielded: cancelling this waiter must not cancel the call
                # that other requests are waiting on.
                data = await asyncio.shield(inflight)
                # Add gateway metadata
                if "result" in data:
                    if "_meta" not in data["result"]:
                        data["result"]["_meta"] = {}
                    data["result"]["_meta"]["server_id"] = server["id"]
                    data["result"]["_meta"]["server_name"] = server["name"]
                    data["result"]["_meta"]["tool_name"] = tool_name
                return data, server

            loop = asyncio.get_running_loop()
            inflight_future = loop.create_future()
            self._dedup_inflight[dedup_key] = inflight_future

        try:
            data = await self._proxy_jsonrpc(
                server,
                "tools/call",
                {"name": backend_tool_name, "arguments": args},
                allow_retry=allow_retry,
                timeout_override_ms=timeout_override_ms,
            )
        except asyncio.CancelledError:
            if dedup_key:
                inflight = self._dedup_inflight.pop(dedup_key, None)
                if inflight is not None and not inflight.done():
                    inflight.set_exception(
                        RuntimeError("The call this request was waiting for was cancelled")
                    )
                    inflight.exception()  # there may be no waiters to retrieve it
            raise
        except (
            Exception
        ) as exc:  # noqa: BLE001 — propagate exception to dedup waiters then re-raise
            # Any failure (transport, JSON, server-side) must be mirrored on
            # the inflight Future so other coroutines awaiting the same
            # idempotency key see the same exception, then we re-raise.
            if dedup_key:
                inflight = self._dedup_inflight.pop(dedup_key, None)
                if inflight is not None and not inflight.done():
                    inflight.set_exception(exc)
            raise

        # Temporary: log full response for tools/call diagnosis
        result_obj = data.get("result", {})
        result_keys: Union[List[Any], str]
        if isinstance(result_obj, dict):
            result_keys = list(result_obj.keys())
            is_error = result_obj.get("isError")
            content_preview = str(result_obj.get("content", ""))[:300]
        else:
            result_keys = "N/A"
            is_error = None
            content_preview = str(result_obj)[:300]
        logger.info(
            "tools/call response for '%s': keys=%s, isError=%s, content=%s",
            tool_name,
            result_keys,
            is_error,
            content_preview,
        )

        # Add gateway metadata
        if "result" in data:
            if "_meta" not in data["result"]:
                data["result"]["_meta"] = {}
            data["result"]["_meta"]["server_id"] = server["id"]
            data["result"]["_meta"]["server_name"] = server["name"]
            data["result"]["_meta"]["tool_name"] = tool_name
            if idempotency_key:
                data["result"]["_meta"][_IDEMPOTENCY_KEY_FIELD] = idempotency_key

        if dedup_key and self._is_success_result(data):
            self._set_dedup_cache(dedup_key, data)
        if dedup_key:
            inflight = self._dedup_inflight.pop(dedup_key, None)
            if inflight is not None and not inflight.done():
                inflight.set_result(data)

        logger.info(f"Tool '{tool_name}' executed on {server['name']}")
        return data, server

    async def tool_definition(
        self, tool_name: Any, user_id: Optional[int], server_name: Optional[str]
    ) -> Optional[Dict[str, Any]]:
        """The schema of a tool as this caller would reach it, or None."""
        if not isinstance(tool_name, str):
            return None
        server = await self._route_tool_to_server(tool_name, user_id, server_name)
        if not server:
            return None
        backend_name = self._backend_tool_name(
            server, tool_name, aggregate_mode=server_name is None
        )
        return await self._get_tool_definition(server, backend_name)

    async def _route_tool_to_server(
        self, tool_name: str, user_id: Optional[int] = None, server_name: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """Determine which backend server should handle this tool."""
        servers = self._get_servers(user_id=user_id, server_name=server_name)
        if not servers:
            return None

        # Strategy 1: Prefix match
        for server in servers:
            prefix = server.get("tool_prefix")
            if prefix and tool_name.startswith(prefix):
                logger.debug(f"Routed '{tool_name}' to {server['name']} via prefix '{prefix}'")
                return server

        # Strategy 2: Explicit mapping
        server_id = get_tool_mapping(self.db_path, tool_name)
        if server_id:
            for server in servers:
                if server["id"] == server_id:
                    logger.debug(f"Routed '{tool_name}' to {server['name']} via explicit mapping")
                    return server

        # Strategy 3: Auto-discovery (cached)
        for server in servers:
            if server["id"] in self._tools_cache:
                tool_names = [t["name"] for t in self._tools_cache[server["id"]]]
                if tool_name in tool_names:
                    logger.debug(f"Routed '{tool_name}' to {server['name']} via auto-discovery")
                    return server

        # Strategy 4: Broadcast
        logger.debug(f"Broadcasting tool discovery for '{tool_name}'")
        for server in servers:
            try:
                tools = await self._fetch_tools_from_server(server)
                if any(t["name"] == tool_name for t in tools):
                    logger.info(f"Found '{tool_name}' in {server['name']} via broadcast")
                    return server
            except PROXY_TRANSPORT_ERRORS as e:
                logger.error(f"Error broadcasting to {server['name']}: {e}")

        logger.warning(f"Tool '{tool_name}' not found in any server")
        return None

    # ========================================================================
    # RESOURCES
    # ========================================================================

    async def list_resources(
        self, user_id: Optional[int] = None, server_name: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Aggregate resources from all backend servers."""
        servers = self._get_servers(user_id=user_id, server_name=server_name)
        if not servers:
            return []

        tasks = [self._fetch_resources_from_server(s) for s in servers]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        all_resources: List[Dict[str, Any]] = []
        for i, result in enumerate(results):
            if isinstance(result, BaseException):
                logger.error(f"Failed to fetch resources from {servers[i]['name']}: {result}")
                continue
            if result:
                all_resources.extend(result)

        logger.info(f"Aggregated {len(all_resources)} resources from {len(servers)} servers")
        return all_resources

    async def _fetch_resources_from_server(self, server: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Fetch resources list from a single backend."""
        server_id = server["id"]
        server_name = server["name"]

        if self._is_cache_valid(server_id) and server_id in self._resources_cache:
            return self._resources_cache[server_id]

        await self._ensure_session(server)
        capabilities = self._capabilities_cache.get(server_id, {})
        if "resources" not in capabilities:
            # Skip probing resources/list when backend does not advertise
            # resources capability in initialize response.
            self._resources_cache[server_id] = []
            self._update_cache_timestamp(server_id)
            logger.debug(
                "Skipping resources/list for %s: resources capability not advertised",
                server_name,
            )
            return []

        try:
            _data, listed = await self._list_all_pages(server, "resources/list", "resources")

            if listed is not None:
                resources = cast(List[Dict[str, Any]], listed)
                for r in resources:
                    r["_server_id"] = server_id
                    r["_server_name"] = server_name

                self._resources_cache[server_id] = resources
                self._update_cache_timestamp(server_id)
                logger.info(f"Fetched {len(resources)} resources from {server_name}")
                return resources
            else:
                return []

        except PROXY_TRANSPORT_ERRORS as e:
            # MCP servers without a resources capability return method-not-found
            # here; treat any of these as "not supported" rather than failing.
            logger.debug(f"resources/list not supported by {server_name}: {e}")
            return []

    async def read_resource(
        self,
        uri: str,
        user_id: Optional[int] = None,
        server_name: Optional[str] = None,
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Route resources/read to the server that owns the URI.

        Returns:
            Tuple of (JSON-RPC response dict, server dict that served the resource).

        Raises:
            ResourceNotFoundError: If URI not found in any server.
        """
        server = await self._route_resource_to_server(uri, user_id, server_name)
        if not server:
            scope = f" in server '{server_name}'" if server_name else " in any server"
            raise ResourceNotFoundError(f"Resource '{uri}' not found{scope}")

        if user_id and not check_user_mcp_access(self.db_path, user_id, server["id"]):
            raise PermissionError(f"User {user_id} doesn't have access to server {server['name']}")

        data = await self._proxy_jsonrpc(server, "resources/read", {"uri": uri})
        logger.info(f"Resource '{uri}' read from {server['name']}")
        return data, server

    async def _route_resource_to_server(
        self, uri: str, user_id: Optional[int] = None, server_name: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """Find which server owns this resource URI."""
        servers = self._get_servers(user_id=user_id, server_name=server_name)

        # Check cached resources first
        for server in servers:
            if server["id"] in self._resources_cache:
                uris = [r["uri"] for r in self._resources_cache[server["id"]]]
                if uri in uris:
                    return server

        # Broadcast resources/list to find URI
        for server in servers:
            try:
                resources = await self._fetch_resources_from_server(server)
                if any(r["uri"] == uri for r in resources):
                    return server
            except PROXY_TRANSPORT_ERRORS as exc:
                logger.debug(
                    "resources/list broadcast skipped %s while looking for %s: %s",
                    server.get("name"),
                    uri,
                    exc,
                )
                continue

        # Not a listed resource: a client may read any URI built from a
        # resource template, so look for a backend whose template fits.
        for server in servers:
            for template in await self._fetch_templates_from_server(server):
                if uri_template_matches(template.get("uriTemplate"), uri):
                    return server

        return None

    async def _fetch_templates_from_server(self, server: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Fetch resource templates from one backend (all pages), tagged with the server."""
        try:
            _data, listed = await self._list_all_pages(
                server, "resources/templates/list", "resourceTemplates"
            )
        except PROXY_TRANSPORT_ERRORS as exc:
            logger.debug(
                "resources/templates/list not available on %s: %s", server.get("name"), exc
            )
            return []
        templates = cast(List[Dict[str, Any]], listed or [])
        for t in templates:
            t["_server_id"] = server["id"]
            t["_server_name"] = server["name"]
        return templates

    async def list_resource_templates(
        self, user_id: Optional[int] = None, server_name: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Aggregate resource templates from all backend servers."""
        servers = self._get_servers(user_id=user_id, server_name=server_name)
        if not servers:
            return []

        results = await asyncio.gather(
            *[self._fetch_templates_from_server(s) for s in servers], return_exceptions=True
        )

        all_templates = []
        for result in results:
            if isinstance(result, list):
                all_templates.extend(result)
        return all_templates

    # ========================================================================
    # PROMPTS
    # ========================================================================

    async def list_prompts(
        self, user_id: Optional[int] = None, server_name: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Aggregate prompts from all backend servers."""
        servers = self._get_servers(user_id=user_id, server_name=server_name)
        if not servers:
            return []

        tasks = [self._fetch_prompts_from_server(s) for s in servers]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        all_prompts: List[Dict[str, Any]] = []
        for i, result in enumerate(results):
            if isinstance(result, BaseException):
                logger.error(f"Failed to fetch prompts from {servers[i]['name']}: {result}")
                continue
            if result:
                all_prompts.extend(result)

        logger.info(f"Aggregated {len(all_prompts)} prompts from {len(servers)} servers")
        return all_prompts

    async def _fetch_prompts_from_server(self, server: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Fetch prompts list from a single backend."""
        server_id = server["id"]
        server_name = server["name"]

        if self._is_cache_valid(server_id) and server_id in self._prompts_cache:
            return self._prompts_cache[server_id]

        await self._ensure_session(server)

        try:
            _data, listed = await self._list_all_pages(server, "prompts/list", "prompts")

            if listed is not None:
                prompts = cast(List[Dict[str, Any]], listed)
                for p in prompts:
                    p["_server_id"] = server_id
                    p["_server_name"] = server_name

                self._prompts_cache[server_id] = prompts
                self._update_cache_timestamp(server_id)
                logger.info(f"Fetched {len(prompts)} prompts from {server_name}")
                return prompts
            else:
                return []

        except PROXY_TRANSPORT_ERRORS as e:
            # Same rationale as resources/list — backends without a prompts
            # capability simply return method-not-found here.
            logger.debug(f"prompts/list not supported by {server_name}: {e}")
            return []

    async def get_prompt(
        self,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
        user_id: Optional[int] = None,
        server_name: Optional[str] = None,
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Route prompts/get to the server that owns the prompt.

        Returns:
            (JSON-RPC response dict, server dict).

        Raises:
            PromptNotFoundError: If prompt not found.
        """
        server = await self._route_prompt_to_server(name, user_id, server_name)
        if not server:
            scope = f" in server '{server_name}'" if server_name else " in any server"
            raise PromptNotFoundError(f"Prompt '{name}' not found{scope}")

        if user_id and not check_user_mcp_access(self.db_path, user_id, server["id"]):
            raise PermissionError(f"User {user_id} doesn't have access to server {server['name']}")

        params: Dict[str, Any] = {"name": name}
        if arguments:
            params["arguments"] = arguments

        data = await self._proxy_jsonrpc(server, "prompts/get", params)
        logger.info(f"Prompt '{name}' retrieved from {server['name']}")
        return data, server

    async def _route_prompt_to_server(
        self, name: str, user_id: Optional[int] = None, server_name: Optional[str] = None
    ) -> Optional[Dict[str, Any]]:
        """Find which server owns this prompt name."""
        servers = self._get_servers(user_id=user_id, server_name=server_name)

        # Check cached prompts first
        for server in servers:
            if server["id"] in self._prompts_cache:
                names = [p["name"] for p in self._prompts_cache[server["id"]]]
                if name in names:
                    return server

        # Broadcast prompts/list to find name
        for server in servers:
            try:
                prompts = await self._fetch_prompts_from_server(server)
                if any(p["name"] == name for p in prompts):
                    return server
            except PROXY_TRANSPORT_ERRORS as exc:
                logger.debug(
                    "prompts/list broadcast skipped %s while looking for %s: %s",
                    server.get("name"),
                    name,
                    exc,
                )
                continue

        return None

    # ========================================================================
    # COMPLETION
    # ========================================================================

    async def complete(
        self,
        ref: Dict[str, Any],
        argument: Dict[str, Any],
        user_id: Optional[int] = None,
        server_name: Optional[str] = None,
        context: Optional[Dict[str, Any]] = None,
    ) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
        """Route completion/complete to the appropriate server.

        Routing depends on ref type:
        - ref/prompt → route by prompt name
        - ref/resource → route by resource URI
        """
        ref_type = ref.get("type")
        server = None

        if ref_type == "ref/prompt":
            server = await self._route_prompt_to_server(ref.get("name", ""), user_id, server_name)
        elif ref_type == "ref/resource":
            server = await self._route_resource_to_server(ref.get("uri", ""), user_id, server_name)

        if not server:
            # Try first available server as fallback
            servers = self._get_servers(user_id=user_id, server_name=server_name)
            if servers:
                server = servers[0]

        if not server:
            raise ResourceNotFoundError("No server available for completion")

        params: Dict[str, Any] = {"ref": ref, "argument": argument}
        if context:
            params["context"] = context
        data = await self._proxy_jsonrpc(server, "completion/complete", params)
        return data, server

    # ========================================================================
    # CACHE MANAGEMENT
    # ========================================================================

    def invalidate_cache(self, server_id: Optional[int] = None):
        """Invalidate all caches for a server (or all servers)."""
        self.eras.forget(server_id)
        if server_id:
            self._tools_cache.pop(server_id, None)
            self._resources_cache.pop(server_id, None)
            self._prompts_cache.pop(server_id, None)
            self._capabilities_cache.pop(server_id, None)
            self._cache_timestamp.pop(server_id, None)
            self._session_ids.pop(server_id, None)
            logger.info(f"Invalidated cache for server {server_id}")
        else:
            self._tools_cache.clear()
            self._resources_cache.clear()
            self._prompts_cache.clear()
            self._capabilities_cache.clear()
            self._cache_timestamp.clear()
            self._session_ids.clear()
            logger.info("Invalidated all cache")

    def _build_dedup_key(
        self, server: Dict[str, Any], tool_name: str, arguments: Dict[str, Any]
    ) -> Optional[str]:
        idempotency_key = arguments.get(_IDEMPOTENCY_KEY_FIELD)
        if idempotency_key:
            return f"{server['id']}:{tool_name}:idem:{idempotency_key}"

        client_request_id = arguments.get("client_request_id")
        if client_request_id:
            return f"{server['id']}:{tool_name}:req:{client_request_id}"

        if tool_name != "send_message":
            return None

        recipient = (
            arguments.get("recipient_jid")
            or arguments.get("chat_id")
            or arguments.get("to")
            or arguments.get("jid")
            or arguments.get("group_jid")
        )
        body = arguments.get("message") or arguments.get("text") or arguments.get("body")
        if not recipient or not body:
            return None

        payload = {"recipient": recipient, "body": body}
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(raw).hexdigest()
        return f"{server['id']}:{tool_name}:sha256:{digest}"

    def _get_dedup_cached(self, key: str) -> Optional[Dict[str, Any]]:
        now = time.time()
        item = self._dedup_cache.get(key)
        if not item:
            return None
        ts, data = item
        if now - ts > self._dedup_ttl_seconds:
            self._dedup_cache.pop(key, None)
            return None
        return data

    def _set_dedup_cache(self, key: str, data: Dict[str, Any]) -> None:
        self._dedup_cache[key] = (time.time(), data)

    def _is_success_result(self, data: Dict[str, Any]) -> bool:
        result = data.get("result")
        if not isinstance(result, dict):
            return False
        if result.get("resultType") == "input_required":
            return False  # a question, not an outcome: never replay it
        is_error = result.get("isError")
        return is_error is False or is_error is None

    def _prepare_tool_arguments(
        self, execution_policy: Dict[str, Any], arguments: Dict[str, Any]
    ) -> Tuple[Dict[str, Any], Optional[str], bool]:
        if not self._should_attach_idempotency_key(execution_policy):
            return arguments, None, False

        existing_key = arguments.get(_IDEMPOTENCY_KEY_FIELD)
        if existing_key:
            return arguments, str(existing_key), False

        prepared = dict(arguments)
        generated_key = str(uuid.uuid4())
        prepared[_IDEMPOTENCY_KEY_FIELD] = generated_key
        return prepared, generated_key, True

    def _should_retry_tool_call(
        self, execution_policy: Dict[str, Any], arguments: Dict[str, Any]
    ) -> bool:
        retry_policy = execution_policy["retry"]
        if retry_policy == "safe":
            return True
        if retry_policy == "safe_with_idempotency":
            return bool(arguments.get(_IDEMPOTENCY_KEY_FIELD))
        return False

    def _should_attach_idempotency_key(self, execution_policy: Dict[str, Any]) -> bool:
        if execution_policy["mutation"] is not True:
            return False
        if execution_policy["idempotency"] not in {"supported", "required"}:
            return False
        return bool(execution_policy["retry"] == "safe_with_idempotency")

    async def _get_tool_definition(
        self, server: Dict[str, Any], tool_name: str
    ) -> Optional[Dict[str, Any]]:
        server_id = server["id"]
        tools = self._tools_cache.get(server_id)
        if tools is None:
            tools = await self._fetch_tools_from_server(server)
        for tool in tools or []:
            if tool.get("name") == tool_name:
                return tool
        return None

    def _get_execution_policy(self, tool_definition: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        default_policy = {
            "mutation": None,
            "idempotency": "unsupported",
            "retry": "never",
            "timeout_ms": None,
        }
        if not isinstance(tool_definition, dict):
            return default_policy

        annotations = tool_definition.get("annotations")
        execution = tool_definition.get("_meta", {}).get("execution")
        if not isinstance(annotations, dict):
            annotations = {}
        if not isinstance(execution, dict):
            execution = {}

        read_only_hint = annotations.get("readOnlyHint")
        destructive_hint = annotations.get("destructiveHint")
        idempotent_hint = annotations.get("idempotentHint")

        mutation: Optional[bool]
        if read_only_hint is True:
            mutation = False
        elif read_only_hint is False or destructive_hint is True:
            mutation = True
        else:
            meta_mutation = execution.get("mutation")
            mutation = meta_mutation if isinstance(meta_mutation, bool) else None

        meta_idempotency = execution.get("idempotency")
        if meta_idempotency in _IDEMPOTENCY_VALUES:
            idempotency = meta_idempotency
        elif idempotent_hint is True:
            idempotency = "supported"
        else:
            idempotency = "unsupported"

        meta_retry = execution.get("retry")
        if meta_retry in _RETRY_VALUES:
            retry = meta_retry
        elif read_only_hint is True:
            retry = "safe"
        elif mutation is True and idempotent_hint is True:
            retry = "safe_with_idempotency"
        else:
            retry = "never"

        timeout_ms = execution.get("timeout_ms")
        if timeout_ms is not None and (not isinstance(timeout_ms, int) or timeout_ms <= 0):
            timeout_ms = None

        return {
            "mutation": mutation,
            "idempotency": idempotency,
            "retry": retry,
            "timeout_ms": timeout_ms,
        }

    def _get_auth_headers(self, server: Dict[str, Any]) -> Dict[str, str]:
        """Get authentication headers, and the agreed revision, for a backend."""
        return {**get_auth_headers(server), **self.eras.version_headers(server)}


class ToolNotFoundError(Exception):
    """Raised when tool is not found in any MCP server."""

    pass


class ResourceNotFoundError(Exception):
    """Raised when resource is not found in any MCP server."""

    pass


class PromptNotFoundError(Exception):
    """Raised when prompt is not found in any MCP server."""

    pass

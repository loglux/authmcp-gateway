"""Health check mechanism for backend MCP servers."""

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, cast

import httpx

from ._exceptions import (
    PROXY_DISCOVERY_DB_ERRORS,
    PROXY_DISCOVERY_ERRORS,
    PROXY_TOKEN_REFRESH_ERRORS,
)
from ._protocol import MCP_PROTOCOL_VERSION
from .backend_protocol import LEGACY, MODERN, BackendEras, modern_request, probe
from .modern import modern_enabled
from .proxy import get_auth_headers, parse_sse_response
from .store import list_mcp_servers, set_server_protocol, update_server_health

logger = logging.getLogger(__name__)


class HealthChecker:
    """Periodic health checker for backend MCP servers."""

    def __init__(
        self,
        db_path: str,
        interval: int = 60,
        timeout: int = 10,
        shared_session_ids: Dict[int, str] | None = None,
        shared_recovery_locks: Dict[int, asyncio.Lock] | None = None,
        shared_capabilities: Dict[int, Dict[str, Any]] | None = None,
        shared_eras: Optional[BackendEras] = None,
    ):
        """Initialize health checker.

        Args:
            db_path: Path to SQLite database
            interval: Check interval in seconds
            timeout: Request timeout in seconds
            shared_session_ids: Optional shared session dict (from McpProxy) to
                avoid creating competing sessions on single-session backends
            shared_recovery_locks: Optional per-server lock dict (from McpProxy)
                to serialize stale-session recovery across health checks and
                foreground MCP requests
            shared_capabilities: Optional capability cache (from McpProxy). The
                proxy does not re-initialize a session opened here, so what the
                backend advertised has to be recorded for it.
        """
        self.db_path = db_path
        self.interval = interval
        self.timeout = timeout
        self._running = False
        self._task = None
        self._session_ids: Dict[int, str] = (
            shared_session_ids if shared_session_ids is not None else {}
        )
        self._recovery_locks: Dict[int, asyncio.Lock] = (
            shared_recovery_locks if shared_recovery_locks is not None else {}
        )
        self._capabilities: Dict[int, Dict[str, Any]] = (
            shared_capabilities if shared_capabilities is not None else {}
        )
        self._eras = shared_eras if shared_eras is not None else BackendEras()

    def _get_recovery_lock(self, server_id: int) -> asyncio.Lock:
        lock = self._recovery_locks.get(server_id)
        if lock is None:
            lock = asyncio.Lock()
            self._recovery_locks[server_id] = lock
        return lock

    def start(self):
        """Start health checking background task."""
        if self._running:
            logger.warning("Health checker already running")
            return

        self._running = True
        self._task = asyncio.create_task(self._health_check_loop())
        logger.info(f"Health checker started (interval={self.interval}s)")

    async def stop(self):
        """Stop health checking background task."""
        if not self._running:
            return

        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

        logger.info("Health checker stopped")

    async def _health_check_loop(self):
        """Background loop that performs health checks."""
        # Initial delay to let the application finish startup
        await asyncio.sleep(5)

        while self._running:
            try:
                await self.check_all_servers()
            except Exception as e:  # noqa: BLE001 — loop guard, must never die
                # Long-running background loop. Any failure (transient
                # network glitch, DB lock, bug in a downstream call) must
                # be logged and absorbed so the health checker keeps
                # running for subsequent intervals.
                logger.error(f"Error in health check loop: {e}")

            # Wait for next check
            await asyncio.sleep(self.interval)

    async def check_all_servers(self) -> List[Dict[str, Any]]:
        """Check health of all enabled MCP servers.

        Returns:
            List of health check results
        """
        servers = list_mcp_servers(self.db_path, enabled_only=True)

        if not servers:
            logger.debug("No enabled servers to check")
            return []

        # Check all servers in parallel
        tasks = []
        for server in servers:
            tasks.append(self.check_server(server))

        results = await asyncio.gather(*tasks, return_exceptions=True)

        # Log summary
        online_count = sum(
            1 for r in results if not isinstance(r, BaseException) and r["status"] == "online"
        )
        logger.info(f"Health check: {online_count}/{len(servers)} servers online")

        return [r for r in results if not isinstance(r, BaseException)]

    async def check_server(self, server: Dict[str, Any]) -> Dict[str, Any]:
        """Check health of a single MCP server.

        Args:
            server: Server dict from database

        Returns:
            Health check result dict
        """
        server_id = server["id"]
        server_name = server["name"]
        server_url = server["url"]

        start_time = datetime.now(timezone.utc)
        era = LEGACY

        try:
            # Prepare auth headers
            headers = self._get_auth_headers(server)

            # Per-server timeout override (DB field → global default)
            server_timeout = server.get("timeout") or self.timeout

            # Ping server with tools/list request
            async with httpx.AsyncClient(timeout=server_timeout) as client:
                if modern_enabled():
                    era = await probe(
                        client, server, dict(headers), min(server_timeout, 5), self._eras
                    )
                params: Dict[str, Any] = {}
                if era == MODERN:
                    headers, params = modern_request(headers, "tools/list", {})
                body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": params}

                # Include mcp-session-id if we have one
                session_id = None if era == MODERN else self._session_ids.get(server_id)
                if session_id:
                    headers["mcp-session-id"] = session_id

                try:
                    response = await client.post(
                        server_url,
                        json=body,
                        headers=headers,
                    )
                except httpx.TimeoutException:
                    # Stale session can cause backends to hang instead of returning 400.
                    # If we had a session, clear it and retry with fresh initialize.
                    if session_id:
                        logger.info(
                            f"Health check: {server_name} timed out with session, "
                            "retrying with fresh initialize"
                        )
                        async with self._get_recovery_lock(server_id):
                            recovered_session = self._session_ids.get(server_id)
                            if not recovered_session or recovered_session == session_id:
                                self._session_ids.pop(server_id, None)
                                headers.pop("mcp-session-id", None)
                                recovered_session = await self._initialize_session(
                                    client, server_url, headers, server_id, server_name
                                )
                            headers.pop("mcp-session-id", None)
                            if recovered_session:
                                headers["mcp-session-id"] = recovered_session
                                response = await client.post(
                                    server_url,
                                    json=body,
                                    headers=headers,
                                )
                            else:
                                raise  # Re-raise timeout if init also failed
                    else:
                        raise  # No session to clear, genuine timeout

                # Handle stale/missing session — (re-)initialize first.
                # Per MCP Streamable HTTP spec (§ Session Management) there are
                # two distinct cases, both recoverable the same way:
                #   400 + "session" in body — backend demands a session.
                #   404 on a request that DID carry an Mcp-Session-Id — the
                #     backend terminated that session and the client "MUST start
                #     a new session". Without a session header a 404 just means
                #     "endpoint not found", so the header check keeps genuine
                #     routing errors intact.
                if era == MODERN:
                    needs_reinit = False  # no sessions there
                elif response.status_code == 400:
                    body_text = response.text[:200] if response.text else ""
                    needs_reinit = "session" in body_text.lower()
                else:
                    needs_reinit = response.status_code == 404 and bool(session_id)

                if needs_reinit:
                    logger.info(
                        f"Health check: {server_name} needs a session "
                        f"(HTTP {response.status_code}), initializing"
                    )
                    async with self._get_recovery_lock(server_id):
                        current_session = self._session_ids.get(server_id)
                        if not current_session or current_session == session_id:
                            self._session_ids.pop(server_id, None)
                            headers.pop("mcp-session-id", None)
                            current_session = await self._initialize_session(
                                client, server_url, headers, server_id, server_name
                            )
                        headers.pop("mcp-session-id", None)
                        if current_session:
                            headers["mcp-session-id"] = current_session
                            response = await client.post(
                                server_url,
                                json=body,
                                headers=headers,
                            )

                # Handle 401 with token refresh
                if response.status_code == 401 and server.get("refresh_token_hash"):
                    logger.warning(
                        f"Got 401 during health check for {server_name}, attempting token refresh"
                    )

                    try:
                        from .store import get_mcp_server
                        from .token_manager import get_token_manager

                        token_mgr = get_token_manager()
                        success, error = await token_mgr.refresh_server_token(
                            server_id, triggered_by="reactive_401"
                        )

                        if success:
                            # Reload server with new token and retry
                            refreshed = get_mcp_server(self.db_path, server_id)
                            if refreshed is None:
                                logger.error(
                                    f"Server {server_name} disappeared during token refresh"
                                )
                                raise RuntimeError("server vanished mid-refresh")
                            server = refreshed
                            headers = self._get_auth_headers(server)
                            if era == MODERN:
                                headers, _ = modern_request(headers, "tools/list", {})
                            session_id = self._session_ids.get(server_id)
                            if session_id:
                                headers["mcp-session-id"] = session_id
                            response = await client.post(
                                server_url,
                                json=body,
                                headers=headers,
                            )
                            logger.info(
                                f"Health check retry after token refresh succeeded for {server_name}"
                            )
                        else:
                            logger.error(
                                f"Token refresh failed during health check for {server_name}: {error}"
                            )
                    except PROXY_TOKEN_REFRESH_ERRORS as refresh_error:
                        logger.error(
                            f"Exception during token refresh in health check: {refresh_error}"
                        )

                response.raise_for_status()
                data = parse_sse_response(response)

                # Calculate response time
                response_time = (datetime.now(timezone.utc) - start_time).total_seconds() * 1000

                # Extract tools count
                tools_count = 0
                if "result" in data and "tools" in data["result"]:
                    tools_count = len(data["result"]["tools"])

                if era == MODERN:
                    self._capabilities[server_id] = self._eras.capabilities(server)
                elif self._eras.version(server) is None and not self._session_ids.get(server_id):
                    # A backend without sessions is never initialized otherwise.
                    await self._initialize_session(
                        client, server_url, headers, server_id, server_name
                    )

                # Update database
                update_server_health(
                    self.db_path,
                    server_id,
                    status="online",
                    tools_count=tools_count,
                    protocol_version=self._protocol_to_record(server, era),
                )

                result = {
                    "server_id": server_id,
                    "server_name": server_name,
                    "status": "online",
                    "response_time_ms": response_time,
                    "tools_count": tools_count,
                    "error": None,
                    "checked_at": datetime.now(timezone.utc),
                }

                logger.debug(
                    f"Health check: {server_name} is online "
                    f"({response_time:.0f}ms, {tools_count} tools)"
                )

                return result

        except httpx.TimeoutException:
            error_msg = f"Timeout after {server_timeout}s"
            self._eras.forget(server_id)
            logger.warning(f"Health check: {server_name} - {error_msg}")

            update_server_health(self.db_path, server_id, status="offline", error=error_msg)

            return {
                "server_id": server_id,
                "server_name": server_name,
                "status": "offline",
                "response_time_ms": None,
                "tools_count": None,
                "error": error_msg,
                "checked_at": datetime.now(timezone.utc),
            }

        except httpx.HTTPStatusError as e:
            error_msg = f"HTTP {e.response.status_code}: {e.response.text[:100]}"
            self._eras.forget(server_id)
            logger.warning(f"Health check: {server_name} - {error_msg}")

            update_server_health(self.db_path, server_id, status="error", error=error_msg)

            return {
                "server_id": server_id,
                "server_name": server_name,
                "status": "error",
                "response_time_ms": None,
                "tools_count": None,
                "error": error_msg,
                "checked_at": datetime.now(timezone.utc),
            }

        except PROXY_DISCOVERY_DB_ERRORS as e:
            # Catches everything the inner try block can realistically raise
            # that wasn't handled by the specific httpx.TimeoutException /
            # HTTPStatusError above. RuntimeError covers backends that turn
            # JSON-RPC errors into Python exceptions during initialize.
            error_msg = str(e)
            logger.error(f"Health check: {server_name} - Unexpected error: {error_msg}")

            update_server_health(self.db_path, server_id, status="error", error=error_msg)

            return {
                "server_id": server_id,
                "server_name": server_name,
                "status": "error",
                "response_time_ms": None,
                "tools_count": None,
                "error": error_msg,
                "checked_at": datetime.now(timezone.utc),
            }

    def _protocol_to_record(self, server: Dict[str, Any], era: str) -> Optional[str]:
        """What to store as the backend's revision; None keeps the stored one."""
        if era == MODERN:
            return MODERN
        version = self._eras.version(server)
        if version:
            return version
        return LEGACY if server.get("protocol_version") in (None, LEGACY, MODERN) else None

    async def _initialize_session(
        self,
        client: httpx.AsyncClient,
        server_url: str,
        headers: Dict[str, str],
        server_id: int,
        server_name: str,
    ) -> str:
        """Send initialize to get mcp-session-id from a Streamable HTTP backend.

        Returns:
            Session ID string, or empty string if not available.
        """
        try:
            # Remove stale session ID for the init request
            init_headers = {
                k: v
                for k, v in headers.items()
                if k.lower() not in ("mcp-session-id", "mcp-protocol-version")
            }
            resp = await client.post(
                server_url,
                json={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": {},
                        "clientInfo": {"name": "authmcp-gateway", "version": "2.0.0"},
                    },
                },
                headers=init_headers,
            )
            session_id = resp.headers.get("mcp-session-id", "")
            server = {"id": server_id, "url": server_url}
            version = self._agreed_version(resp)
            self._eras.set_version(server, version)
            if version:
                set_server_protocol(self.db_path, server_id, version)
                init_headers.update(self._eras.version_headers(server))
            if not session_id:
                self._record_capabilities(resp, server_id, server_name)
            if session_id:
                # Capabilities first: once the session is visible to the proxy
                # it will not initialize again to learn them.
                self._record_capabilities(resp, server_id, server_name)
                self._session_ids[server_id] = session_id
                logger.info(f"Health check: got session ID for {server_name}")

                # Send initialized notification (best-effort)
                try:
                    notify_headers = dict(init_headers)
                    notify_headers["mcp-session-id"] = session_id
                    await client.post(
                        server_url,
                        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                        headers=notify_headers,
                    )
                except httpx.HTTPError as notify_err:
                    # Best-effort post-init handshake; log so operators can
                    # correlate degraded backend behaviour. Same rationale as
                    # the parallel block in mcp/proxy.py.
                    logger.debug(
                        "Health-check notifications/initialized to %s failed " "(best-effort): %s",
                        server_name,
                        notify_err,
                    )

            return cast(str, session_id)
        except PROXY_DISCOVERY_ERRORS as e:
            logger.debug(f"Health check: initialize failed for {server_name}: {e}")
            return ""

    @staticmethod
    def _agreed_version(response: httpx.Response) -> Optional[str]:
        """The revision an ``initialize`` response settled on."""
        try:
            result = parse_sse_response(response).get("result")
        except ValueError:
            return None
        version = result.get("protocolVersion") if isinstance(result, dict) else None
        return version if isinstance(version, str) else None

    def _record_capabilities(
        self, response: httpx.Response, server_id: int, server_name: str
    ) -> None:
        """Keep what an ``initialize`` response advertised for the proxy."""
        try:
            result = parse_sse_response(response).get("result")
        except ValueError as e:
            logger.warning("Health check: unreadable initialize from %s: %s", server_name, e)
            return
        capabilities = result.get("capabilities") if isinstance(result, dict) else None
        if isinstance(capabilities, dict):
            self._capabilities[server_id] = capabilities

    def _get_auth_headers(self, server: Dict[str, Any]) -> Dict[str, str]:
        """Get authentication headers, and the agreed revision, for a backend."""
        return {**get_auth_headers(server), **self._eras.version_headers(server)}


# Global health checker instance
_health_checker: Optional[HealthChecker] = None


def get_health_checker() -> HealthChecker:
    """Get global health checker instance.

    Returns:
        HealthChecker instance

    Raises:
        RuntimeError: If not initialized
    """
    if _health_checker is None:
        raise RuntimeError("Health checker not initialized")
    return _health_checker


def initialize_health_checker(
    db_path: str,
    interval: int = 60,
    timeout: int = 10,
    shared_session_ids: Dict[int, str] | None = None,
    shared_recovery_locks: Dict[int, asyncio.Lock] | None = None,
    shared_capabilities: Dict[int, Dict[str, Any]] | None = None,
    shared_eras: Optional[BackendEras] = None,
) -> HealthChecker:
    """Initialize global health checker.

    Args:
        db_path: Path to SQLite database
        interval: Check interval in seconds
        timeout: Request timeout in seconds
        shared_session_ids: Optional shared session dict from McpProxy
        shared_recovery_locks: Optional per-server recovery lock dict from McpProxy
        shared_capabilities: Optional backend capability cache from McpProxy

    Returns:
        HealthChecker instance
    """
    global _health_checker
    _health_checker = HealthChecker(
        db_path,
        interval,
        timeout,
        shared_session_ids=shared_session_ids,
        shared_recovery_locks=shared_recovery_locks,
        shared_capabilities=shared_capabilities,
        shared_eras=shared_eras,
    )
    return _health_checker

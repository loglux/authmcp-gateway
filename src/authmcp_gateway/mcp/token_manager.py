"""Token management for backend MCP servers.

Handles OAuth2 refresh token flow for automatic token renewal.
"""

import asyncio
import base64
import json
import logging
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Tuple
from urllib.parse import quote_plus

import httpx

from .crypto import decrypt_token_safe
from .store import get_mcp_server, log_token_audit, update_mcp_server_token

logger = logging.getLogger(__name__)


class TokenManager:
    """Manages OAuth2 token refresh for backend MCP servers."""

    def __init__(self, db_path: str, timeout: int = 30):
        """Initialize token manager.

        Args:
            db_path: Path to SQLite database
            timeout: HTTP request timeout in seconds
        """
        self.db_path = db_path
        self.timeout = timeout

        # Lock per server to prevent concurrent refresh attempts
        self._refresh_locks: Dict[int, asyncio.Lock] = {}

    def _get_lock(self, server_id: int) -> asyncio.Lock:
        """Get or create lock for server.

        Args:
            server_id: MCP server ID

        Returns:
            asyncio.Lock: Lock for this server
        """
        if server_id not in self._refresh_locks:
            self._refresh_locks[server_id] = asyncio.Lock()
        return self._refresh_locks[server_id]

    async def refresh_server_token(
        self, server_id: int, triggered_by: str = "manual"
    ) -> Tuple[bool, Optional[str]]:
        """Refresh access token for backend MCP server.

        Process:
        1. Get server config from DB
        2. Decrypt the stored refresh token
        3. Call the backend's OAuth2 token endpoint
        4. Store the new access token, expiry and any rotated refresh token
        5. Log audit event

        Args:
            server_id: MCP server ID
            triggered_by: What triggered refresh ('proactive', 'reactive_401', 'manual', 'startup')

        Returns:
            Tuple[bool, Optional[str]]: (success, error_message)
        """
        # Acquire lock to prevent concurrent refreshes
        lock = self._get_lock(server_id)
        async with lock:
            return await self._do_refresh(server_id, triggered_by)

    async def _do_refresh(self, server_id: int, triggered_by: str) -> Tuple[bool, Optional[str]]:
        """Internal refresh implementation (lock already acquired).

        Args:
            server_id: MCP server ID
            triggered_by: What triggered refresh

        Returns:
            Tuple[bool, Optional[str]]: (success, error_message)
        """
        # Get server config
        server = get_mcp_server(self.db_path, server_id)
        if not server:
            error_msg = f"Server {server_id} not found"
            logger.error(error_msg)
            return False, error_msg

        server_name = server["name"]
        old_expires_at = None
        if server.get("token_expires_at"):
            try:
                old_expires_at = datetime.fromisoformat(server["token_expires_at"])
            except (ValueError, TypeError):
                logger.debug(
                    f"{server_name}: Invalid token_expires_at format: {server.get('token_expires_at')}"
                )

        # Check if refresh is possible
        if not server.get("refresh_token_hash"):
            error_msg = "No refresh token configured"
            logger.warning(f"{server_name}: {error_msg}")
            log_token_audit(
                self.db_path,
                server_id,
                event_type="refresh_failed",
                success=False,
                error_message=error_msg,
                old_expires_at=old_expires_at,
                triggered_by=triggered_by,
            )
            return False, error_msg

        # The database is the only copy: a changed token takes effect at once.
        stored = server.get("refresh_token_encrypted")
        refresh_token = decrypt_token_safe(stored) if stored else None
        if not refresh_token:
            error_msg = "No refresh token stored (enter it again in the server settings)"
            logger.warning(f"{server_name}: {error_msg}")
            log_token_audit(
                self.db_path,
                server_id,
                event_type="refresh_failed",
                success=False,
                error_message=error_msg,
                old_expires_at=old_expires_at,
                triggered_by=triggered_by,
            )
            return False, error_msg

        token_url = self.token_url(server)

        try:
            # Call OAuth2 token endpoint
            logger.info(f"Refreshing token for {server_name} via {token_url}")

            access_token, new_refresh_token, expires_in = await self._call_token_endpoint(
                token_url, refresh_token, server
            )

            # Calculate new expiration
            new_expires_at = datetime.now(timezone.utc) + timedelta(seconds=expires_in)

            if new_refresh_token:
                logger.info(f"{server_name}: Backend rotated refresh token")

            # Update database
            update_mcp_server_token(
                self.db_path, server_id, access_token, new_expires_at, new_refresh_token
            )

            # Log success
            log_token_audit(
                self.db_path,
                server_id,
                event_type="refresh",
                success=True,
                old_expires_at=old_expires_at,
                new_expires_at=new_expires_at,
                triggered_by=triggered_by,
            )

            logger.info(
                f"✓ Token refreshed for {server_name}: "
                f"expires {new_expires_at.isoformat()}, "
                f"triggered_by={triggered_by}"
            )

            return True, None

        except (
            httpx.HTTPError,
            json.JSONDecodeError,
            ValueError,
            KeyError,
            sqlite3.Error,
        ) as e:
            # _call_token_endpoint does an HTTP POST + JSON parse + KeyError
            # if the OAuth response shape is wrong. update_mcp_server_token
            # surfaces sqlite3.Error.
            error_msg = str(e)
            logger.error(f"Failed to refresh token for {server_name}: {error_msg}")

            # Log failure
            log_token_audit(
                self.db_path,
                server_id,
                event_type="refresh_failed",
                success=False,
                error_message=error_msg,
                old_expires_at=old_expires_at,
                triggered_by=triggered_by,
            )

            return False, error_msg

    @staticmethod
    def token_url(server: Dict[str, Any]) -> str:
        """Where this server's tokens are renewed.

        An absolute ``refresh_endpoint`` is used as it is (the authorization
        server may be another host). A path is taken on the server's own host,
        next to its ``/mcp`` endpoint.
        """
        endpoint = server.get("refresh_endpoint") or "/oauth/token"
        if endpoint.lower().startswith(("http://", "https://")):
            return str(endpoint)
        base_url = server["url"].rstrip("/").removesuffix("/mcp")
        return f"{base_url}/{endpoint.lstrip('/')}"

    async def _call_token_endpoint(
        self, token_url: str, refresh_token: str, server: Dict[str, Any]
    ) -> Tuple[str, Optional[str], int]:
        """Call OAuth2 token endpoint to refresh access token.

        Args:
            token_url: Full URL to token endpoint
            refresh_token: Plaintext refresh token
            server: Server row, for the resource and the OAuth client

        Returns:
            Tuple[str, Optional[str], int]: (access_token, new_refresh_token, expires_in)

        Raises:
            httpx.HTTPError: If request fails
            ValueError: If the request is refused or the response is invalid
        """
        form = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            # RFC 8707: say which server the token is for (MCP authorization).
            "resource": server["url"].split("#", 1)[0],
        }
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        }
        client_id = server.get("oauth_client_id")
        stored_secret = server.get("oauth_client_secret_encrypted")
        client_secret = decrypt_token_safe(stored_secret) if stored_secret else None

        async with httpx.AsyncClient(timeout=self.timeout) as client:
            if client_id and client_secret:
                # Basic is the method every authorization server must accept
                # (RFC 6749 2.3.1); some only take the body, so fall back.
                pair = f"{quote_plus(client_id)}:{quote_plus(client_secret)}"
                basic = base64.b64encode(pair.encode()).decode()
                response = await client.post(
                    token_url,
                    data=form,
                    headers={**headers, "Authorization": f"Basic {basic}"},
                )
                if response.status_code == 401 or _oauth_error(response) == "invalid_client":
                    response = await client.post(
                        token_url,
                        data={**form, "client_id": client_id, "client_secret": client_secret},
                        headers=headers,
                    )
            else:
                if client_id:
                    form["client_id"] = client_id
                response = await client.post(token_url, data=form, headers=headers)

        error = _oauth_error(response)
        if error:
            description = str(response.json().get("error_description", ""))[:200]
            raise ValueError(f"{error}: {description}" if description else error)

        # Raise for HTTP errors (4xx, 5xx)
        response.raise_for_status()

        # Parse JSON response
        data = response.json()

        # Extract tokens
        access_token = data.get("access_token")
        new_refresh_token = data.get("refresh_token")  # May be None (no rotation)
        expires_in = int(data.get("expires_in") or 3600)  # Default 1 hour

        if not access_token:
            raise ValueError("Token endpoint did not return access_token")

        return access_token, new_refresh_token, expires_in

    def needs_refresh(self, server: Dict[str, Any], threshold_minutes: int = 5) -> bool:
        """Check if server token needs proactive refresh.

        Args:
            server: Server dict from database
            threshold_minutes: Refresh if expires within this many minutes

        Returns:
            bool: True if token should be refreshed
        """
        # Skip if no refresh support
        if not server.get("refresh_token_hash"):
            return False

        # Skip if disabled
        if not server.get("enabled"):
            return False

        # Check if token expires soon
        token_expires_at = server.get("token_expires_at")
        if not token_expires_at:
            # No expiration set - skip
            return False

        try:
            expires_at = datetime.fromisoformat(token_expires_at)
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
        except (ValueError, TypeError):
            logger.warning(
                f"Invalid token_expires_at for server {server['name']}: {token_expires_at}"
            )
            return False

        # Check if expires within threshold
        threshold = datetime.now(timezone.utc) + timedelta(minutes=threshold_minutes)
        needs_refresh = expires_at <= threshold

        if needs_refresh:
            time_left = (expires_at - datetime.now(timezone.utc)).total_seconds()
            logger.debug(
                f"Server {server['name']} token expires in {time_left:.0f}s "
                f"(threshold={threshold_minutes*60}s) - refresh needed"
            )

        return needs_refresh


def _oauth_error(response: httpx.Response) -> Optional[str]:
    """The ``error`` code of a refused token request (RFC 6749 5.2), or None."""
    if response.status_code < 400:
        return None
    try:
        body = response.json()
    except ValueError:
        return None
    error = body.get("error") if isinstance(body, dict) else None
    return str(error)[:80] if error else None


# Global singleton instance
_token_manager: Optional[TokenManager] = None


def get_token_manager() -> TokenManager:
    """Get global token manager instance.

    Returns:
        TokenManager: Global instance

    Raises:
        RuntimeError: If not initialized
    """
    if _token_manager is None:
        raise RuntimeError("Token manager not initialized. Call initialize_token_manager() first.")
    return _token_manager


def initialize_token_manager(db_path: str, timeout: int = 30) -> TokenManager:
    """Initialize global token manager.

    Args:
        db_path: Path to SQLite database
        timeout: HTTP request timeout in seconds

    Returns:
        TokenManager: Initialized instance
    """
    global _token_manager
    _token_manager = TokenManager(db_path, timeout)
    logger.info(f"✓ Token manager initialized (timeout={timeout}s)")
    return _token_manager

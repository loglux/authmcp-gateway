"""Admin API: MCP server management."""

import logging
from datetime import datetime
from typing import Any, Dict

import jwt
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse

from authmcp_gateway.admin.routes import api_error_handler, get_config, render_template

logger = logging.getLogger(__name__)

__all__ = [
    "admin_mcp_servers",
    "parse_jwt_expiration",
    "api_list_mcp_servers",
    "api_mcp_servers_token_status",
    "api_create_mcp_server",
    "api_delete_mcp_server",
    "api_update_mcp_server",
    "api_test_mcp_server",
    "api_get_mcp_server_tools",
]


async def admin_mcp_servers(_: Request) -> HTMLResponse:
    """MCP servers management page."""
    from authmcp_gateway.settings_manager import get_settings_manager

    try:
        sm = get_settings_manager()
        default_timeout = sm.get("timeouts", "proxy_timeout", default=30)
    except Exception:
        default_timeout = 30

    return render_template(
        "admin/mcp_servers.html",
        active_page="mcp-servers",
        default_timeout=default_timeout,
    )


def parse_jwt_expiration(token: str) -> dict:
    """Parse JWT token to extract expiration info.

    Args:
        token: JWT token string

    Returns:
        Dict with expires_at, days_left, status or {"status": "unknown"}
    """
    try:
        # Decode without signature verification (we just need exp claim)
        decoded = jwt.decode(token, options={"verify_signature": False})
        exp = decoded.get("exp")

        if exp:
            exp_dt = datetime.fromtimestamp(exp)
            now = datetime.now()
            days_left = (exp_dt - now).days

            # Determine status
            if days_left < 0:
                status = "expired"
            elif days_left < 7:
                status = "warning"
            else:
                status = "ok"

            return {
                "expires_at": exp_dt.isoformat(),
                "expires_at_formatted": exp_dt.strftime("%Y-%m-%d %H:%M"),
                "days_left": days_left,
                "status": status,
                "has_expiration": True,
            }
        else:
            # JWT without exp claim - never expires
            return {"status": "never", "has_expiration": False, "message": "No expiration"}
    except Exception as e:
        logger.debug(f"Failed to parse JWT token: {e}")

    return {"status": "unknown", "has_expiration": False, "message": "Not a JWT token"}


# Stored secrets stay on the server: the page only learns that they exist.
_SECRET_COLUMNS = {
    "auth_token": "has_auth_token",
    "refresh_token_hash": "has_refresh_token",
    "refresh_token_encrypted": None,
    "oauth_client_secret_encrypted": "has_client_secret",
}


def _public_server(server: Dict[str, Any]) -> Dict[str, Any]:
    public = {key: value for key, value in server.items() if key not in _SECRET_COLUMNS}
    for column, flag in _SECRET_COLUMNS.items():
        if flag:
            public[flag] = bool(server.get(column))
    return public


async def api_list_mcp_servers(request: Request) -> JSONResponse:
    """API: List all MCP servers."""
    from authmcp_gateway.mcp.store import list_mcp_servers

    servers = list_mcp_servers(get_config(request).auth.sqlite_path)

    return JSONResponse({"servers": [_public_server(server) for server in servers]})


async def api_mcp_servers_token_status(request: Request) -> JSONResponse:
    """API: Get token expiration status for all MCP servers."""
    from authmcp_gateway.mcp.store import list_mcp_servers

    servers = list_mcp_servers(get_config(request).auth.sqlite_path)

    result = []
    for server in servers:
        token_info = {"status": "none"}  # Default for servers without auth

        # Only check Bearer tokens
        if server.get("auth_type") == "bearer" and server.get("auth_token"):
            token_info = parse_jwt_expiration(server["auth_token"])

        result.append(
            {
                "id": server["id"],
                "name": server["name"],
                "auth_type": server["auth_type"],
                "token_status": token_info,
            }
        )

    return JSONResponse({"servers": result})


# What the form may send for token renewal; stored through set_token_renewal
_RENEWAL_INPUTS = ("refresh_token", "refresh_endpoint", "oauth_client_id", "oauth_client_secret")
# Columns only the gateway itself writes
_INTERNAL_COLUMNS = (
    "refresh_token_hash",
    "refresh_token_encrypted",
    "oauth_client_secret_encrypted",
    "token_expires_at",
    "token_last_refreshed",
)


def _pop_renewal(data: Dict[str, Any]) -> Dict[str, str]:
    """Take the token renewal settings out of a request body.

    A secret left empty means "keep the stored one", so it is left out.

    Raises:
        ValueError: If a value cannot be used.
    """
    renewal = {}
    for key in _RENEWAL_INPUTS:
        if key not in data:
            continue
        value = data.pop(key)
        if value is None:
            continue
        if not isinstance(value, str):
            raise ValueError(f"{key} must be a string")
        value = value.strip()
        if not value and key in ("refresh_token", "oauth_client_secret"):
            continue
        renewal[key] = value

    endpoint = renewal.get("refresh_endpoint", "")
    if endpoint and not (
        endpoint.startswith("/") or endpoint.lower().startswith(("http://", "https://"))
    ):
        raise ValueError("Token endpoint must be a path starting with / or an http(s) URL")
    return renewal


def _store_renewal(db_path: str, server_id: int, renewal: Dict[str, str]) -> None:
    from authmcp_gateway.mcp.store import set_token_renewal

    set_token_renewal(
        db_path,
        server_id,
        refresh_token=renewal.get("refresh_token"),
        refresh_endpoint=renewal.get("refresh_endpoint"),
        client_id=renewal.get("oauth_client_id"),
        client_secret=renewal.get("oauth_client_secret"),
    )


def _renewal_changed(current: Dict[str, Any], renewal: Dict[str, str]) -> bool:
    """True if the settings differ from what is stored (secrets are only sent new)."""
    if "refresh_token" in renewal or "oauth_client_secret" in renewal:
        return True
    endpoint = renewal.get("refresh_endpoint")
    if endpoint is not None and (endpoint or "/oauth/token") != (
        current.get("refresh_endpoint") or "/oauth/token"
    ):
        return True
    client_id = renewal.get("oauth_client_id")
    return client_id is not None and (client_id or None) != current.get("oauth_client_id")


async def _renew_now(server_id: int) -> Dict[str, Any]:
    """Try the new settings at once, so the admin sees whether they work."""
    from authmcp_gateway.mcp.token_manager import get_token_manager

    try:
        ok, error = await get_token_manager().refresh_server_token(server_id, triggered_by="manual")
    except RuntimeError as e:
        ok, error = False, str(e)
    return {"ok": ok, "error": error}


def _requested_server(request: Request):
    """The MCP server whose id is in the address, if there is one."""
    from authmcp_gateway.mcp.store import get_mcp_server

    server_id = int(request.path_params["server_id"])
    return get_mcp_server(get_config(request).auth.sqlite_path, server_id)


@api_error_handler
async def api_create_mcp_server(request: Request) -> JSONResponse:
    """API: Create new MCP server."""
    from authmcp_gateway.mcp.store import create_mcp_server

    _config = get_config(request)
    data = await request.json()

    # Parse timeout: None means "use global default"
    timeout_val = data.get("timeout")
    if timeout_val is not None:
        try:
            timeout_val = int(timeout_val) if timeout_val else None
        except (ValueError, TypeError):
            timeout_val = None

    try:
        renewal = _pop_renewal(data)
    except ValueError as e:
        return JSONResponse({"detail": str(e)}, status_code=400)
    if "refresh_token" in renewal and data.get("auth_type") != "bearer":
        return JSONResponse(
            {"detail": "Token renewal needs the Bearer Token auth type"}, status_code=400
        )

    server_id = create_mcp_server(
        db_path=_config.auth.sqlite_path,
        name=data["name"],
        url=data["url"],
        description=data.get("description"),
        tool_prefix=data.get("tool_prefix"),
        enabled=data.get("enabled", True),
        auth_type=data.get("auth_type", "none"),
        auth_token=data.get("auth_token"),
        routing_strategy=data.get("routing_strategy", "prefix"),
        timeout=timeout_val,
    )

    result: Dict[str, Any] = {"id": server_id, "message": "Server created successfully"}
    if "refresh_token" in renewal:
        _store_renewal(_config.auth.sqlite_path, server_id, renewal)
        result["renewal"] = await _renew_now(server_id)

    # Trigger health check for new server
    from authmcp_gateway.mcp.health import get_health_checker

    try:
        health_checker = get_health_checker()
        from authmcp_gateway.mcp.store import get_mcp_server

        server = get_mcp_server(_config.auth.sqlite_path, server_id)
        if server:
            await health_checker.check_server(server)
    except Exception as e:
        # Health checker might not be initialized yet; log for visibility.
        logger.debug(f"Health check skipped for new server {server_id}: {e}")

    return JSONResponse(result)


@api_error_handler
async def api_delete_mcp_server(request: Request) -> JSONResponse:
    """API: Delete MCP server."""
    from authmcp_gateway.mcp.store import delete_mcp_server

    _config = get_config(request)
    server_id = int(request.path_params["server_id"])

    success = delete_mcp_server(_config.auth.sqlite_path, server_id)

    if success:
        # Invalidate cache
        from authmcp_gateway.mcp.proxy import McpProxy

        proxy = McpProxy(_config.auth.sqlite_path)
        proxy.invalidate_cache(server_id)

        return JSONResponse({"message": "Server deleted successfully"})
    else:
        return JSONResponse({"error": "Server not found"}, status_code=404)


@api_error_handler
async def api_update_mcp_server(request: Request) -> JSONResponse:
    """API: Update MCP server."""
    from authmcp_gateway.mcp.store import (
        clear_token_renewal,
        get_mcp_server,
        update_mcp_server,
    )

    _config = get_config(request)
    server_id = int(request.path_params["server_id"])
    data = await request.json()

    # Sanitize timeout: empty/zero → None (use global default)
    if "timeout" in data:
        try:
            data["timeout"] = int(data["timeout"]) if data["timeout"] else None
        except (ValueError, TypeError):
            data["timeout"] = None

    current = get_mcp_server(_config.auth.sqlite_path, server_id)
    if current is None:
        return JSONResponse({"error": "Server not found"}, status_code=404)

    remove_renewal = bool(data.pop("remove_renewal", False))
    for column in _INTERNAL_COLUMNS:
        data.pop(column, None)
    try:
        renewal = _pop_renewal(data)
    except ValueError as e:
        return JSONResponse({"detail": str(e)}, status_code=400)

    auth_type = data.get("auth_type", current.get("auth_type"))
    if "refresh_token" in renewal and auth_type != "bearer":
        return JSONResponse(
            {"detail": "Token renewal needs the Bearer Token auth type"}, status_code=400
        )
    remove_renewal = remove_renewal or auth_type != "bearer"

    # The expiry belongs to the token it came with, not to one typed in by hand
    if data.get("auth_token"):
        data["token_expires_at"] = None

    # A request may carry only renewal settings; the server is known to exist
    success = not data or update_mcp_server(
        db_path=_config.auth.sqlite_path, server_id=server_id, **data
    )

    renewed = None
    if success and remove_renewal:
        if current.get("refresh_token_hash") or current.get("oauth_client_id"):
            clear_token_renewal(_config.auth.sqlite_path, server_id)
    elif success and renewal:
        changed = _renewal_changed(current, renewal)
        _store_renewal(_config.auth.sqlite_path, server_id, renewal)
        if changed and (current.get("refresh_token_hash") or "refresh_token" in renewal):
            renewed = await _renew_now(server_id)

    if success:
        # Invalidate cache
        from authmcp_gateway.mcp.proxy import McpProxy

        proxy = McpProxy(_config.auth.sqlite_path)
        proxy.invalidate_cache(server_id)

        # Trigger health check for updated server
        from authmcp_gateway.mcp.health import get_health_checker

        try:
            health_checker = get_health_checker()
            server = get_mcp_server(_config.auth.sqlite_path, server_id)
            if server:
                await health_checker.check_server(server)
        except Exception as e:
            # Health checker might not be initialized yet; log for visibility.
            logger.debug(f"Health check skipped for updated server {server_id}: {e}")

        response: Dict[str, Any] = {"message": "Server updated successfully"}
        if renewed is not None:
            response["renewal"] = renewed
        return JSONResponse(response)
    else:
        return JSONResponse({"error": "Server not found"}, status_code=404)


@api_error_handler
async def api_test_mcp_server(request: Request) -> JSONResponse:
    """API: Test MCP server connection."""
    from authmcp_gateway.mcp.health import HealthChecker

    _config = get_config(request)
    server = _requested_server(request)
    if not server:
        return JSONResponse({"error": "Server not found"}, status_code=404)

    # Perform health check
    health_checker = HealthChecker(_config.auth.sqlite_path)
    result = await health_checker.check_server(server)

    # Convert datetime to ISO string for JSON serialization
    if "checked_at" in result and result["checked_at"]:
        result["checked_at"] = result["checked_at"].isoformat()

    return JSONResponse(result)


@api_error_handler
async def api_get_mcp_server_tools(request: Request) -> JSONResponse:
    """API: Get tools from MCP server."""
    from authmcp_gateway.mcp.proxy import McpProxy

    _config = get_config(request)
    server = _requested_server(request)
    if not server:
        return JSONResponse({"error": "Server not found"}, status_code=404)

    # Fetch tools from server
    proxy = McpProxy(_config.auth.sqlite_path)
    tools = await proxy._fetch_tools_from_server(server)

    # Extract tool names
    tool_names = [tool.get("name") for tool in tools if "name" in tool]

    return JSONResponse(tool_names)

"""Admin: User portal pages (login, account, token management)."""

import logging
import sqlite3
from typing import Any, Dict, Optional, Tuple

import jwt
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from authmcp_gateway.admin.routes import get_config, render_template
from authmcp_gateway.auth.jwt_handler import decode_token_unsafe, verify_token
from authmcp_gateway.auth.user_store import get_active_user, is_token_blacklisted
from authmcp_gateway.rate_limiter import get_rate_limiter
from authmcp_gateway.utils import get_request_ip

logger = logging.getLogger(__name__)

__all__ = [
    "user_portal",
    "user_login_page",
    "user_login_api",
    "user_logout",
    "user_account_token",
    "user_account_rotate_token",
    "user_account_info",
]


def _is_https_request(request: Request) -> bool:
    """Return True when request is served via HTTPS (directly or behind proxy)."""
    host = (request.url.hostname or "").lower()
    if host in {"localhost", "127.0.0.1", "::1"}:
        return False
    return request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"


def _verify_user_token_or_401(
    token: str, _config
) -> Tuple[Optional[Dict[str, Any]], Optional[JSONResponse]]:
    """Verify a user-portal access token from the cookie.

    Centralises the JWT verify + JTI blacklist + admin-rejection sequence
    used by every authenticated user-portal endpoint.

    Returns:
        ``(payload, None)`` on success, where ``payload`` is the decoded
        JWT claims dict.

        ``(None, JSONResponse)`` on failure — the response is the 401/403
        the caller must return immediately:

        * 401 ``Token revoked`` if the JTI is blacklisted.
        * 403 ``Admin accounts must use the admin panel.`` if the token
          belongs to an admin (user portal is for non-admins only).
        * 401 ``Invalid or expired token`` for any
          ``jwt.PyJWTError`` / ``sqlite3.Error``.
    """
    try:
        payload = verify_token(token, "access", _config.jwt)
        jti = decode_token_unsafe(token).get("jti")
        if jti and is_token_blacklisted(_config.auth.sqlite_path, jti):
            return None, JSONResponse({"detail": "Token revoked"}, status_code=401)
        if not get_active_user(_config.auth.sqlite_path, int(payload["sub"])):
            return None, JSONResponse({"detail": "Account is disabled"}, status_code=401)
        if payload.get("is_superuser"):
            return None, JSONResponse(
                {"detail": "Admin accounts must use the admin panel."}, status_code=403
            )
        return payload, None
    except (jwt.PyJWTError, sqlite3.Error, KeyError, ValueError, TypeError):
        return None, JSONResponse({"detail": "Invalid or expired token"}, status_code=401)


async def user_portal(request: Request) -> Response:
    """User portal page for obtaining access token (non-admin).

    Returns an :class:`HTMLResponse` for authenticated non-admins or a
    :class:`RedirectResponse` to ``/login`` / ``/admin`` for unauthenticated
    or admin users — hence the broader :class:`Response` return type.
    """
    from authmcp_gateway.auth.user_store import get_user_by_id

    _config = get_config(request)
    token = request.cookies.get("user_token")
    if not token:
        return RedirectResponse(url="/login", status_code=302)

    try:
        payload = verify_token(token, "access", _config.jwt)
        if payload.get("is_superuser"):
            return RedirectResponse(url="/admin", status_code=302)
        if not get_active_user(_config.auth.sqlite_path, int(payload["sub"])):
            return RedirectResponse(url="/login", status_code=302)
    except (jwt.PyJWTError, sqlite3.Error, KeyError, ValueError, TypeError):
        return RedirectResponse(url="/login", status_code=302)

    username = payload.get("username")
    if not username and payload.get("sub"):
        try:
            user = get_user_by_id(_config.auth.sqlite_path, int(payload["sub"]))
            if user:
                username = user.get("username")
        except (sqlite3.Error, ValueError, TypeError):
            # ValueError/TypeError on int(payload["sub"]) for malformed sub;
            # sqlite3.Error from the DB lookup. Either is non-fatal — page
            # still renders without a friendly username.
            username = None

    return render_template("user_portal.html", username=username)


async def user_login_page(request: Request) -> HTMLResponse:
    """User login page (non-admin)."""
    return render_template("user_login.html")


async def user_login_api(request: Request) -> JSONResponse:
    """Login for non-admin users and set user_token cookie."""
    from authmcp_gateway.auth.password import verify_password_with_rehash
    from authmcp_gateway.auth.token_service import get_or_create_user_token
    from authmcp_gateway.auth.user_store import (
        get_user_by_username,
        log_auth_event,
        try_upgrade_password_hash,
        update_last_login,
    )

    _config = get_config(request)
    body = await request.json()
    username = body.get("username")
    password = body.get("password")

    if not username or not password:
        return JSONResponse({"detail": "Username and password required"}, status_code=400)

    if _config.rate_limit.enabled:
        client_ip = get_request_ip(request) or "unknown"
        allowed, retry_after = get_rate_limiter().check_limit(
            identifier=f"user_login:{client_ip}",
            limit=_config.rate_limit.login_limit,
            window=_config.rate_limit.login_window,
            ip_address=client_ip,
        )
        if not allowed:
            return JSONResponse(
                {"detail": "Too many login attempts. Please try again later."},
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )

    user = get_user_by_username(_config.auth.sqlite_path, username)
    password_ok = False
    upgraded_hash = None
    if user:
        password_ok, upgraded_hash = verify_password_with_rehash(password, user["password_hash"])
    if not user or not password_ok or not user["is_active"]:
        log_auth_event(
            db_path=_config.auth.sqlite_path,
            event_type="login",
            username=username,
            ip_address=get_request_ip(request),
            user_agent=request.headers.get("user-agent"),
            success=False,
            details="Invalid credentials",
        )
        return JSONResponse({"detail": "Invalid username or password"}, status_code=401)
    try_upgrade_password_hash(_config.auth.sqlite_path, user["id"], upgraded_hash, username)

    if user.get("is_superuser"):
        return JSONResponse({"detail": "Admin accounts must use the admin panel."}, status_code=403)

    update_last_login(_config.auth.sqlite_path, user["id"])

    access_token, _ = get_or_create_user_token(
        _config.auth.sqlite_path,
        user["id"],
        user["username"],
        False,
        _config.jwt,
        _config.jwt.access_token_expire_minutes,
        current_token=request.cookies.get("user_token"),
    )

    response = JSONResponse({"success": True})
    is_https = _is_https_request(request)
    response.set_cookie(
        "user_token",
        access_token,
        httponly=True,
        samesite="lax",
        secure=is_https,
        max_age=_config.jwt.access_token_expire_minutes * 60,
    )
    return response


async def user_logout(request: Request) -> Response:
    """Clear user session cookie."""
    response = RedirectResponse(url="/login", status_code=302)
    response.delete_cookie("user_token")
    return response


async def user_account_token(request: Request) -> JSONResponse:
    """Return access token for authenticated non-admin user."""
    from authmcp_gateway.auth.token_service import get_or_create_user_token
    from authmcp_gateway.auth.user_store import get_user_by_id

    _config = get_config(request)
    token = request.cookies.get("user_token")
    if not token:
        return JSONResponse({"detail": "Not authenticated"}, status_code=401)

    payload, error = _verify_user_token_or_401(token, _config)
    if error:
        return error
    assert payload is not None  # _verify_user_token_or_401 invariant

    sub = payload.get("sub")
    if not sub:
        return JSONResponse({"detail": "Invalid token: missing sub"}, status_code=401)
    user_id = int(sub)
    username = payload.get("username") or ""
    if not username:
        user = get_user_by_id(_config.auth.sqlite_path, user_id)
        username = user["username"] if user else ""

    access_token, _ = get_or_create_user_token(
        _config.auth.sqlite_path,
        user_id,
        username,
        False,
        _config.jwt,
        _config.jwt.access_token_expire_minutes,
        current_token=token,
    )

    response = JSONResponse({"access_token": access_token})
    is_https = _is_https_request(request)
    response.set_cookie(
        "user_token",
        access_token,
        httponly=True,
        samesite="lax",
        secure=is_https,
        max_age=_config.jwt.access_token_expire_minutes * 60,
    )
    return response


async def user_account_rotate_token(request: Request) -> JSONResponse:
    """Rotate access token for authenticated non-admin user."""
    from authmcp_gateway.auth.token_service import rotate_user_token

    _config = get_config(request)
    token = request.cookies.get("user_token")
    if not token:
        return JSONResponse({"detail": "Not authenticated"}, status_code=401)

    payload, error = _verify_user_token_or_401(token, _config)
    if error:
        return error
    assert payload is not None  # _verify_user_token_or_401 invariant

    sub = payload.get("sub")
    if not sub:
        return JSONResponse({"detail": "Invalid token: missing sub"}, status_code=401)
    user_id = int(sub)
    username = payload.get("username") or ""
    new_token, _ = rotate_user_token(
        _config.auth.sqlite_path,
        user_id,
        username,
        False,
        _config.jwt,
        _config.jwt.access_token_expire_minutes,
        current_token=token,
    )

    response = JSONResponse({"access_token": new_token})
    is_https = _is_https_request(request)
    response.set_cookie(
        "user_token",
        new_token,
        httponly=True,
        samesite="lax",
        secure=is_https,
        max_age=_config.jwt.access_token_expire_minutes * 60,
    )
    return response


async def user_account_info(request: Request) -> JSONResponse:
    """Return user info, token expiry, and accessible MCP servers."""
    from datetime import datetime, timezone

    from authmcp_gateway.auth.token_service import get_or_create_user_token
    from authmcp_gateway.auth.user_store import get_user_by_id
    from authmcp_gateway.mcp.store import list_mcp_servers

    _config = get_config(request)
    token = request.cookies.get("user_token")
    if not token:
        return JSONResponse({"detail": "Not authenticated"}, status_code=401)

    payload, error = _verify_user_token_or_401(token, _config)
    if error:
        return error
    assert payload is not None  # _verify_user_token_or_401 invariant

    sub = payload.get("sub")
    if not sub:
        return JSONResponse({"detail": "Invalid token: missing sub"}, status_code=401)
    user_id = int(sub)
    username = payload.get("username") or ""
    if not username:
        user = get_user_by_id(_config.auth.sqlite_path, user_id)
        username = user["username"] if user else ""

    access_token, exp_dt = get_or_create_user_token(
        _config.auth.sqlite_path,
        user_id,
        username,
        False,
        _config.jwt,
        _config.jwt.access_token_expire_minutes,
        current_token=token,
    )

    expires_at = None
    expires_in_seconds = None
    if exp_dt:
        try:
            expires_at = exp_dt.isoformat()
            expires_in_seconds = int((exp_dt - datetime.now(timezone.utc)).total_seconds())
        except (TypeError, ValueError, AttributeError):
            # Defensive: malformed exp_dt (naive datetime, wrong type) is
            # presented without an expires_in field rather than failing
            # the whole token-info response.
            pass

    servers = list_mcp_servers(_config.auth.sqlite_path, enabled_only=True, user_id=user_id)
    public_base = (_config.mcp_public_url or "").rstrip("/")
    server_list = []
    from authmcp_gateway.mcp.proxy import normalize_server_name

    for s in servers:
        server_slug = normalize_server_name(s["name"])
        server_list.append(
            {
                "id": s["id"],
                "name": s["name"],
                "endpoint": (
                    f"{public_base}/mcp/{server_slug}" if public_base else f"/mcp/{server_slug}"
                ),
            }
        )

    response = JSONResponse(
        {
            "username": username,
            "expires_at": expires_at,
            "expires_in_seconds": expires_in_seconds,
            "servers": server_list,
            "gateway_endpoint": f"{public_base}/mcp" if public_base else "/mcp",
        }
    )
    is_https = _is_https_request(request)
    response.set_cookie(
        "user_token",
        access_token,
        httponly=True,
        samesite="lax",
        secure=is_https,
        max_age=_config.jwt.access_token_expire_minutes * 60,
    )
    return response

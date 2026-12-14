"""Admin API: who is signed in, and ending a sign-in."""

from typing import Any, Dict
from urllib.parse import urlparse

from starlette.requests import Request
from starlette.responses import JSONResponse

from authmcp_gateway.admin.routes import api_error_handler, get_config
from authmcp_gateway.auth import refresh_tokens
from authmcp_gateway.auth.client_store import get_oauth_client_by_client_id
from authmcp_gateway.auth.user_store import log_auth_event
from authmcp_gateway.utils import get_request_ip


def _client_name(db_path: str, client_id: Any) -> str:
    """A registered client's name, or the host a URL client identifies with."""
    if not client_id:
        return "Gateway sign-in"
    registered = get_oauth_client_by_client_id(db_path, client_id)
    if registered and registered.get("client_name"):
        return str(registered["client_name"])
    return urlparse(client_id).hostname or str(client_id)


@api_error_handler
async def api_list_sessions(request: Request) -> JSONResponse:
    """API: Sign-ins that are still valid."""
    config = get_config(request)
    db_path = config.auth.sqlite_path
    public = config.mcp_public_url.rstrip("/")

    sessions = refresh_tokens.list_sessions(db_path)
    for session in sessions:
        session["client_name"] = _client_name(db_path, session["client_id"])
        audience = session.pop("audience") or public
        session["address"] = audience[len(public) :] if audience.startswith(public) else audience
    return JSONResponse({"sessions": sessions})


@api_error_handler
async def api_end_session(request: Request) -> JSONResponse:
    """API: End one sign-in."""
    db_path = get_config(request).auth.sqlite_path
    session_id = request.path_params["session_id"]

    ended: Dict[str, Any] = next(
        (s for s in refresh_tokens.list_sessions(db_path) if s["id"] == session_id), {}
    )
    if not refresh_tokens.end_session(db_path, session_id):
        return JSONResponse({"error": "Sign-in not found"}, status_code=404)

    log_auth_event(
        db_path,
        "sign_in_revoked",
        user_id=ended.get("user_id"),
        username=ended.get("username"),
        ip_address=get_request_ip(request),
        user_agent=request.headers.get("user-agent"),
        success=True,
        details=f"Revoked by admin. client_id={ended.get('client_id') or ''}",
    )
    return JSONResponse({"message": "Sign-in revoked"})

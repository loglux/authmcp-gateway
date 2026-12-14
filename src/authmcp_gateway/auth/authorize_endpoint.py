"""OAuth Authorization endpoint."""

import html
import logging
import sqlite3
from urllib.parse import urlencode, urlparse

from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse, Response

from authmcp_gateway.utils import get_request_ip, validate_scopes

from ..rate_limiter import get_rate_limiter
from .cimd import CIMDError, fetch_client_metadata, is_redirect_uri_in_metadata
from .client_store import (
    get_oauth_client_by_client_id,
    is_redirect_uri_allowed,
    update_oauth_client_last_seen,
)
from .oauth_code_flow import generate_authorization_code
from .password import verify_password_with_rehash
from .redirect_uri import is_loopback_http, redirect_uri_problem
from .resource_indicator import resolve_resource_audience
from .user_store import get_user_by_username, try_upgrade_password_hash

logger = logging.getLogger(__name__)


async def authorize_page(request: Request) -> Response:
    """Authorization endpoint - shows login form or generates code.

    Handles both GET (show form) and POST (process login).

    Query params:
        response_type: must be "code"
        client_id: OAuth client ID
        redirect_uri: Where to redirect after auth
        code_challenge: PKCE challenge
        code_challenge_method: PKCE method (S256 or plain)
        state: OAuth state parameter
        scope: OAuth scope
        resource: Resource server URL
    """
    # Extract OAuth parameters
    response_type = request.query_params.get("response_type")
    client_id = request.query_params.get("client_id")
    redirect_uri = request.query_params.get("redirect_uri")
    code_challenge = request.query_params.get("code_challenge")
    code_challenge_method = request.query_params.get("code_challenge_method", "S256")
    state = request.query_params.get("state", "")
    scope = request.query_params.get("scope", "openid profile email")
    resource = request.query_params.get("resource", "")

    # Validate required parameters
    if not client_id or not redirect_uri:
        return HTMLResponse(
            "<h1>Error</h1><p>Missing client_id or redirect_uri.</p>", status_code=400
        )

    # Validate redirect_uri (basic check)
    try:
        parsed = urlparse(redirect_uri)
        if not parsed.scheme or not parsed.netloc:
            raise ValueError("Invalid redirect_uri")
    except ValueError:
        return HTMLResponse("<h1>Error</h1><p>Invalid redirect_uri format.</p>", status_code=400)

    config = request.app.state.config

    # Validate client_id:
    # 1. Known DCR client → strict redirect_uri check against registered URIs.
    # 2. URL-based client_id → fetch the Client ID Metadata Document (CIMD)
    #    per the MCP authorization spec / draft-ietf-oauth-client-id-metadata-document-00,
    #    then exact-match redirect_uri against metadata.redirect_uris.
    # 3. Unknown non-URL client → reject.
    try:
        # Check DCR-registered clients first
        registered_client = get_oauth_client_by_client_id(config.auth.sqlite_path, client_id)
        if registered_client:
            if not is_redirect_uri_allowed(registered_client, redirect_uri):
                return HTMLResponse(
                    "<h1>Error</h1><p>redirect_uri not registered for this client.</p>",
                    status_code=400,
                )
            legacy_problem = redirect_uri_problem(redirect_uri)
            if legacy_problem:
                logger.warning(
                    f"DCR client {client_id} uses a redirect_uri that violates the current "
                    f"policy (registered before it was enforced): {legacy_problem}"
                )
            logger.info(f"DCR client accepted: {client_id}")
        else:
            parsed_client_id = urlparse(client_id)
            is_url_client = parsed_client_id.scheme == "https" and bool(parsed_client_id.netloc)

            if is_url_client:
                try:
                    metadata = fetch_client_metadata(client_id)
                except CIMDError as cimd_err:
                    logger.warning(f"CIMD validation failed for {client_id}: {cimd_err}")
                    return HTMLResponse(
                        "<h1>Error</h1><p>Invalid Client ID Metadata Document: "
                        f"{html.escape(str(cimd_err))}</p>",
                        status_code=400,
                    )
                if not is_redirect_uri_in_metadata(metadata, redirect_uri):
                    logger.warning(
                        f"redirect_uri not registered in CIMD for {client_id}: " f"{redirect_uri}"
                    )
                    return HTMLResponse(
                        "<h1>Error</h1><p>redirect_uri is not registered in the "
                        "client metadata document.</p>",
                        status_code=400,
                    )
                cimd_problem = redirect_uri_problem(redirect_uri)
                if cimd_problem:
                    logger.warning(f"CIMD redirect_uri rejected for {client_id}: {cimd_problem}")
                    return HTMLResponse(
                        f"<h1>Error</h1><p>{html.escape(cimd_problem)}</p>",
                        status_code=400,
                    )
                logger.info(f"CIMD client accepted: {client_id}")
            else:
                logger.warning(f"Unknown non-URL client_id rejected: {client_id}")
                return HTMLResponse(
                    "<h1>Error</h1><p>Unknown client_id. Use DCR to register or provide a URL-based client_id.</p>",
                    status_code=400,
                )
    except sqlite3.Error as e:
        # DCR lookup is the only DB hit here; CIMD failures are caught inside
        # the URL-client branch above and produce a focused 400 already.
        logger.error(f"Client validation failed: {e}")
        return HTMLResponse("<h1>Error</h1><p>Client validation failed.</p>", status_code=400)

    # Client and redirect_uri are good, so what is wrong with the rest of the
    # request is told to the client (OAuth 2.1 4.1.2.1).
    def refuse(error: str, description: str) -> RedirectResponse:
        params = {"error": error, "error_description": description}
        if state:
            params["state"] = state
        params["iss"] = config.mcp_public_url
        return RedirectResponse(url=_with_query(redirect_uri, params), status_code=302)

    if response_type != "code":
        return refuse("unsupported_response_type", "response_type must be 'code'")
    # PKCE is mandatory per OAuth 2.1 §4.1.1 and the MCP authorization spec.
    if not code_challenge:
        return refuse("invalid_request", "code_challenge is required (PKCE)")
    # RFC 7636 §4.2: 'plain' is for clients that cannot do S256; we require S256.
    if code_challenge_method != "S256":
        return refuse("invalid_request", "code_challenge_method must be S256")
    # Scopes outside the allowlist, so a client cannot ask for arbitrary ones.
    scopes_ok, unknown_scopes = validate_scopes(scope, config.auth.allowed_scopes)
    if not scopes_ok:
        return refuse("invalid_scope", "Unsupported scope(s): " + " ".join(sorted(unknown_scopes)))

    # GET request: show login form
    if request.method == "GET":
        return _show_login_form(
            client_id, redirect_uri, code_challenge, code_challenge_method, state, scope, resource
        )

    # POST request: process login
    elif request.method == "POST":
        response = await _process_login(
            request,
            client_id,
            redirect_uri,
            code_challenge,
            code_challenge_method,
            state,
            scope,
            resource,
        )
        try:
            config = request.app.state.config
            update_oauth_client_last_seen(
                config.auth.sqlite_path,
                client_id,
                get_request_ip(request),
                request.headers.get("user-agent"),
            )
        except sqlite3.Error as e:
            logger.debug(f"Failed to update client last_seen: {e}")
        return response

    return HTMLResponse("Method not allowed", status_code=405)


def _with_query(redirect_uri: str, params: dict) -> str:
    """Append ``params``; a query already in the URI is retained (OAuth 2.1)."""
    separator = "&" if urlparse(redirect_uri).query else "?"
    return f"{redirect_uri}{separator}{urlencode(params)}"


def _show_login_form(
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    code_challenge_method: str,
    state: str,
    scope: str,
    resource: str,
) -> HTMLResponse:
    """Show HTML login form."""
    # Parse client_id to show friendly name (escaped to prevent XSS)
    client_name = html.escape(urlparse(client_id).netloc or client_id)
    scope = html.escape(scope)
    # The user must see where the sign-in leads: the client names itself.
    target = urlparse(redirect_uri)
    destination = html.escape(f"{target.scheme}://{target.netloc.rpartition('@')[2]}")
    local_note = (
        "<br><span>This address is on your own computer: continue only if "
        "you started this sign-in yourself.</span>"
        if is_loopback_http(redirect_uri)
        else ""
    )

    page_html = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>RAG MCP Gateway - Login</title>
        <style>
            * {{ margin: 0; padding: 0; box-sizing: border-box; }}
            body {{
                font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                display: flex;
                justify-content: center;
                align-items: center;
                min-height: 100vh;
                padding: 20px;
            }}
            .container {{
                background: white;
                border-radius: 16px;
                box-shadow: 0 20px 60px rgba(0,0,0,0.3);
                max-width: 420px;
                width: 100%;
                padding: 40px;
            }}
            h1 {{
                color: #333;
                margin-bottom: 8px;
                font-size: 28px;
            }}
            .subtitle {{
                color: #666;
                margin-bottom: 32px;
                font-size: 14px;
            }}
            .app-info {{
                background: #f8f9fa;
                padding: 16px;
                border-radius: 8px;
                margin-bottom: 24px;
                border-left: 4px solid #667eea;
            }}
            .app-info strong {{
                color: #667eea;
                display: block;
                margin-bottom: 4px;
            }}
            .app-info span {{
                color: #666;
                font-size: 14px;
            }}
            .form-group {{
                margin-bottom: 20px;
            }}
            label {{
                display: block;
                margin-bottom: 8px;
                color: #333;
                font-weight: 500;
                font-size: 14px;
            }}
            input[type="text"],
            input[type="password"] {{
                width: 100%;
                padding: 12px 16px;
                border: 2px solid #e0e0e0;
                border-radius: 8px;
                font-size: 15px;
                transition: all 0.3s;
            }}
            input[type="text"]:focus,
            input[type="password"]:focus {{
                outline: none;
                border-color: #667eea;
                box-shadow: 0 0 0 3px rgba(102, 126, 234, 0.1);
            }}
            button {{
                width: 100%;
                padding: 14px;
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                color: white;
                border: none;
                border-radius: 8px;
                font-size: 16px;
                font-weight: 600;
                cursor: pointer;
                transition: transform 0.2s, box-shadow 0.2s;
            }}
            button:hover {{
                transform: translateY(-2px);
                box-shadow: 0 8px 20px rgba(102, 126, 234, 0.4);
            }}
            button:active {{
                transform: translateY(0);
            }}
            .error {{
                background: #fee;
                border: 1px solid #fcc;
                color: #c33;
                padding: 12px;
                border-radius: 8px;
                margin-bottom: 20px;
                font-size: 14px;
            }}
            .scope {{
                font-size: 12px;
                color: #888;
                margin-top: 16px;
                text-align: center;
            }}
        </style>
    </head>
    <body>
        <div class="container">
            <h1>🔐 Authorization Required</h1>
            <p class="subtitle">Sign in to continue to {client_name}</p>

            <div class="app-info">
                <strong>{client_name}</strong>
                <span>is requesting access to your account</span>
                <br><span>After signing in you will be sent to <b>{destination}</b></span>{local_note}
            </div>

            <form method="POST" action="/authorize?{urlencode({
                'response_type': 'code',
                'client_id': client_id,
                'redirect_uri': redirect_uri,
                'code_challenge': code_challenge,
                'code_challenge_method': code_challenge_method,
                'state': state,
                'scope': scope,
                **({'resource': resource} if resource else {})
            })}">
                <div class="form-group">
                    <label for="username">Username</label>
                    <input type="text" id="username" name="username" required autofocus>
                </div>

                <div class="form-group">
                    <label for="password">Password</label>
                    <input type="password" id="password" name="password" required>
                </div>

                <button type="submit">Continue</button>
            </form>

            <p class="scope">
                Requested permissions: {scope}
            </p>
        </div>
    </body>
    </html>
    """
    return HTMLResponse(page_html)


async def _process_login(
    request: Request,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    code_challenge_method: str,
    state: str,
    scope: str,
    resource: str = "",
) -> Response:
    """Process login and generate authorization code."""
    config = request.app.state.config
    db_path = config.auth.sqlite_path

    # Rate limiting check
    try:
        if config.rate_limit.enabled:
            limiter = get_rate_limiter()
            client_ip = get_request_ip(request) or "unknown"
            identifier = f"authorize:{client_ip}"

            allowed, retry_after = limiter.check_limit(
                identifier=identifier,
                limit=config.rate_limit.login_limit,
                window=config.rate_limit.login_window,
                ip_address=client_ip,
            )

            if not allowed:
                logger.warning(f"Rate limit exceeded for /authorize from {client_ip}")
                return HTMLResponse(
                    "<h1>Too Many Requests</h1>"
                    "<p>Too many login attempts. Please try again later.</p>",
                    status_code=429,
                    headers={"Retry-After": str(retry_after)},
                )
    except (AttributeError, KeyError) as e:
        # Defensive: malformed AppConfig.rate_limit shape would surface as
        # AttributeError/KeyError. Don't block /authorize on that — the
        # global middleware enforces other limits.
        logger.debug(f"Rate limit check failed for /authorize: {e}")

    # Parse form data
    form = await request.form()
    username = form.get("username")
    password = form.get("password")

    if (
        not isinstance(username, str)
        or not isinstance(password, str)
        or not username
        or not password
    ):
        return _show_login_form_with_error(
            "Username and password are required",
            client_id,
            redirect_uri,
            code_challenge,
            code_challenge_method,
            state,
            scope,
            resource,
        )

    # Verify credentials
    user = get_user_by_username(db_path, username)
    password_ok = False
    upgraded_hash = None
    if user:
        password_ok, upgraded_hash = verify_password_with_rehash(password, user["password_hash"])
    if not user or not password_ok:
        logger.warning(f"Failed login attempt for user: {username}")
        from .user_store import log_auth_event

        log_auth_event(
            db_path=db_path,
            event_type="mcp_oauth_error",
            username=username,
            ip_address=get_request_ip(request),
            user_agent=request.headers.get("user-agent"),
            success=False,
            details=f"Authorization failed (invalid credentials). client_id={client_id} redirect_uri={redirect_uri}",
        )
        return _show_login_form_with_error(
            "Invalid username or password",
            client_id,
            redirect_uri,
            code_challenge,
            code_challenge_method,
            state,
            scope,
            resource,
        )
    try_upgrade_password_hash(db_path, user["id"], upgraded_hash, username)

    # Check if user is active
    if not user["is_active"]:
        from .user_store import log_auth_event

        log_auth_event(
            db_path=db_path,
            event_type="mcp_oauth_error",
            user_id=user["id"],
            username=user["username"],
            ip_address=get_request_ip(request),
            user_agent=request.headers.get("user-agent"),
            success=False,
            details=f"Authorization failed (inactive user). client_id={client_id} redirect_uri={redirect_uri}",
        )
        return _show_login_form_with_error(
            "Account is disabled",
            client_id,
            redirect_uri,
            code_challenge,
            code_challenge_method,
            state,
            scope,
            resource,
        )

    audience = resolve_resource_audience(resource, config.mcp_public_url)
    if resource and not audience:
        logger.warning(
            "Ignoring resource=%r from client %s: it does not name this server", resource, client_id
        )

    # Generate authorization code
    try:
        code = generate_authorization_code(
            db_path=db_path,
            user_id=user["id"],
            client_id=client_id,
            redirect_uri=redirect_uri,
            code_challenge=code_challenge,
            code_challenge_method=code_challenge_method,
            scope=scope,
            expires_in_seconds=600,  # 10 minutes
            resource=audience,
        )

        logger.info(f"Authorization successful for user {username} (id={user['id']})")
        from .user_store import log_auth_event

        log_auth_event(
            db_path=db_path,
            event_type="mcp_oauth_authorize",
            user_id=user["id"],
            username=user["username"],
            ip_address=get_request_ip(request),
            user_agent=request.headers.get("user-agent"),
            success=True,
            details=f"Authorization code issued. client_id={client_id} redirect_uri={redirect_uri} scope={scope}",
        )

        # Redirect back to client with code and state
        params = {"code": code}
        if state:
            params["state"] = state
        # RFC 9207: name the issuer so clients can detect authorization-server mix-up.
        params["iss"] = config.mcp_public_url

        return RedirectResponse(url=_with_query(redirect_uri, params), status_code=302)

    except (sqlite3.Error, OSError) as e:
        # generate_authorization_code writes to SQLite; log_auth_event also
        # touches the rotating file logger (OSError on disk full / readonly).
        logger.exception(f"Error generating authorization code: {e}")
        from .user_store import log_auth_event

        log_auth_event(
            db_path=db_path,
            event_type="mcp_oauth_error",
            username=username,
            ip_address=get_request_ip(request),
            user_agent=request.headers.get("user-agent"),
            success=False,
            details=f"Authorization error. client_id={client_id} redirect_uri={redirect_uri}",
        )
        return _show_login_form_with_error(
            "Internal server error. Please try again.",
            client_id,
            redirect_uri,
            code_challenge,
            code_challenge_method,
            state,
            scope,
            resource,
        )


def _show_login_form_with_error(
    error: str,
    client_id: str,
    redirect_uri: str,
    code_challenge: str,
    code_challenge_method: str,
    state: str,
    scope: str,
    resource: str = "",
) -> HTMLResponse:
    """Show login form with error message."""
    form_html = _show_login_form(
        client_id, redirect_uri, code_challenge, code_challenge_method, state, scope, resource
    )

    # Inject error message (escaped to prevent XSS)
    error_html = f'<div class="error">{html.escape(error)}</div>'
    body = form_html.body
    body_bytes = bytes(body) if isinstance(body, memoryview) else body
    html_with_error = body_bytes.decode("utf-8").replace(
        '<form method="POST"', f'{error_html}<form method="POST"'
    )

    return HTMLResponse(html_with_error, status_code=400)

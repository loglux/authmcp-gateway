"""Authentication API endpoints."""

import base64
import binascii
import json
import logging
import sqlite3
from dataclasses import replace
from datetime import datetime, timezone
from typing import Optional, Tuple

import jwt
from starlette.requests import Request
from starlette.responses import JSONResponse

from authmcp_gateway.config import AppConfig
from authmcp_gateway.rate_limiter import get_rate_limiter
from authmcp_gateway.settings_manager import get_settings_manager

from . import refresh_tokens
from .client_store import (
    get_oauth_client_by_client_id,
    is_redirect_uri_allowed,
    update_oauth_client_last_seen,
    update_oauth_client_token_meta,
    verify_client_secret,
)
from .jwt_handler import (
    create_access_token,
    create_id_token,
    create_refresh_token,
    decode_token_unsafe,
    get_token_jti,
    verify_token,
)
from .models import (
    ErrorResponse,
    LogoutRequest,
    RefreshTokenRequest,
    TokenResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
)
from .password import (
    hash_password,
    validate_password_strength,
    verify_password_with_rehash,
)
from .user_store import (
    blacklist_token,
    create_user,
    get_user_by_id,
    get_user_by_username,
    hash_token,
    is_token_blacklisted,
    log_auth_event,
    try_upgrade_password_hash,
    update_last_login,
    upsert_user_access_token,
    verify_refresh_token,
)

logger = logging.getLogger(__name__)


def _get_token_ttl(config) -> Tuple[int, int]:
    """Get token TTL values from settings manager.

    Returns:
        Tuple[int, int]: (access_token_expire_minutes, refresh_token_expire_days)
    """
    try:
        settings = get_settings_manager()
    except RuntimeError as exc:
        # SettingsManager hasn't been initialised yet — typical during tests
        # or very early startup. Fall back to baked-in AppConfig values.
        logger.debug("Settings manager unavailable, using AppConfig TTLs: %s", exc)
        return config.jwt.access_token_expire_minutes, config.jwt.refresh_token_expire_days
    access_ttl = settings.get("jwt", "access_token_expire_minutes", default=1440)
    refresh_ttl = settings.get("jwt", "refresh_token_expire_days", default=7)
    return access_ttl, refresh_ttl


def _get_password_policy(config: AppConfig):
    """Get effective password policy from settings manager if available."""
    try:
        settings = get_settings_manager()
    except RuntimeError as exc:
        logger.debug("Settings manager unavailable, using AppConfig password policy: %s", exc)
        return config.auth
    policy = settings.get("password_policy", default={}) or {}
    return replace(
        config.auth,
        password_min_length=policy.get("min_length", config.auth.password_min_length),
        password_require_uppercase=policy.get(
            "require_uppercase", config.auth.password_require_uppercase
        ),
        password_require_lowercase=policy.get(
            "require_lowercase", config.auth.password_require_lowercase
        ),
        password_require_digit=policy.get("require_digit", config.auth.password_require_digit),
        password_require_special=policy.get(
            "require_special", config.auth.password_require_special
        ),
    )


def _get_client_ip(request: Request) -> Optional[str]:
    """Extract client IP from request.

    Args:
        request: Starlette request

    Returns:
        Optional[str]: Client IP address or None
    """
    from authmcp_gateway.utils import get_request_ip

    return get_request_ip(request)


def _parse_basic_auth(request: Request) -> Tuple[Optional[str], Optional[str]]:
    auth = request.headers.get("authorization") or request.headers.get("Authorization")
    if not auth:
        return None, None
    parts = auth.split()
    if len(parts) != 2 or parts[0].lower() != "basic":
        return None, None
    try:
        decoded = base64.b64decode(parts[1], validate=False).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError) as exc:
        # Malformed base64 or non-UTF-8 payload — treat as missing credentials.
        logger.debug("Basic auth header could not be decoded: %s", exc)
        return None, None
    if ":" not in decoded:
        return None, None
    client_id, _, client_secret = decoded.partition(":")
    return client_id, client_secret


def _get_user_agent(request: Request) -> Optional[str]:
    """Extract user agent from request.

    Args:
        request: Starlette request

    Returns:
        Optional[str]: User agent string or None
    """
    return request.headers.get("user-agent")


def _extract_token(request: Request) -> Optional[str]:
    """Extract bearer token from Authorization header.

    Args:
        request: Starlette request

    Returns:
        Optional[str]: Extracted token or None
    """
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header.split(" ", 1)[1].strip()
    return None


def _persist_current_access_token(db_path: str, user_id: int, access_token: str) -> None:
    """Store the current access token JTI for single-session enforcement."""

    access_jti = get_token_jti(access_token)
    access_payload = decode_token_unsafe(access_token)
    access_expires_at = datetime.fromtimestamp(access_payload["exp"], tz=timezone.utc)
    upsert_user_access_token(
        db_path,
        user_id,
        "",  # Don't store full token
        access_jti,
        access_expires_at,
    )


def _error_response(
    status_code: int, detail: str, error_code: Optional[str] = None
) -> JSONResponse:
    """Create error response.

    Args:
        status_code: HTTP status code
        detail: Error message
        error_code: Optional machine-readable error code

    Returns:
        JSONResponse: Error response
    """
    error = ErrorResponse(detail=detail, error_code=error_code)
    return JSONResponse(status_code=status_code, content=error.model_dump())


async def register(request: Request) -> JSONResponse:
    """POST /auth/register - Register new user.

    Args:
        request: Starlette request containing UserRegisterRequest JSON

    Returns:
        JSONResponse: 201 with UserResponse on success, error response otherwise
    """
    config = request.app.state.config
    db_path = config.auth.sqlite_path

    # Check if registration is allowed
    if not config.auth.allow_registration:
        logger.warning("Registration attempt blocked: registration disabled")
        return _error_response(403, "Registration is disabled", "REGISTRATION_DISABLED")

    # Parse request body
    try:
        body = await request.json()
        user_data = UserRegisterRequest(**body)
    except ValueError as e:
        # Pydantic ValidationError is a subclass of ValueError; bare json
        # parse errors are JSONDecodeError (also a subclass of ValueError).
        logger.warning("Registration validation error: %s", str(e))
        return _error_response(400, f"Validation error: {str(e)}", "VALIDATION_ERROR")
    except (json.JSONDecodeError, TypeError) as e:
        # Non-JSON body or non-dict payload that breaks **body unpacking.
        logger.error("Failed to parse registration request: %s", str(e))
        return _error_response(400, "Invalid request body", "INVALID_REQUEST")

    # Rate limiting check
    if config.rate_limit.enabled:
        limiter = get_rate_limiter()
        client_ip = _get_client_ip(request) or "unknown"
        identifier = f"register:{client_ip}"

        allowed, retry_after = limiter.check_limit(
            identifier=identifier,
            limit=config.rate_limit.register_limit,
            window=config.rate_limit.register_window,
            ip_address=client_ip,
        )

        if not allowed:
            logger.warning(f"Rate limit exceeded for registration from {client_ip}")
            return JSONResponse(
                status_code=429,
                content={
                    "detail": "Too many registration attempts. Please try again later.",
                    "error_code": "RATE_LIMIT_EXCEEDED",
                    "retry_after": retry_after,
                },
                headers={"Retry-After": str(retry_after)},
            )

    # Validate password strength
    policy = _get_password_policy(config)
    is_valid, error_msg = validate_password_strength(user_data.password, policy)
    if not is_valid:
        logger.warning("Registration failed: weak password for %s", user_data.username)
        return _error_response(400, error_msg or "Password does not meet policy", "WEAK_PASSWORD")

    # Check if username or email already exists
    existing_user = get_user_by_username(db_path, user_data.username)
    if existing_user:
        logger.warning("Registration failed: username '%s' already exists", user_data.username)
        return _error_response(409, "Username already exists", "USERNAME_EXISTS")

    # Note: We don't check email uniqueness here since get_user_by_username only checks username
    # In production, you'd add get_user_by_email function

    # Hash password
    password_hash = hash_password(user_data.password)

    # Create user
    try:
        user_id = create_user(
            db_path=db_path,
            username=user_data.username,
            email=user_data.email,
            password_hash=password_hash,
            full_name=user_data.full_name,
            is_superuser=False,  # Public registration never grants superuser
        )
    except sqlite3.IntegrityError as e:
        error_msg = str(e).lower()
        if "username" in error_msg:
            logger.warning("Registration failed: username '%s' already exists", user_data.username)
            return _error_response(409, "Username already exists", "USERNAME_EXISTS")
        elif "email" in error_msg:
            logger.warning("Registration failed: email '%s' already exists", user_data.email)
            return _error_response(409, "Email already exists", "EMAIL_EXISTS")
        else:
            logger.error("Registration failed with IntegrityError: %s", str(e))
            return _error_response(500, "Failed to create user", "DATABASE_ERROR")
    except (sqlite3.Error, OSError):
        logger.exception("Unexpected error during user creation")
        return _error_response(500, "Internal server error", "INTERNAL_ERROR")

    # Log event
    log_auth_event(
        db_path=db_path,
        event_type="register",
        user_id=user_id,
        username=user_data.username,
        ip_address=_get_client_ip(request),
        user_agent=_get_user_agent(request),
        success=True,
    )

    # Get created user
    user = get_user_by_id(db_path, user_id)
    if not user:
        logger.error("Failed to retrieve newly created user %d", user_id)
        return _error_response(500, "Internal server error", "INTERNAL_ERROR")

    # Return user response
    response = UserResponse(
        id=user["id"],
        username=user["username"],
        email=user["email"],
        full_name=user.get("full_name"),
        is_active=bool(user["is_active"]),
        is_superuser=bool(user["is_superuser"]),
        created_at=user["created_at"],
        last_login_at=user.get("last_login_at"),
    )

    logger.info("User registered successfully: %s (id=%d)", user_data.username, user_id)
    return JSONResponse(status_code=201, content=response.model_dump(mode="json"))


async def login(request: Request) -> JSONResponse:
    """POST /auth/login - Login and get tokens.

    Args:
        request: Starlette request containing UserLoginRequest JSON

    Returns:
        JSONResponse: 200 with TokenResponse on success, error response otherwise
    """
    config = request.app.state.config
    db_path = config.auth.sqlite_path

    # Parse request body
    try:
        body = await request.json()
        login_data = UserLoginRequest(**body)
    except ValueError as e:
        logger.warning("Login validation error: %s", str(e))
        return _error_response(400, f"Validation error: {str(e)}", "VALIDATION_ERROR")
    except (json.JSONDecodeError, TypeError) as e:
        logger.error("Failed to parse login request: %s", str(e))
        return _error_response(400, "Invalid request body", "INVALID_REQUEST")

    # Rate limiting check
    if config.rate_limit.enabled:
        limiter = get_rate_limiter()
        client_ip = _get_client_ip(request) or "unknown"
        identifier = f"login:{client_ip}"

        allowed, retry_after = limiter.check_limit(
            identifier=identifier,
            limit=config.rate_limit.login_limit,
            window=config.rate_limit.login_window,
            ip_address=client_ip,
        )

        if not allowed:
            logger.warning(f"Rate limit exceeded for login from {client_ip}")
            return JSONResponse(
                status_code=429,
                content={
                    "detail": "Too many login attempts. Please try again later.",
                    "error_code": "RATE_LIMIT_EXCEEDED",
                    "retry_after": retry_after,
                },
                headers={"Retry-After": str(retry_after)},
            )

    # Get user by username
    user = get_user_by_username(db_path, login_data.username)
    if not user:
        logger.warning("Login failed: invalid credentials - '%s'", login_data.username)
        log_auth_event(
            db_path=db_path,
            event_type="login",
            username=login_data.username,
            ip_address=_get_client_ip(request),
            user_agent=_get_user_agent(request),
            success=False,
            details="Invalid credentials",
        )
        return _error_response(401, "Invalid username or password", "INVALID_CREDENTIALS")

    # Verify password (and opportunistically migrate hash format/cost)
    password_ok, upgraded_hash = verify_password_with_rehash(
        login_data.password, user["password_hash"]
    )
    if not password_ok:
        logger.warning("Login failed: invalid credentials - '%s'", login_data.username)
        log_auth_event(
            db_path=db_path,
            event_type="login",
            user_id=user["id"],
            username=user["username"],
            ip_address=_get_client_ip(request),
            user_agent=_get_user_agent(request),
            success=False,
            details="Invalid credentials",
        )
        return _error_response(401, "Invalid username or password", "INVALID_CREDENTIALS")
    try_upgrade_password_hash(db_path, user["id"], upgraded_hash, login_data.username)

    # Check if user is active
    if not user["is_active"]:
        logger.warning("Login failed: user '%s' is disabled", login_data.username)
        log_auth_event(
            db_path=db_path,
            event_type="login",
            user_id=user["id"],
            username=user["username"],
            ip_address=_get_client_ip(request),
            user_agent=_get_user_agent(request),
            success=False,
            details="Account disabled",
        )
        return _error_response(403, "Account is disabled", "ACCOUNT_DISABLED")

    # Create access and refresh tokens with dynamic TTL from settings
    access_ttl, refresh_ttl = _get_token_ttl(config)
    try:
        access_token = create_access_token(
            user_id=user["id"],
            username=user["username"],
            is_superuser=bool(user["is_superuser"]),
            config=config.jwt,
            expire_minutes=access_ttl,
        )
        refresh_token = create_refresh_token(
            user_id=user["id"], config=config.jwt, expire_days=refresh_ttl
        )
    except (jwt.PyJWTError, sqlite3.Error):
        logger.exception("Failed to create tokens for user '%s'", login_data.username)
        return _error_response(500, "Failed to create tokens", "TOKEN_CREATION_ERROR")

    # Store current access token JTI for single-session enforcement
    try:
        _persist_current_access_token(db_path, user["id"], access_token)
    except sqlite3.Error:
        logger.exception("Failed to save access token for user '%s'", login_data.username)
        return _error_response(500, "Failed to save access token", "TOKEN_SAVE_ERROR")

    # Hash and save refresh token
    refresh_token_hash = hash_token(refresh_token)
    try:
        # Calculate expiration from token
        refresh_payload = decode_token_unsafe(refresh_token)
        if not refresh_payload or "exp" not in refresh_payload:
            raise ValueError("Invalid refresh token payload")

        expires_at = datetime.fromtimestamp(refresh_payload["exp"], tz=timezone.utc)

        refresh_tokens.save(
            db_path=db_path,
            user_id=user["id"],
            token_hash=refresh_token_hash,
            expires_at=expires_at,
            access_token=access_token,
        )
    except (jwt.PyJWTError, sqlite3.Error, ValueError):
        # ValueError covers the explicit raise on missing 'exp' in payload above.
        logger.exception("Failed to save refresh token for user '%s'", login_data.username)
        return _error_response(500, "Failed to save refresh token", "TOKEN_SAVE_ERROR")

    # Update last login timestamp
    try:
        update_last_login(db_path, user["id"])
    except sqlite3.Error as e:
        logger.warning("Failed to update last_login for user '%s': %s", login_data.username, str(e))
        # Non-critical, continue

    # Log successful login
    log_auth_event(
        db_path=db_path,
        event_type="login",
        user_id=user["id"],
        username=user["username"],
        ip_address=_get_client_ip(request),
        user_agent=_get_user_agent(request),
        success=True,
    )

    # Return token response
    response = TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        token_type="bearer",
        expires_in=access_ttl * 60,
    )

    logger.info("User logged in successfully: %s (id=%d)", user["username"], user["id"])
    return JSONResponse(status_code=200, content=response.model_dump())


async def refresh(request: Request) -> JSONResponse:
    """POST /auth/refresh - Refresh access token.

    Args:
        request: Starlette request containing RefreshTokenRequest JSON

    Returns:
        JSONResponse: 200 with TokenResponse on success, error response otherwise
    """
    config = request.app.state.config
    db_path = config.auth.sqlite_path

    # Parse request body
    try:
        body = await request.json()
        refresh_data = RefreshTokenRequest(**body)
    except ValueError as e:
        logger.warning("Refresh validation error: %s", str(e))
        return _error_response(400, f"Validation error: {str(e)}", "VALIDATION_ERROR")
    except (json.JSONDecodeError, TypeError) as e:
        logger.error("Failed to parse refresh request: %s", str(e))
        return _error_response(400, "Invalid request body", "INVALID_REQUEST")

    # Hash refresh token
    refresh_token_hash = hash_token(refresh_data.refresh_token)

    # Verify refresh token exists in DB and not expired/revoked
    user_id = verify_refresh_token(db_path, refresh_token_hash)
    record = refresh_tokens.find(db_path, refresh_token_hash)
    # A token issued to an OAuth client is renewed at /oauth/token, which
    # checks the client and rotates it.
    if not user_id or (record and record.get("client_id")):
        logger.warning("Refresh failed: invalid or expired token")
        return _error_response(401, "Invalid or expired refresh token", "INVALID_REFRESH_TOKEN")

    # Decode and verify JWT
    try:
        payload = verify_token(refresh_data.refresh_token, "refresh", config.jwt)
    except jwt.ExpiredSignatureError:
        logger.warning("Refresh failed: token expired")
        return _error_response(401, "Refresh token expired", "TOKEN_EXPIRED")
    except jwt.InvalidTokenError as e:
        logger.warning("Refresh failed: invalid token - %s", str(e))
        return _error_response(401, "Invalid refresh token", "INVALID_TOKEN")
    except jwt.PyJWTError as e:
        # PyJWTError parent for any subclass not handled above
        # (DecodeError etc). Truly unexpected types now propagate.
        logger.error("Refresh token verification failed: %s", str(e))
        return _error_response(401, "Token verification failed", "VERIFICATION_ERROR")

    # Get user_id from token
    sub = payload.get("sub")
    if not sub:
        return _error_response(401, "Invalid refresh token: missing sub", "INVALID_TOKEN")
    token_user_id = int(sub)
    if token_user_id != user_id:
        logger.error("Refresh token user_id mismatch: token=%d, db=%d", token_user_id, user_id)
        return _error_response(401, "Invalid refresh token", "TOKEN_MISMATCH")

    # Get user
    user = get_user_by_id(db_path, user_id)
    if not user:
        logger.error("Refresh failed: user %d not found", user_id)
        return _error_response(401, "User not found", "USER_NOT_FOUND")

    # Check if user is active
    if not user["is_active"]:
        logger.warning("Refresh failed: user %s is disabled", user["username"])
        return _error_response(403, "Account is disabled", "ACCOUNT_DISABLED")

    # Create new access token with dynamic TTL from settings
    access_ttl, _ = _get_token_ttl(config)
    try:
        access_token = create_access_token(
            user_id=user["id"],
            username=user["username"],
            is_superuser=bool(user["is_superuser"]),
            config=config.jwt,
            expire_minutes=access_ttl,
        )
        refresh_tokens.link_access(db_path, refresh_token_hash, access_token)
    except jwt.PyJWTError:
        logger.exception("Failed to create access token for user %d", user_id)
        return _error_response(500, "Failed to create token", "TOKEN_CREATION_ERROR")

    # Store current access token JTI for single-session enforcement
    try:
        _persist_current_access_token(db_path, user["id"], access_token)
    except sqlite3.Error:
        logger.exception("Failed to save refreshed access token for user %d", user_id)
        return _error_response(500, "Failed to save access token", "TOKEN_SAVE_ERROR")

    # Log event
    log_auth_event(
        db_path=db_path,
        event_type="token_refresh",
        user_id=user["id"],
        username=user["username"],
        ip_address=_get_client_ip(request),
        user_agent=_get_user_agent(request),
        success=True,
    )

    # Return new access token
    response = TokenResponse(
        access_token=access_token,
        refresh_token=None,  # Don't issue new refresh token
        token_type="bearer",
        expires_in=access_ttl * 60,
    )

    logger.info("Token refreshed successfully for user %s (id=%d)", user["username"], user["id"])
    return JSONResponse(status_code=200, content=response.model_dump(exclude_none=True))


async def logout(request: Request) -> JSONResponse:
    """POST /auth/logout - Logout and blacklist tokens.

    Args:
        request: Starlette request containing LogoutRequest JSON

    Returns:
        JSONResponse: 200 with success message on success, error response otherwise
    """
    config = request.app.state.config
    db_path = config.auth.sqlite_path

    # Parse request body
    try:
        body = await request.json()
        logout_data = LogoutRequest(**body)
    except ValueError as e:
        logger.warning("Logout validation error: %s", str(e))
        return _error_response(400, f"Validation error: {str(e)}", "VALIDATION_ERROR")
    except (json.JSONDecodeError, TypeError) as e:
        logger.error("Failed to parse logout request: %s", str(e))
        return _error_response(400, "Invalid request body", "INVALID_REQUEST")

    # Verify access token signature/expiry before processing logout
    try:
        access_payload = verify_token(logout_data.access_token, "access", config.jwt)
    except jwt.ExpiredSignatureError:
        logger.warning("Logout failed: access token expired")
        return _error_response(401, "Token expired", "TOKEN_EXPIRED")
    except jwt.InvalidTokenError as e:
        logger.warning("Logout failed: invalid access token - %s", str(e))
        return _error_response(401, "Invalid access token", "INVALID_TOKEN")
    except jwt.PyJWTError as e:
        logger.error("Logout token verification failed: %s", str(e))
        return _error_response(401, "Token verification failed", "VERIFICATION_ERROR")

    access_jti = access_payload.get("jti")
    access_exp = access_payload.get("exp")
    user_id = access_payload.get("sub")

    if not access_jti or not access_exp:
        logger.warning("Logout failed: missing jti or exp in access token")
        return _error_response(400, "Invalid token format", "INVALID_TOKEN_FORMAT")

    # Add access token JTI to blacklist
    try:

        expires_at = datetime.fromtimestamp(access_exp, tz=timezone.utc)
        blacklist_token(db_path, access_jti, expires_at)
    except (sqlite3.Error, ValueError, OSError):
        # ValueError covers a malformed `exp` from the JWT payload that
        # makes datetime.fromtimestamp reject it; OSError covers DB-file
        # I/O issues on the SQLite write.
        logger.exception("Failed to blacklist access token")
        return _error_response(500, "Failed to blacklist token", "BLACKLIST_ERROR")

    # If refresh token provided, revoke it
    if logout_data.refresh_token:
        refresh_token_hash = hash_token(logout_data.refresh_token)
        try:
            refresh_tokens.revoke_family(db_path, refresh_token_hash)
        except sqlite3.Error as e:
            logger.warning("Failed to revoke refresh token: %s", str(e))
            # Non-critical, continue

    # Log event
    try:
        user_id_int = int(user_id) if user_id else None
        log_auth_event(
            db_path=db_path,
            event_type="logout",
            user_id=user_id_int,
            ip_address=_get_client_ip(request),
            user_agent=_get_user_agent(request),
            success=True,
        )
    except (sqlite3.Error, OSError) as e:
        # log_auth_event writes to SQLite + file logger; either may fail.
        logger.warning("Failed to log logout event: %s", str(e))
        # Non-critical, continue

    logger.info("User logged out successfully (user_id=%s)", user_id)
    return JSONResponse(status_code=200, content={"detail": "Logged out successfully"})


async def me(request: Request) -> JSONResponse:
    """GET /auth/me - Get current user info.

    Args:
        request: Starlette request with Authorization header

    Returns:
        JSONResponse: 200 with UserResponse on success, error response otherwise
    """
    config = request.app.state.config
    db_path = config.auth.sqlite_path

    # Extract token from Authorization header
    token = _extract_token(request)
    if not token:
        logger.warning("Me endpoint called without token")
        return _error_response(401, "Missing authorization token", "NO_TOKEN")

    # Check if token is blacklisted
    try:
        token_jti = get_token_jti(token)
        if token_jti and is_token_blacklisted(db_path, token_jti):
            logger.warning("Me endpoint called with blacklisted token")
            return _error_response(401, "Token has been revoked", "TOKEN_REVOKED")
    except (jwt.PyJWTError, sqlite3.Error) as e:
        # get_token_jti decodes the token (jwt errors), then we hit SQLite.
        # Either failure is non-fatal here — the verify pass below is the
        # real auth gate; we just lose the blacklist short-circuit.
        logger.warning("Failed to check token blacklist: %s", str(e))
        # Continue with verification

    # Verify token
    try:
        payload = verify_token(token, "access", config.jwt)
    except jwt.ExpiredSignatureError:
        logger.warning("Me endpoint called with expired token")
        return _error_response(401, "Token expired", "TOKEN_EXPIRED")
    except jwt.InvalidTokenError as e:
        logger.warning("Me endpoint called with invalid token: %s", str(e))
        return _error_response(401, "Invalid token", "INVALID_TOKEN")
    except jwt.PyJWTError as e:
        logger.error("Token verification failed: %s", str(e))
        return _error_response(401, "Token verification failed", "VERIFICATION_ERROR")

    # Get user_id from token
    sub = payload.get("sub")
    if not sub:
        return _error_response(401, "Invalid token: missing sub", "INVALID_TOKEN")
    user_id = int(sub)

    # Get user from DB
    user = get_user_by_id(db_path, user_id)
    if not user:
        logger.warning("Me endpoint: user %d not found", user_id)
        return _error_response(401, "User not found", "USER_NOT_FOUND")

    # Check if user is active
    if not user["is_active"]:
        logger.warning("Me endpoint: user %s is disabled", user["username"])
        return _error_response(403, "Account is disabled", "ACCOUNT_DISABLED")

    # Return OIDC-compatible userinfo claims while keeping legacy fields
    # for existing admin/UI consumers of /auth/me.
    response = UserResponse(
        id=user["id"],
        username=user["username"],
        email=user["email"],
        full_name=user.get("full_name"),
        is_active=bool(user["is_active"]),
        is_superuser=bool(user["is_superuser"]),
        created_at=user["created_at"],
        last_login_at=user.get("last_login_at"),
    )
    content = response.model_dump(mode="json")
    content.update(
        {
            "sub": str(user["id"]),
            "preferred_username": user["username"],
            "name": user.get("full_name") or user["username"],
            # The gateway does not implement a separate email verification flow.
            "email_verified": bool(user.get("email")),
        }
    )

    return JSONResponse(status_code=200, content=content)


def _authenticate_client(
    request: Request, data: dict, registered_client: dict, client_id: str
) -> Optional[JSONResponse]:
    """Check a registered client's credentials; the refusal, or None."""
    method = registered_client.get("token_endpoint_auth_method") or "none"
    refusal = {"error": "invalid_client", "error_description": "Invalid client authentication"}
    if method == "client_secret_basic":
        basic_id, basic_secret = _parse_basic_auth(request)
        if basic_id != client_id or not verify_client_secret(registered_client, basic_secret):
            return JSONResponse(
                status_code=401,
                headers={"WWW-Authenticate": 'Basic realm="oauth"'},
                content=refusal,
            )
    elif method == "client_secret_post":
        if not verify_client_secret(registered_client, data.get("client_secret")):
            return JSONResponse(status_code=401, content=refusal)
    elif method != "none":
        return JSONResponse(
            status_code=400,
            content={
                "error": "invalid_request",
                "error_description": f"Unsupported token_endpoint_auth_method: {method}",
            },
        )
    return None


def _invalid_grant(description: str) -> JSONResponse:
    return JSONResponse(
        status_code=400,
        content={"error": "invalid_grant", "error_description": description},
    )


async def oauth_token(request: Request) -> JSONResponse:
    """OAuth2-compatible token endpoint.

    Supports:
    - grant_type=password (login)
    - grant_type=refresh_token (token refresh)

    Accepts both:
    - application/x-www-form-urlencoded (OAuth2 standard, Claude Desktop)
    - application/json (easier for special characters in passwords)
    """
    config = request.app.state.config

    try:
        # Parse request data (support both form-data and JSON)
        content_type = request.headers.get("content-type", "").lower()

        if "application/json" in content_type:
            # Parse JSON
            data = await request.json()
            grant_type = data.get("grant_type")
        else:
            # Parse form data (default for OAuth2)
            form_data = await request.form()
            data = dict(form_data)
            grant_type = form_data.get("grant_type")

        logger.info(f"OAuth token request: grant_type={grant_type}")
        logger.debug(f"DB path: {config.auth.sqlite_path}")

        if not grant_type:
            return JSONResponse(
                status_code=400,
                content={
                    "error": "invalid_request",
                    "error_description": "Missing grant_type parameter",
                },
            )

        # Handle password grant (login)
        if grant_type == "password":
            username = data.get("username")
            password = data.get("password")
            client_id = data.get("client_id")

            logger.debug(f"OAuth login attempt: username={username}")

            if not username or not password:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_request",
                        "error_description": "Missing username or password",
                    },
                )

            # Rate limiting check
            if config.rate_limit.enabled:
                limiter = get_rate_limiter()
                client_ip = _get_client_ip(request) or "unknown"
                identifier = f"oauth_login:{client_ip}"

                allowed, retry_after = limiter.check_limit(
                    identifier=identifier,
                    limit=config.rate_limit.login_limit,
                    window=config.rate_limit.login_window,
                    ip_address=client_ip,
                )

                if not allowed:
                    logger.warning(f"Rate limit exceeded for OAuth login from {client_ip}")
                    return JSONResponse(
                        status_code=429,
                        content={
                            "error": "too_many_requests",
                            "error_description": "Too many login attempts. Please try again later.",
                            "retry_after": retry_after,
                        },
                        headers={"Retry-After": str(retry_after)},
                    )

            # Get user from database
            user = get_user_by_username(config.auth.sqlite_path, username)
            if not user:
                logger.warning(f"OAuth login failed: invalid credentials - {username}")
                log_auth_event(
                    config.auth.sqlite_path,
                    "mcp_oauth_error",
                    None,
                    username,
                    _get_client_ip(request),
                    request.headers.get("user-agent"),
                    False,
                    "Password grant: invalid credentials",
                )
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_grant",
                        "error_description": "Invalid username or password",
                    },
                )

            # Verify password (and opportunistically migrate hash format/cost)
            password_ok, upgraded_hash = verify_password_with_rehash(
                password, user["password_hash"]
            )
            if not password_ok:
                logger.warning(f"OAuth login failed: invalid credentials - {username}")
                log_auth_event(
                    config.auth.sqlite_path,
                    "mcp_oauth_error",
                    user["id"],
                    username,
                    _get_client_ip(request),
                    request.headers.get("user-agent"),
                    False,
                    "Password grant: invalid credentials",
                )
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_grant",
                        "error_description": "Invalid username or password",
                    },
                )
            try_upgrade_password_hash(config.auth.sqlite_path, user["id"], upgraded_hash, username)

            # Check if user is active
            if not user["is_active"]:
                logger.warning(f"Login failed: user inactive - {username}")
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_grant",
                        "error_description": "User account is disabled",
                    },
                )

            # Create tokens with dynamic TTL from settings
            access_ttl, refresh_ttl = _get_token_ttl(config)
            access_token = create_access_token(
                user["id"],
                user["username"],
                bool(user["is_superuser"]),
                config.jwt,
                expire_minutes=access_ttl,
                client_id=client_id,
            )
            refresh_token = create_refresh_token(user["id"], config.jwt, expire_days=refresh_ttl)

            # Save refresh token (hash full token, consistent with /auth/login)

            refresh_hash = hash_token(refresh_token)
            refresh_payload = decode_token_unsafe(refresh_token)
            expires_at = datetime.fromtimestamp(refresh_payload["exp"], tz=timezone.utc)

            refresh_tokens.save(
                config.auth.sqlite_path,
                user["id"],
                refresh_hash,
                expires_at,
                client_id=client_id,
                access_token=access_token,
            )

            # Update current access token JTI in database
            access_jti = get_token_jti(access_token)
            access_payload = decode_token_unsafe(access_token)
            access_expires_at = datetime.fromtimestamp(access_payload["exp"], tz=timezone.utc)
            upsert_user_access_token(
                config.auth.sqlite_path,
                user["id"],
                "",  # Don't store full token
                access_jti,
                access_expires_at,
            )

            # Update last login
            update_last_login(config.auth.sqlite_path, user["id"])

            # Log success
            log_auth_event(
                config.auth.sqlite_path,
                "mcp_oauth_token",
                user["id"],
                username,
                _get_client_ip(request),
                request.headers.get("user-agent"),
                True,
                "Token issued via password grant",
            )

            logger.info(f"OAuth login successful: {username}")

            # Return OAuth2-compatible response
            return JSONResponse(
                status_code=200,
                content={
                    "access_token": access_token,
                    "token_type": "bearer",
                    "expires_in": access_ttl * 60,
                    "refresh_token": refresh_token,
                },
            )

        # Handle refresh_token grant
        elif grant_type == "refresh_token":
            refresh_token_value = data.get("refresh_token")

            logger.debug(
                f"OAuth refresh: got refresh_token={bool(refresh_token_value)}, data_keys={list(data.keys())}"
            )

            if not refresh_token_value:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_request",
                        "error_description": "Missing refresh_token parameter",
                    },
                )

            # Verify refresh token
            try:
                verify_token(refresh_token_value, "refresh", config.jwt)
            except jwt.ExpiredSignatureError:
                logger.warning("OAuth refresh failed: token expired")
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_grant",
                        "error_description": "Refresh token expired",
                    },
                )
            except jwt.InvalidTokenError as e:
                logger.error(f"OAuth refresh failed: {e}")
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_grant",
                        "error_description": "Invalid refresh token",
                    },
                )

            # Verify refresh token is not revoked (hash full token, consistent with /auth/login)
            refresh_hash = hash_token(refresh_token_value)
            # A token exchanged a moment ago is revoked but may still be taken
            record = refresh_tokens.find(config.auth.sqlite_path, refresh_hash)
            user_id = record["user_id"] if record else None

            if not user_id:
                logger.warning("OAuth refresh failed: token revoked or not found")
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_grant",
                        "error_description": "Refresh token revoked or invalid",
                    },
                )

            # Get user info
            user = get_user_by_id(config.auth.sqlite_path, user_id)
            if not user or not user["is_active"]:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_grant",
                        "error_description": "User not found or inactive",
                    },
                )

            assert record is not None  # a user id came from it
            refresh_client_id = data.get("client_id") or _parse_basic_auth(request)[0]
            bound_to = record.get("client_id")
            if bound_to and refresh_client_id != bound_to:
                logger.warning("OAuth refresh failed: token was issued to another client")
                return _invalid_grant("Refresh token was issued to another client")
            if refresh_client_id:
                registered = get_oauth_client_by_client_id(
                    config.auth.sqlite_path, refresh_client_id
                )
                if registered:
                    refused = _authenticate_client(request, data, registered, refresh_client_id)
                    if refused:
                        return refused

            try:
                family_id = refresh_tokens.exchange(config.auth.sqlite_path, record)
            except refresh_tokens.TokenReused:
                log_auth_event(
                    config.auth.sqlite_path,
                    "refresh_token_reused",
                    user_id=user["id"],
                    username=user["username"],
                    ip_address=_get_client_ip(request),
                    user_agent=request.headers.get("user-agent"),
                    success=False,
                    details="Spent refresh token presented again; sign-in revoked. "
                    f"client_id={refresh_client_id or ''}",
                )
                return _invalid_grant("Refresh token was already used")
            if family_id is None:
                return _invalid_grant("Refresh token revoked or invalid")

            # Create new access token with dynamic TTL from settings
            access_ttl, refresh_ttl = _get_token_ttl(config)
            new_access_token = create_access_token(
                user["id"],
                user["username"],
                bool(user["is_superuser"]),
                config.jwt,
                expire_minutes=access_ttl,
                client_id=refresh_client_id,
                audience=record.get("audience"),
            )
            new_refresh_token = create_refresh_token(user["id"], config.jwt, refresh_ttl)
            new_claims = decode_token_unsafe(new_refresh_token)
            refresh_tokens.save(
                config.auth.sqlite_path,
                user["id"],
                hash_token(new_refresh_token),
                datetime.fromtimestamp(new_claims["exp"], tz=timezone.utc),
                client_id=bound_to or refresh_client_id,
                audience=record.get("audience"),
                family_id=family_id,
                access_token=new_access_token,
            )

            # Update current access token JTI in database

            access_jti = get_token_jti(new_access_token)
            access_payload = decode_token_unsafe(new_access_token)
            access_expires_at = datetime.fromtimestamp(access_payload["exp"], tz=timezone.utc)
            upsert_user_access_token(
                config.auth.sqlite_path,
                user["id"],
                "",  # Don't store full token
                access_jti,
                access_expires_at,
            )
            try:
                if refresh_client_id:
                    issued_at = datetime.fromtimestamp(access_payload["iat"], tz=timezone.utc)
                    update_oauth_client_token_meta(
                        config.auth.sqlite_path,
                        refresh_client_id,
                        issued_at.isoformat(),
                        access_expires_at.isoformat(),
                    )
            except sqlite3.Error as e:
                logger.debug(f"Failed to update client token meta: {e}")

            logger.info(f"OAuth token refreshed for user: {user['username']}")

            # Return OAuth2-compatible response
            return JSONResponse(
                status_code=200,
                content={
                    "access_token": new_access_token,
                    "token_type": "bearer",
                    "expires_in": access_ttl * 60,
                    "refresh_token": new_refresh_token,
                },
            )

        # Handle authorization_code grant (OAuth Authorization Code Flow)
        elif grant_type == "authorization_code":
            from .oauth_code_flow import verify_authorization_code

            code = data.get("code")
            client_id = data.get("client_id")
            redirect_uri = data.get("redirect_uri")
            code_verifier = data.get("code_verifier")  # PKCE

            if not code:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_request",
                        "error_description": "Missing code parameter",
                    },
                )

            # Validate client — seamless approach:
            # 1. Known DCR client → strict auth (secret, redirect_uri)
            # 2. URL-based client_id → accept (public client, PKCE protects the flow)
            # 3. Unknown non-URL → reject
            if not client_id or not redirect_uri:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_request",
                        "error_description": "Missing client_id or redirect_uri",
                    },
                )

            registered_client = get_oauth_client_by_client_id(config.auth.sqlite_path, client_id)
            if registered_client:
                # DCR-registered: strict validation
                if not is_redirect_uri_allowed(registered_client, redirect_uri):
                    return JSONResponse(
                        status_code=400,
                        content={
                            "error": "invalid_request",
                            "error_description": "redirect_uri not registered for this client",
                        },
                    )
                refused = _authenticate_client(request, data, registered_client, client_id)
                if refused:
                    return refused
            else:
                # Not registered — accept URL-based client_id (public client)
                from urllib.parse import urlparse

                parsed_cid = urlparse(client_id)
                if not (parsed_cid.scheme in ("http", "https") and parsed_cid.netloc):
                    return JSONResponse(
                        status_code=401,
                        content={
                            "error": "invalid_client",
                            "error_description": "Unknown client_id",
                        },
                    )

            # Verify authorization code and get user info
            code_info = verify_authorization_code(
                db_path=config.auth.sqlite_path,
                code=code,
                client_id=client_id or "",
                redirect_uri=redirect_uri or "",
                code_verifier=code_verifier,
            )

            if not code_info:
                logger.warning("Invalid or expired authorization code")
                log_auth_event(
                    config.auth.sqlite_path,
                    "mcp_oauth_error",
                    username=None,
                    ip_address=_get_client_ip(request),
                    user_agent=request.headers.get("user-agent"),
                    success=False,
                    details=f"Token exchange failed (invalid code). client_id={client_id or ''} redirect_uri={redirect_uri or ''}",
                )
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": "invalid_grant",
                        "error_description": "Invalid or expired authorization code",
                    },
                )

            # Get user
            user = get_user_by_id(config.auth.sqlite_path, code_info["user_id"])
            if not user:
                logger.error(f"User not found for id {code_info['user_id']}")
                log_auth_event(
                    config.auth.sqlite_path,
                    "mcp_oauth_error",
                    user_id=code_info.get("user_id"),
                    username=None,
                    ip_address=_get_client_ip(request),
                    user_agent=request.headers.get("user-agent"),
                    success=False,
                    details=f"Token exchange failed (user not found). client_id={client_id or ''} redirect_uri={redirect_uri or ''}",
                )
                return JSONResponse(
                    status_code=400,
                    content={"error": "invalid_grant", "error_description": "User not found"},
                )

            # Generate tokens with dynamic TTL from settings
            access_ttl, refresh_ttl = _get_token_ttl(config)
            access_token = create_access_token(
                user_id=user["id"],
                username=user["username"],
                is_superuser=user["is_superuser"],
                config=config.jwt,
                expire_minutes=access_ttl,
                client_id=client_id,
                audience=code_info.get("resource"),
            )

            # Update client last seen info
            try:
                if client_id:
                    update_oauth_client_last_seen(
                        config.auth.sqlite_path,
                        client_id,
                        _get_client_ip(request),
                        request.headers.get("user-agent"),
                    )
            except sqlite3.Error as e:
                logger.debug(f"Failed to update client last_seen: {e}")

            refresh_token = create_refresh_token(
                user_id=user["id"], config=config.jwt, expire_days=refresh_ttl
            )

            granted_scope = code_info.get("scope")
            response_content = {
                "access_token": access_token,
                "token_type": "bearer",
                "expires_in": access_ttl * 60,
                "refresh_token": refresh_token,
            }
            if granted_scope:
                response_content["scope"] = granted_scope
                scope_values = granted_scope.replace(",", " ").split()
                if "openid" in scope_values and client_id:
                    response_content["id_token"] = create_id_token(
                        user_id=user["id"],
                        username=user["username"],
                        email=user.get("email"),
                        full_name=user.get("full_name"),
                        audience=client_id,
                        issuer=config.mcp_public_url,
                        config=config.jwt,
                        expire_minutes=access_ttl,
                    )

            # Save refresh token (hash full token, consistent with /auth/login)

            refresh_hash = hash_token(refresh_token)
            refresh_payload = decode_token_unsafe(refresh_token)
            expires_at = datetime.fromtimestamp(refresh_payload["exp"], tz=timezone.utc)

            refresh_tokens.save(
                config.auth.sqlite_path,
                user["id"],
                refresh_hash,
                expires_at,
                client_id=client_id,
                audience=code_info.get("resource"),
                access_token=access_token,
            )

            # Update current access token JTI in database
            access_jti = get_token_jti(access_token)
            access_payload = decode_token_unsafe(access_token)
            access_expires_at = datetime.fromtimestamp(access_payload["exp"], tz=timezone.utc)
            upsert_user_access_token(
                config.auth.sqlite_path,
                user["id"],
                "",  # Don't store full token
                access_jti,
                access_expires_at,
            )
            try:
                if client_id:
                    issued_at = datetime.fromtimestamp(access_payload["iat"], tz=timezone.utc)
                    update_oauth_client_token_meta(
                        config.auth.sqlite_path,
                        client_id,
                        issued_at.isoformat(),
                        access_expires_at.isoformat(),
                    )
            except sqlite3.Error as e:
                logger.debug(f"Failed to update client token meta: {e}")

            # Update last login
            update_last_login(config.auth.sqlite_path, user["id"])

            # Log success
            log_auth_event(
                config.auth.sqlite_path,
                "mcp_oauth_token",
                user["id"],
                user["username"],
                _get_client_ip(request),
                request.headers.get("user-agent"),
                True,
                f"Token issued via auth code. client_id={client_id or ''} redirect_uri={redirect_uri or ''}",
            )

            logger.info(f"OAuth authorization code flow successful: {user['username']}")

            # Return OAuth2-compatible response
            return JSONResponse(status_code=200, content=response_content)

        else:
            return JSONResponse(
                status_code=400,
                content={
                    "error": "unsupported_grant_type",
                    "error_description": f"Grant type '{grant_type}' is not supported",
                },
            )

    except Exception as e:  # noqa: BLE001 — outer last-resort for /oauth/token
        # This wraps the entire grant-type dispatch (~570 lines covering
        # password, refresh_token, authorization_code grants and DCR client
        # auth). Narrow catches inside each grant branch already handle the
        # known failure modes; this is the genuine "log + 500" backstop so
        # we never leak a Python traceback to OAuth clients.
        logger.exception(f"OAuth token endpoint error: {e}")
        return JSONResponse(
            status_code=500,
            content={"error": "server_error", "error_description": "Internal server error"},
        )

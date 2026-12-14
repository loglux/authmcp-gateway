"""Admin login page and endpoint."""

import logging

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from authmcp_gateway.auth.password import verify_password_with_rehash
from authmcp_gateway.auth.user_store import (
    get_user_by_username,
    log_auth_event,
    try_upgrade_password_hash,
    update_last_login,
)
from authmcp_gateway.rate_limiter import get_rate_limiter
from authmcp_gateway.static import version_assets
from authmcp_gateway.utils import get_request_ip

logger = logging.getLogger(__name__)


async def admin_login_page(request: Request) -> HTMLResponse:
    """Admin login page."""
    html = """
<!DOCTYPE html>
<html lang="en" class="h-full">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Admin Login - MCP Auth</title>
    <link rel="stylesheet" href="/static/tailwind.css">
    <script src="/static/lucide.min.js"></script>
</head>
<body class="auth-page">
    <div class="min-h-full flex items-center justify-center px-4 py-12">
        <div class="auth-card p-8 fade-in">
            <!-- Logo/Icon -->
            <div class="flex justify-center mb-6">
                <div class="auth-logo">
                    <i data-lucide="shield-check" class="w-12 h-12 text-white"></i>
                </div>
            </div>

            <!-- Title -->
            <div class="text-center mb-8">
                <h2 class="text-3xl font-bold text-gray-900 mb-2">Admin Login</h2>
                <p class="text-gray-600">AuthMCP Gateway</p>
            </div>

            <!-- Form -->
            <form id="loginForm" class="space-y-6">
                <!-- Username -->
                <div>
                    <label for="username" class="field-label">
                        Username
                    </label>
                    <div class="relative">
                        <div class="field-icon">
                            <i data-lucide="user" class="w-5 h-5 text-gray-400"></i>
                        </div>
                        <input
                            type="text"
                            id="username"
                            required
                            autofocus
                            class="field-input field-lg field-with-icon"
                            placeholder="Enter your username"
                        >
                    </div>
                </div>

                <!-- Password -->
                <div>
                    <label for="password" class="field-label">
                        Password
                    </label>
                    <div class="relative">
                        <div class="field-icon">
                            <i data-lucide="lock" class="w-5 h-5 text-gray-400"></i>
                        </div>
                        <input
                            type="password"
                            id="password"
                            required
                            class="field-input field-lg field-with-icon"
                            placeholder="Enter your password"
                        >
                    </div>
                </div>

                <!-- Submit Button -->
                <button
                    type="submit"
                    class="btn btn-primary btn-lg"
                >
                    <i data-lucide="log-in" class="w-5 h-5"></i>
                    Login
                </button>

                <!-- Error Message -->
                <div id="errorMessage" class="form-error hidden flex items-start gap-2">
                    <i data-lucide="alert-circle" class="w-5 h-5 mt-0.5 flex-shrink-0"></i>
                    <span id="errorText"></span>
                </div>

                <div class="text-center text-sm text-gray-500">
                    Not an admin? <a href="/account" class="text-blue-600 hover:underline">Go to your account</a>
                </div>
            </form>
        </div>
    </div>

    <script>
        // Initialize Lucide icons
        lucide.createIcons();

        document.getElementById('loginForm').addEventListener('submit', async (e) => {
            e.preventDefault();

            const username = document.getElementById('username').value;
            const password = document.getElementById('password').value;
            const errorDiv = document.getElementById('errorMessage');
            const errorText = document.getElementById('errorText');

            // Hide error
            errorDiv.classList.add('hidden');

            try {
                const response = await fetch('/admin/api/login', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({username, password})
                });

                if (response.ok) {
                    window.location.href = '/admin';
                } else {
                    const data = await response.json();
                    if (response.status === 403) {
                        window.location.href = '/account';
                        return;
                    }
                    errorText.textContent = data.detail || 'Login failed';
                    errorDiv.classList.remove('hidden');
                    lucide.createIcons();
                }
            } catch (err) {
                errorText.textContent = 'Network error. Please try again.';
                errorDiv.classList.remove('hidden');
                lucide.createIcons();
            }
        });
    </script>
</body>
</html>
    """
    return HTMLResponse(version_assets(html))


async def admin_login_api(request: Request) -> Response:
    """Process admin login."""
    config = request.app.state.config
    try:
        data = await request.json()
        username = data.get("username")
        password = data.get("password")

        if not username or not password:
            return JSONResponse({"detail": "Username and password required"}, status_code=400)

        # Rate limiting check
        if config.rate_limit.enabled:
            limiter = get_rate_limiter()
            client_ip = get_request_ip(request) or "unknown"
            identifier = f"admin_login:{client_ip}"

            allowed, retry_after = limiter.check_limit(
                identifier=identifier,
                limit=config.rate_limit.login_limit,
                window=config.rate_limit.login_window,
                ip_address=client_ip,
            )

            if not allowed:
                logger.warning(f"Rate limit exceeded for admin login from {client_ip}")
                return JSONResponse(
                    {
                        "detail": "Too many login attempts. Please try again later.",
                        "retry_after": retry_after,
                    },
                    status_code=429,
                    headers={"Retry-After": str(retry_after)},
                )

        # Get user
        user = get_user_by_username(config.auth.sqlite_path, username)
        if not user:
            logger.warning(f"Admin login failed: invalid credentials - {username}")
            log_auth_event(
                db_path=config.auth.sqlite_path,
                event_type="admin_login",
                username=username,
                ip_address=get_request_ip(request),
                user_agent=request.headers.get("user-agent"),
                success=False,
                details="Invalid credentials",
            )
            return JSONResponse({"detail": "Invalid credentials"}, status_code=401)

        # Verify password (and opportunistically migrate hash format/cost)
        password_ok, upgraded_hash = verify_password_with_rehash(password, user["password_hash"])
        if not password_ok:
            logger.warning(f"Admin login failed: invalid credentials - {username}")
            log_auth_event(
                db_path=config.auth.sqlite_path,
                event_type="admin_login",
                user_id=user["id"],
                username=username,
                ip_address=get_request_ip(request),
                user_agent=request.headers.get("user-agent"),
                success=False,
                details="Invalid credentials",
            )
            return JSONResponse({"detail": "Invalid credentials"}, status_code=401)
        try_upgrade_password_hash(config.auth.sqlite_path, user["id"], upgraded_hash, username)

        # Check if superuser (only for someone who knows the password)
        if not user.get("is_superuser"):
            logger.warning(f"Admin login failed: not superuser - {username}")
            log_auth_event(
                db_path=config.auth.sqlite_path,
                event_type="admin_login",
                user_id=user["id"],
                username=username,
                ip_address=get_request_ip(request),
                user_agent=request.headers.get("user-agent"),
                success=False,
                details="Not a superuser",
            )
            return JSONResponse(
                {"detail": "Access denied. Admin panel is only available for superuser accounts."},
                status_code=403,
            )

        # Check if active
        if not user.get("is_active"):
            logger.warning(f"Admin login failed: inactive user - {username}")
            log_auth_event(
                db_path=config.auth.sqlite_path,
                event_type="admin_login",
                user_id=user["id"],
                username=username,
                ip_address=get_request_ip(request),
                user_agent=request.headers.get("user-agent"),
                success=False,
                details="Account disabled",
            )
            return JSONResponse({"detail": "Account disabled"}, status_code=403)

        from authmcp_gateway.auth.token_service import get_or_create_admin_token

        access_token, _ = get_or_create_admin_token(
            config.auth.sqlite_path,
            user["id"],
            user["username"],
            True,
            config.jwt,
            config.jwt.admin_token_expire_minutes,
            current_token=request.cookies.get("admin_token"),
        )

        # Update last login
        update_last_login(config.auth.sqlite_path, user["id"])

        # Log successful login
        log_auth_event(
            db_path=config.auth.sqlite_path,
            event_type="admin_login",
            user_id=user["id"],
            username=username,
            ip_address=get_request_ip(request),
            user_agent=request.headers.get("user-agent"),
            success=True,
            details="Admin login successful",
        )

        logger.info(f"Admin logged in: {username}")

        # Set cookie and return success
        response = JSONResponse({"success": True, "username": username})

        # Determine if request is HTTPS
        is_https = (
            request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https"
        )

        response.set_cookie(
            key="admin_token",
            value=access_token,
            path="/",
            httponly=True,
            secure=is_https,  # Based on current request, not config
            samesite="lax",
            max_age=config.jwt.admin_token_expire_minutes * 60,
        )

        return response

    except Exception:
        logger.exception("Admin login error")
        return JSONResponse({"detail": "Login failed"}, status_code=500)


async def admin_logout(request: Request) -> Response:
    """Logout admin."""
    response = RedirectResponse(url="/admin/login", status_code=302)
    response.delete_cookie("admin_token")
    return response

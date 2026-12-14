"""Admin login page and endpoint."""

import logging

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from authmcp_gateway.auth.signin import (
    DISABLED,
    INVALID,
    check_password,
    record_auth_event,
    retry_after,
)
from authmcp_gateway.auth.user_store import update_last_login
from authmcp_gateway.static import version_assets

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


def set_admin_cookie(response: Response, request: Request, config, token: str) -> None:
    """Give the browser the admin panel's access token."""
    response.set_cookie(
        key="admin_token",
        value=token,
        path="/",
        httponly=True,
        # Based on the current request, not on configuration
        secure=request.url.scheme == "https" or request.headers.get("x-forwarded-proto") == "https",
        samesite="lax",
        max_age=config.jwt.admin_token_expire_minutes * 60,
    )


async def admin_login_api(request: Request) -> Response:
    """Process admin login."""
    config = request.app.state.config
    try:
        data = await request.json()
        username = data.get("username")
        password = data.get("password")

        if not username or not password:
            return JSONResponse({"detail": "Username and password required"}, status_code=400)

        wait = retry_after(config, request, "admin_login")
        if wait is not None:
            return JSONResponse(
                {"detail": "Too many login attempts. Please try again later.", "retry_after": wait},
                status_code=429,
                headers={"Retry-After": str(wait)},
            )

        check = check_password(config.auth.sqlite_path, username, password)
        user = check.user

        def refuse(details: str, answer: str, status: int) -> JSONResponse:
            logger.warning(f"Admin login failed: {details.lower()} - {username}")
            record_auth_event(
                config.auth.sqlite_path, request, "admin_login", username, details, user
            )
            return JSONResponse({"detail": answer}, status_code=status)

        if check.problem == INVALID:
            return refuse("Invalid credentials", "Invalid credentials", 401)
        if check.problem == DISABLED:
            return refuse("Account disabled", "Account disabled", 403)
        if not user["is_superuser"]:
            return refuse(
                "Not a superuser",
                "Access denied. Admin panel is only available for superuser accounts.",
                403,
            )

        from authmcp_gateway.auth.token_service import get_or_create_token
        from authmcp_gateway.auth.user_store import ADMIN

        access_token, _ = get_or_create_token(
            config.auth.sqlite_path,
            ADMIN,
            user["id"],
            user["username"],
            True,
            config.jwt,
            config.jwt.admin_token_expire_minutes,
            current_token=request.cookies.get("admin_token"),
        )

        # Update last login
        update_last_login(config.auth.sqlite_path, user["id"])

        record_auth_event(
            config.auth.sqlite_path,
            request,
            "admin_login",
            username,
            "Admin login successful",
            user,
            success=True,
        )

        logger.info(f"Admin logged in: {username}")

        # Set cookie and return success
        response = JSONResponse({"success": True, "username": username})

        set_admin_cookie(response, request, config, access_token)

        return response

    except Exception:
        logger.exception("Admin login error")
        return JSONResponse({"detail": "Login failed"}, status_code=500)


async def admin_logout(request: Request) -> Response:
    """Logout admin."""
    response = RedirectResponse(url="/admin/login", status_code=302)
    response.delete_cookie("admin_token")
    return response

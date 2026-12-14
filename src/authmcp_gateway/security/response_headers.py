"""Security headers OAuth 2.1 asks of an authorization server.

Pages must not be framed (clickjacking, OAuth 2.1 7.10), and responses that
carry tokens, codes or client secrets must not be cached (3.2.3).
"""

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

_NO_STORE_PATHS = frozenset(
    {
        "/authorize",
        "/oauth/token",
        "/auth/login",
        "/auth/refresh",
        "/auth/register",
        "/api/login",
        "/admin/api/login",
        "/account/token",
        "/account/rotate",
    }
)


class SecurityHeadersMiddleware:
    """Add the headers; the body and streaming are left alone."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                if headers.get("content-type", "").startswith("text/html"):
                    headers["X-Frame-Options"] = "DENY"
                    headers["Content-Security-Policy"] = "frame-ancestors 'none'"
                if path in _NO_STORE_PATHS or path.startswith("/oauth/register"):
                    headers["Cache-Control"] = "no-store"
                    headers["Pragma"] = "no-cache"
            await send(message)

        await self.app(scope, receive, send_with_headers)

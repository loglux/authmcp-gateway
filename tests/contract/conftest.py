"""Fixtures for the SDK contract tests (the official MCP Python SDK against this gateway).

The SDK is a development-only dependency used as an independent reference
implementation. Its client is pointed at the gateway (in-process, no sockets)
and its server stands in for a backend, so protocol behaviour is checked
against code that this project did not write. Skipped when `mcp` is absent.
"""

from __future__ import annotations

import contextlib

import httpx
import pytest

from authmcp_gateway.app import create_app
from authmcp_gateway.config import AppConfig, AuthConfig, JWTConfig, RateLimitConfig
from authmcp_gateway.mcp import proxy as proxy_mod
from authmcp_gateway.mcp import store

GATEWAY_URL = "http://gateway.test"
BACKEND_URL = "http://127.0.0.1:8000/mcp"
TOKEN = "contract-test-bearer-token"


def build_sdk_backend():
    """A small real MCP server (the SDK's own) used as the gateway's backend."""
    from mcp.server.mcpserver import MCPServer

    server = MCPServer("sdk-backend")

    @server.tool()
    def echo(text: str) -> str:
        """Echo the text back."""
        return f"echo:{text}"

    @server.tool(title="Add numbers")
    def add(a: int, b: int) -> int:
        """Add two numbers."""
        return a + b

    @server.resource("config://app", name="app-config")
    def app_config() -> str:
        """Static resource."""
        return "debug=false"

    @server.resource("notes://{note_id}", name="note")
    def note(note_id: str) -> str:
        """Resource template: any URI built from it is readable."""
        return f"note body {note_id}"

    @server.prompt()
    def greet(name: str) -> str:
        """Greeting prompt."""
        return f"Say hello to {name}"

    return server


@pytest.fixture(params=["sessions", "stateless"])
def sdk_backend_app(request):
    """The SDK backend as an ASGI app (start it with `running`).

    Run both ways: with legacy `Mcp-Session-Id` sessions and stateless, since
    the gateway meets both kinds of backend.
    """
    return build_sdk_backend().streamable_http_app(
        streamable_http_path="/mcp", stateless_http=request.param == "stateless"
    )


def running(app):
    """Run an ASGI app's lifespan for the duration of a test body.

    Entered inside the test (not in a fixture) because the SDK server's task
    group must be exited by the task that entered it.
    """
    return app.router.lifespan_context(app)


@pytest.fixture
def gateway_app(initialized_db, sdk_backend_app, monkeypatch):
    """The gateway, wired to the SDK backend instead of the network."""
    store.init_mcp_database(initialized_db)
    store.create_mcp_server(initialized_db, "sdk-backend", BACKEND_URL)

    real_async_client = httpx.AsyncClient

    def to_backend(*args, **kwargs):
        kwargs.pop("timeout", None)
        return real_async_client(transport=httpx.ASGITransport(app=sdk_backend_app), **kwargs)

    monkeypatch.setattr(proxy_mod.httpx, "AsyncClient", to_backend)

    config = AppConfig(
        jwt=JWTConfig(
            algorithm="HS256",
            secret_key="contract-test-secret-key-at-least-32-characters-long",
        ),
        auth=AuthConfig(sqlite_path=initialized_db, allow_registration=False, allow_dcr=False),
        rate_limit=RateLimitConfig(enabled=False),
        mcp_public_url=GATEWAY_URL,
        auth_required=True,
        static_bearer_tokens=[TOKEN],
    )
    return create_app(config)


@contextlib.asynccontextmanager
async def sdk_http_client(app, *, token: str | None = TOKEN):
    """An SDK-side HTTP client whose requests go straight into `app`."""
    import httpx2  # the SDK's HTTP client; installed with the SDK

    headers = {"Authorization": f"Bearer {token}"} if token else {}
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=app), base_url=GATEWAY_URL, headers=headers
    ) as client:
        yield client

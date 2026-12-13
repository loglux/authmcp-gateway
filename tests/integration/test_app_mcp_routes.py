"""The MCP endpoint's HTTP methods, through the real application.

Streamable HTTP: a GET on the MCP endpoint either opens a server-to-client
SSE stream or answers 405. This gateway never sends server-initiated
messages, so it answers 405.
"""

from __future__ import annotations

import httpx
import pytest

from authmcp_gateway.app import create_app
from authmcp_gateway.config import AppConfig, AuthConfig, JWTConfig, RateLimitConfig
from authmcp_gateway.mcp import store

TOKEN = "route-test-static-token"


@pytest.fixture
def client(initialized_db):
    store.init_mcp_database(initialized_db)
    config = AppConfig(
        jwt=JWTConfig(algorithm="HS256", secret_key="route-test-secret-key-at-least-32-characters"),
        auth=AuthConfig(sqlite_path=initialized_db, allow_registration=False, allow_dcr=False),
        rate_limit=RateLimitConfig(enabled=False),
        mcp_public_url="http://gateway.test",
        auth_required=True,
        static_bearer_tokens=[TOKEN],
    )
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app(config)), base_url="http://gateway.test"
    )


AUTH = {"Authorization": f"Bearer {TOKEN}"}


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/mcp", "/mcp/backend"])
async def test_get_on_the_mcp_endpoint_is_405(client, path):
    async with client:
        response = await client.get(
            path, headers={**AUTH, "Accept": "text/event-stream"}, timeout=10
        )

    assert response.status_code == 405
    assert "POST" in response.headers["allow"]


@pytest.mark.asyncio
async def test_get_without_a_token_still_starts_oauth(client):
    """Clients discover the authorization server from this 401."""
    async with client:
        response = await client.get("/mcp", timeout=10)

    assert response.status_code == 401
    assert "resource_metadata" in response.headers["www-authenticate"]


@pytest.mark.asyncio
async def test_old_sse_message_route_is_gone(client):
    async with client:
        response = await client.post(
            "/mcp/backend/messages",
            headers=AUTH,
            json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
        )

    assert response.status_code == 404


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["", "/mcp", "/mcp/backend"])
async def test_advertised_authorization_server_is_identical_to_its_issuer(client, path):
    """RFC 8414 3.3: a client compares the two character by character, and the
    official SDK refuses to log in over a single trailing slash."""
    async with client:
        resource = (await client.get(f"{path}/.well-known/oauth-protected-resource")).json()
        server = (await client.get("/.well-known/oauth-authorization-server")).json()

    assert resource["authorization_servers"] == [server["issuer"]]

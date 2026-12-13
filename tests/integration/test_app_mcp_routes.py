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


# RFC 9728 3.3: `resource` MUST be identical to the address the client uses, and
# to the one the metadata URL was built from.


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/mcp", "/mcp/backend"])
async def test_the_401_leads_to_metadata_naming_the_requested_address(client, path):
    async with client:
        refused = await client.post(path, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        challenge = refused.headers["www-authenticate"]
        metadata_url = challenge.split('resource_metadata="', 1)[1].split('"', 1)[0]
        metadata = (await client.get(metadata_url)).json()

    assert metadata_url == f"http://gateway.test/.well-known/oauth-protected-resource{path}"
    assert metadata["resource"] == f"http://gateway.test{path}"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "document, resource",
    [
        ("/.well-known/oauth-protected-resource", "http://gateway.test"),
        ("/.well-known/oauth-protected-resource/mcp", "http://gateway.test/mcp"),
        ("/.well-known/oauth-protected-resource/mcp/backend", "http://gateway.test/mcp/backend"),
        ("/mcp/.well-known/oauth-protected-resource", "http://gateway.test/mcp"),
        ("/mcp/backend/.well-known/oauth-protected-resource", "http://gateway.test/mcp/backend"),
    ],
)
async def test_each_metadata_document_names_its_own_resource(client, document, resource):
    async with client:
        metadata = (await client.get(document)).json()

    assert metadata["resource"] == resource


@pytest.mark.asyncio
async def test_a_server_name_cannot_break_out_of_the_challenge_header(client):
    async with client:
        refused = await client.post(
            "/mcp/a%22,%20error=%22x", json={"jsonrpc": "2.0", "id": 1, "method": "ping"}
        )

    assert refused.status_code == 401
    assert 'error="x' not in refused.headers["www-authenticate"]
    assert "/oauth-protected-resource/mcp/a%22" in refused.headers["www-authenticate"]

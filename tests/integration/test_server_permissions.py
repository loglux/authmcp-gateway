"""A user without permission for a server is refused with 403 at its address."""

from __future__ import annotations

import httpx
import pytest

from authmcp_gateway.app import create_app
from authmcp_gateway.auth.jwt_handler import create_access_token
from authmcp_gateway.auth.password import hash_password
from authmcp_gateway.auth.user_store import create_user
from authmcp_gateway.config import AppConfig, AuthConfig, JWTConfig, RateLimitConfig
from authmcp_gateway.mcp import store

PUBLIC_URL = "http://gateway.test"
PING = {"jsonrpc": "2.0", "id": 1, "method": "ping"}


@pytest.fixture
def config(initialized_db):
    store.init_mcp_database(initialized_db)
    return AppConfig(
        jwt=JWTConfig(
            algorithm="HS256",
            secret_key="permission-test-secret-key-at-least-32-characters",
            enforce_single_session=False,
        ),
        auth=AuthConfig(sqlite_path=initialized_db, allow_registration=False, allow_dcr=False),
        rate_limit=RateLimitConfig(enabled=False),
        mcp_public_url=PUBLIC_URL,
        auth_required=True,
    )


@pytest.fixture
def setup(config):
    """A user who may use "Open Server" but not "Closed-Server"."""
    db = config.auth.sqlite_path
    user_id = create_user(db, "alice", "alice@example.com", hash_password("unused"))
    store.create_mcp_server(db, "Open Server", "http://open.invalid/mcp")
    closed = store.create_mcp_server(db, "Closed-Server", "http://closed.invalid/mcp")
    store.set_user_mcp_permission(db, user_id, closed, can_access=False)
    token = create_access_token(user_id, "alice", False, config.jwt)
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app(config)), base_url=PUBLIC_URL
    )
    client.headers["Authorization"] = f"Bearer {token}"
    return client


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/mcp/closedserver", "/mcp/Closed-Server", "/mcp/closed_server/"])
async def test_a_forbidden_server_is_refused_with_403(setup, path):
    async with setup:
        response = await setup.post(path, json=PING)

    assert response.status_code == 403
    assert "www-authenticate" not in response.headers


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/mcp", "/mcp/openserver", "/mcp/nosuchserver"])
async def test_other_addresses_are_not_affected(setup, path):
    async with setup:
        response = await setup.post(path, json=PING)

    assert response.status_code != 403


@pytest.mark.asyncio
async def test_without_a_token_the_answer_is_still_401(setup):
    async with setup:
        del setup.headers["Authorization"]
        response = await setup.post("/mcp/closedserver", json=PING)

    assert response.status_code == 401

"""Every access token the gateway issues names the gateway as its audience.

The MCP authorization spec requires a server to reject tokens that were not
issued for it. Before it can require an audience, every issuing path has to
set one, and the MCP endpoints reject a token without it.
"""

from __future__ import annotations

import logging

import httpx
import jwt
import pytest

from authmcp_gateway.app import create_app
from authmcp_gateway.auth.jwt_handler import create_access_token
from authmcp_gateway.auth.password import hash_password
from authmcp_gateway.auth.user_store import create_user
from authmcp_gateway.config import AppConfig, AuthConfig, JWTConfig, RateLimitConfig
from authmcp_gateway.mcp import store

PUBLIC_URL = "http://gateway.test"
PASSWORD = "Correct-Horse-9!"
PING = {"jsonrpc": "2.0", "id": 1, "method": "ping"}


def _claims(token: str) -> dict:
    return jwt.decode(token, options={"verify_signature": False})


@pytest.fixture
def config(initialized_db):
    store.init_mcp_database(initialized_db)
    create_user(initialized_db, "alice", "alice@example.com", hash_password(PASSWORD))
    return AppConfig(
        jwt=JWTConfig(
            algorithm="HS256",
            secret_key="audience-test-secret-key-at-least-32-characters",
            enforce_single_session=False,
        ),
        auth=AuthConfig(sqlite_path=initialized_db, allow_registration=False, allow_dcr=False),
        rate_limit=RateLimitConfig(enabled=False),
        mcp_public_url=PUBLIC_URL,
        auth_required=True,
    )


@pytest.fixture
def client(config):
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app(config)), base_url=PUBLIC_URL
    )


def test_a_token_minted_without_an_explicit_audience_gets_the_gateway(config):
    token = create_access_token(1, "alice", False, config.jwt)

    assert _claims(token)["aud"] == PUBLIC_URL


def test_a_trailing_slash_in_the_public_url_is_not_part_of_the_audience(config):
    other = AppConfig(
        jwt=JWTConfig(algorithm="HS256", secret_key="k" * 40),
        auth=config.auth,
        rate_limit=config.rate_limit,
        mcp_public_url=PUBLIC_URL + "/",
    )

    assert other.jwt.audience == PUBLIC_URL


@pytest.mark.asyncio
async def test_password_login_and_refresh_issue_audience_bound_tokens(client):
    async with client:
        login = await client.post("/auth/login", json={"username": "alice", "password": PASSWORD})
        assert login.status_code == 200
        tokens = login.json()
        refreshed = await client.post(
            "/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
        )
        assert refreshed.status_code == 200
        response = await client.post(
            "/mcp",
            json=PING,
            headers={"Authorization": f"Bearer {refreshed.json()['access_token']}"},
        )

    assert _claims(tokens["access_token"])["aud"] == PUBLIC_URL
    assert _claims(refreshed.json()["access_token"])["aud"] == PUBLIC_URL
    assert response.status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("bound", [False, True], ids=["no-aud", "with-aud"])
async def test_tokens_without_an_audience_are_rejected_and_logged(client, config, caplog, bound):
    """The log line tells an operator why a client suddenly gets 401."""
    legacy = JWTConfig(algorithm="HS256", secret_key=config.jwt.secret_key)
    token = create_access_token(1, "alice", False, config.jwt if bound else legacy)

    async with client:
        with caplog.at_level(logging.INFO, logger="authmcp_gateway.middleware"):
            response = await client.post(
                "/mcp", json=PING, headers={"Authorization": f"Bearer {token}"}
            )

    lines = [r.getMessage() for r in caplog.records if "MCP-TOKEN" in r.getMessage()]
    assert response.status_code == (200 if bound else 401)
    assert lines == ([] if bound else ["MCP-TOKEN no-audience user_id=1 client_id=None"])
    assert token not in caplog.text


@pytest.mark.asyncio
async def test_a_token_for_one_server_opens_only_that_server(client, config):
    token = create_access_token(1, "alice", False, config.jwt, audience=f"{PUBLIC_URL}/mcp/rag")
    headers = {"Authorization": f"Bearer {token}"}

    async with client:
        own = await client.post("/mcp/rag", json=PING, headers=headers)
        other = await client.post("/mcp/whatsapp", json=PING, headers=headers)
        everything = await client.post("/mcp", json=PING, headers=headers)

    assert own.status_code != 401
    assert other.status_code == 401
    assert everything.status_code == 401


@pytest.mark.asyncio
async def test_a_token_issued_to_a_client_does_not_open_the_admin_api(client, config):
    """An MCP client signed in as an admin gets MCP access, not the admin panel."""
    admin_id = create_user(
        config.auth.sqlite_path,
        "root",
        "root@example.com",
        hash_password(PASSWORD),
        is_superuser=True,
    )
    own = create_access_token(admin_id, "root", True, config.jwt)
    given_away = create_access_token(
        admin_id, "root", True, config.jwt, client_id="https://client.example/m.json"
    )

    async with client:
        refused = await client.get(
            "/admin/api/users", headers={"Authorization": f"Bearer {given_away}"}
        )
        allowed = await client.get("/admin/api/users", headers={"Authorization": f"Bearer {own}"})

    assert refused.status_code == 401
    assert allowed.status_code == 200

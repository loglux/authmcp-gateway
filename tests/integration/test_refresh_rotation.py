"""OAuth refresh: a new refresh token each time, bound to its client.

OAuth 2.1 4.3 and the MCP authorization spec: refresh tokens of public clients
are rotated, a token is only good for the client it was issued to, and a
confidential client authenticates.
"""

from __future__ import annotations

import base64

import httpx
import jwt
import pytest

from authmcp_gateway.app import create_app
from authmcp_gateway.auth.client_store import create_oauth_client
from authmcp_gateway.auth.password import hash_password
from authmcp_gateway.auth.user_store import create_user
from authmcp_gateway.config import AppConfig, AuthConfig, JWTConfig, RateLimitConfig
from authmcp_gateway.db import get_db
from authmcp_gateway.mcp import store

PUBLIC_URL = "http://gateway.test"
PASSWORD = "Correct-Horse-9!"
CLIENT = "https://client.example/metadata.json"


@pytest.fixture
def config(initialized_db):
    store.init_mcp_database(initialized_db)
    create_user(initialized_db, "alice", "alice@example.com", hash_password(PASSWORD))
    return AppConfig(
        jwt=JWTConfig(
            algorithm="HS256",
            secret_key="rotation-test-secret-key-at-least-32-characters",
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


async def _sign_in(client, client_id=CLIENT) -> str:
    form = {"grant_type": "password", "username": "alice", "password": PASSWORD}
    if client_id:
        form["client_id"] = client_id
    response = await client.post("/oauth/token", data=form)
    assert response.status_code == 200, response.text
    return response.json()["refresh_token"]


async def _refresh(client, token, client_id=CLIENT, **kwargs):
    form = {"grant_type": "refresh_token", "refresh_token": token}
    if client_id:
        form["client_id"] = client_id
    form.update(kwargs.pop("form", {}))
    return await client.post("/oauth/token", data=form, **kwargs)


def _age_rotations(config) -> None:
    """As if the grace period for parallel refreshes had passed."""
    with get_db(config.auth.sqlite_path) as conn:
        conn.execute(
            "UPDATE refresh_tokens SET rotated_at = '2000-01-01T00:00:00+00:00' "
            "WHERE rotated_at IS NOT NULL"
        )


@pytest.mark.asyncio
async def test_each_refresh_returns_a_new_refresh_token(client):
    async with client:
        first = await _sign_in(client)
        response = await _refresh(client, first)
        second = response.json()["refresh_token"]
        again = await _refresh(client, second)

    assert response.status_code == 200
    assert second != first
    assert again.status_code == 200
    assert again.json()["refresh_token"] not in (first, second)


@pytest.mark.asyncio
async def test_a_parallel_refresh_with_the_old_token_still_works(client):
    async with client:
        first = await _sign_in(client)
        await _refresh(client, first)
        response = await _refresh(client, first)

    assert response.status_code == 200


@pytest.mark.asyncio
async def test_reusing_a_spent_token_ends_the_whole_sign_in(client, config):
    """A token used twice means somebody has a copy: nothing from it survives."""
    async with client:
        first = await _sign_in(client)
        second = (await _refresh(client, first)).json()["refresh_token"]
        other_sign_in = await _sign_in(client)
        _age_rotations(config)
        reused = await _refresh(client, first)
        heir = await _refresh(client, second)
        unrelated = await _refresh(client, other_sign_in)

    assert (reused.status_code, reused.json()["error"]) == (400, "invalid_grant")
    assert heir.status_code == 400
    assert unrelated.status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("presented", ["https://other.example/metadata.json", None])
async def test_a_token_is_good_only_for_its_client(client, presented):
    async with client:
        token = await _sign_in(client)
        response = await _refresh(client, token, client_id=presented)
        owner = await _refresh(client, token)

    assert (response.status_code, response.json()["error"]) == (400, "invalid_grant")
    assert owner.status_code == 200


@pytest.mark.asyncio
async def test_a_token_from_before_rotation_binds_to_its_first_user(client):
    """Stored tokens carry no client yet; they must keep working."""
    async with client:
        legacy = await _sign_in(client, client_id=None)
        first = await _refresh(client, legacy)
        stranger = await _refresh(
            client, first.json()["refresh_token"], client_id="https://other.example/m.json"
        )

    assert first.status_code == 200
    assert stranger.status_code == 400


@pytest.mark.asyncio
async def test_a_confidential_client_has_to_authenticate(client, config):
    registered = create_oauth_client(
        config.auth.sqlite_path,
        {
            "redirect_uris": ["https://app.example/cb"],
            "token_endpoint_auth_method": "client_secret_basic",
        },
        f"{PUBLIC_URL}/oauth/register",
    )
    client_id, secret = registered["client_id"], registered["client_secret"]
    basic = base64.b64encode(f"{client_id}:{secret}".encode()).decode()

    async with client:
        token = await _sign_in(client, client_id=client_id)
        without = await _refresh(client, token, client_id=client_id)
        with_secret = await _refresh(
            client, token, client_id=None, headers={"Authorization": f"Basic {basic}"}
        )

    assert (without.status_code, without.json()["error"]) == (401, "invalid_client")
    assert with_secret.status_code == 200


@pytest.mark.asyncio
async def test_the_own_refresh_endpoint_refuses_an_oauth_clients_token(client):
    """/auth/refresh neither rotates nor checks the client, so it takes only the
    gateway's own sign-ins."""
    async with client:
        oauth_token = await _sign_in(client)
        own = (
            await client.post("/auth/login", json={"username": "alice", "password": PASSWORD})
        ).json()["refresh_token"]
        refused = await client.post("/auth/refresh", json={"refresh_token": oauth_token})
        accepted = await client.post("/auth/refresh", json={"refresh_token": own})

    assert refused.status_code == 401
    assert accepted.status_code == 200


@pytest.mark.asyncio
async def test_the_audience_survives_a_refresh(client, config):
    async with client:
        token = await _sign_in(client)
        with get_db(config.auth.sqlite_path) as conn:
            conn.execute("UPDATE refresh_tokens SET audience = ?", (f"{PUBLIC_URL}/mcp",))
        response = await _refresh(client, token)
        again = await _refresh(client, response.json()["refresh_token"])

    for answer in (response, again):
        claims = jwt.decode(answer.json()["access_token"], options={"verify_signature": False})
        assert claims["aud"] == f"{PUBLIC_URL}/mcp"


@pytest.mark.asyncio
async def test_logout_also_ends_a_token_spent_a_moment_ago(client):
    async with client:
        login = (
            await client.post("/auth/login", json={"username": "alice", "password": PASSWORD})
        ).json()
        rotated = await _refresh(client, login["refresh_token"], client_id=None)
        newest = rotated.json()["refresh_token"]
        out = await client.post(
            "/auth/logout",
            json={"access_token": login["access_token"], "refresh_token": newest},
        )
        old = await _refresh(client, login["refresh_token"], client_id=None)
        current = await _refresh(client, newest, client_id=None)

    assert out.status_code == 200
    assert old.status_code == 400
    assert current.status_code == 400

"""The account page of an ordinary user: its token, rotation and server list."""

from __future__ import annotations

import httpx
import pytest

from authmcp_gateway.app import create_app
from authmcp_gateway.auth.password import hash_password
from authmcp_gateway.auth.user_store import create_user, update_user_status
from authmcp_gateway.config import AppConfig, AuthConfig, JWTConfig, RateLimitConfig
from authmcp_gateway.mcp import store

PUBLIC_URL = "http://gateway.test"
PASSWORD = "Correct-Horse-9!"
CALLS = [("GET", "/account/token"), ("POST", "/account/rotate"), ("GET", "/account/info")]


@pytest.fixture
def config(initialized_db):
    store.init_mcp_database(initialized_db)
    store.create_mcp_server(initialized_db, name="Home Assistant", url="http://ha.test/mcp")
    create_user(initialized_db, "alice", "alice@example.com", hash_password(PASSWORD))
    return AppConfig(
        jwt=JWTConfig(algorithm="HS256", secret_key="account-test-secret-key-32-characters!!"),
        auth=AuthConfig(sqlite_path=initialized_db, allow_registration=False, allow_dcr=False),
        rate_limit=RateLimitConfig(enabled=False),
        mcp_public_url=PUBLIC_URL,
        auth_required=True,
    )


async def _add_csrf_header(request: httpx.Request) -> None:
    for part in request.headers.get("cookie", "").split("; "):
        if part.startswith("csrf_token="):
            request.headers["X-CSRF-Token"] = part.split("=", 1)[1]


@pytest.fixture
def client(config):
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app(config)),
        base_url=PUBLIC_URL,
        event_hooks={"request": [_add_csrf_header]},
    )


async def _sign_in(client) -> str:
    response = await client.post("/api/login", json={"username": "alice", "password": PASSWORD})
    assert response.status_code == 200, response.text
    await client.get("/account")  # the page hands out the CSRF cookie
    return response.cookies["user_token"]


async def test_the_page_shows_the_signed_in_user_their_token_and_servers(client):
    token = await _sign_in(client)

    page = await client.get("/account")
    shown = await client.get("/account/token")
    info = (await client.get("/account/info")).json()

    assert page.status_code == 200 and "alice" in page.text
    assert shown.json() == {"access_token": token}
    assert shown.cookies["user_token"] == token
    assert info["username"] == "alice" and info["expires_in_seconds"] > 0
    assert [s["endpoint"] for s in info["servers"]] == [f"{PUBLIC_URL}/mcp/homeassistant"]


async def test_rotating_ends_the_old_token(client):
    old = await _sign_in(client)

    rotated = await client.post("/account/rotate")
    new = rotated.json()["access_token"]
    client.cookies.set("user_token", old)
    refused = await client.get("/account/token")

    assert new != old and rotated.cookies["user_token"] == new
    assert (refused.status_code, refused.json()) == (401, {"detail": "Token revoked"})


@pytest.mark.parametrize("method,path", CALLS)
async def test_without_a_valid_token_nothing_is_given(client, config, method, path):
    await _sign_in(client)
    csrf = client.cookies["csrf_token"]

    client.cookies.clear()
    client.cookies.set("csrf_token", csrf)
    nobody = await client.request(method, path)
    client.cookies.set("user_token", "not-a-token")
    forged = await client.request(method, path)

    assert (nobody.status_code, nobody.json()) == (401, {"detail": "Not authenticated"})
    assert (forged.status_code, forged.json()) == (401, {"detail": "Invalid or expired token"})


@pytest.mark.parametrize("method,path", CALLS)
async def test_a_disabled_user_is_refused(client, config, method, path):
    await _sign_in(client)
    update_user_status(config.auth.sqlite_path, 1, False)

    response = await client.request(method, path)

    assert response.status_code == 401
    assert (await client.get("/account")).status_code == 302

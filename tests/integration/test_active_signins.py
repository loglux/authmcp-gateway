"""The admin sees who is signed in and can end a sign-in at once."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import httpx
import pytest

from authmcp_gateway.app import create_app
from authmcp_gateway.auth.client_store import create_oauth_client
from authmcp_gateway.auth.jwt_handler import create_access_token
from authmcp_gateway.auth.password import hash_password
from authmcp_gateway.auth.user_store import create_user
from authmcp_gateway.config import AppConfig, AuthConfig, JWTConfig, RateLimitConfig
from authmcp_gateway.mcp import store

PUBLIC_URL = "http://gateway.test"
PASSWORD = "Correct-Horse-9!"
CLIENT = "https://client.example/metadata.json"
PING = {"jsonrpc": "2.0", "id": 1, "method": "ping"}


@pytest.fixture
def config(initialized_db):
    store.init_mcp_database(initialized_db)
    create_user(initialized_db, "alice", "alice@example.com", hash_password(PASSWORD))
    create_user(
        initialized_db, "root", "root@example.com", hash_password(PASSWORD), is_superuser=True
    )
    return AppConfig(
        jwt=JWTConfig(
            algorithm="HS256",
            secret_key="signins-test-secret-key-at-least-32-characters",
            enforce_single_session=False,
        ),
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
def app(config):
    # Several sign-ins at once, as on an installation without single-session
    settings = Path(config.auth.sqlite_path).parent / "auth_settings.json"
    settings.write_text(json.dumps({"jwt": {"enforce_single_session": False}}))
    return create_app(config)


@pytest.fixture
def client(app):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=PUBLIC_URL)


@pytest.fixture
def admin(app, config):
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url=PUBLIC_URL,
        event_hooks={"request": [_add_csrf_header]},
    )
    client.cookies.set("admin_token", create_access_token(2, "root", True, config.jwt))
    return client


async def _sign_in(client, client_id=CLIENT) -> dict:
    response = await client.post(
        "/oauth/token",
        data={
            "grant_type": "password",
            "username": "alice",
            "password": PASSWORD,
            "client_id": client_id,
        },
    )
    assert response.status_code == 200, response.text
    return response.json()


async def _refresh(client, token, client_id=CLIENT):
    return await client.post(
        "/oauth/token",
        data={"grant_type": "refresh_token", "refresh_token": token, "client_id": client_id},
    )


async def _list(admin) -> list:
    response = await admin.get("/admin/api/sessions")
    assert response.status_code == 200, response.text
    return response.json()["sessions"]


async def _ping(client, token):
    return await client.post("/mcp", json=PING, headers={"Authorization": f"Bearer {token}"})


@pytest.mark.asyncio
async def test_one_line_per_sign_in_however_often_it_is_renewed(client, admin):
    async with client, admin:
        first = await _sign_in(client)
        await _refresh(client, first["refresh_token"])
        sessions = await _list(admin)

    assert len(sessions) == 1
    session = sessions[0]
    assert session["username"] == "alice"
    assert session["client_id"] == CLIENT
    assert session["client_name"] == "client.example"
    assert session["renewed_at"] >= session["signed_in_at"]
    assert session["expires_at"] > session["renewed_at"]
    assert "token_hash" not in session


@pytest.mark.asyncio
async def test_a_registered_client_is_shown_by_its_name(client, admin, config):
    registered = create_oauth_client(
        config.auth.sqlite_path,
        {"redirect_uris": ["https://app.example/cb"], "client_name": "My Editor"},
        f"{PUBLIC_URL}/oauth/register",
    )
    async with client, admin:
        await _sign_in(client, client_id=registered["client_id"])
        sessions = await _list(admin)

    assert sessions[0]["client_name"] == "My Editor"


@pytest.mark.asyncio
async def test_ending_a_sign_in_cuts_access_at_once(client, admin):
    """Every access token of the sign-in stops working, not only renewal."""
    async with client, admin:
        first = await _sign_in(client)
        second = (await _refresh(client, first["refresh_token"])).json()
        other = await _sign_in(client, client_id="https://other.example/m.json")
        session = next(s for s in await _list(admin) if s["client_id"] == CLIENT)
        assert (await _ping(client, first["access_token"])).status_code == 200

        ended = await admin.post(f"/admin/api/sessions/{session['id']}/revoke")

        first_access = await _ping(client, first["access_token"])
        second_access = await _ping(client, second["access_token"])
        renewal = await _refresh(client, second["refresh_token"])
        untouched = await _ping(client, other["access_token"])
        left = await _list(admin)

    assert ended.status_code == 200
    assert first_access.status_code == 401
    assert second_access.status_code == 401
    assert renewal.status_code == 400
    assert untouched.status_code == 200
    assert [s["client_id"] for s in left] == ["https://other.example/m.json"]


@pytest.mark.asyncio
async def test_access_issued_by_the_own_refresh_endpoint_is_cut_too(client, admin):
    async with client, admin:
        login = (
            await client.post("/auth/login", json={"username": "alice", "password": PASSWORD})
        ).json()
        renewed = (
            await client.post("/auth/refresh", json={"refresh_token": login["refresh_token"]})
        ).json()
        session = (await _list(admin))[0]
        await admin.post(f"/admin/api/sessions/{session['id']}/revoke")
        response = await _ping(client, renewed["access_token"])

    assert session["client_id"] is None
    assert response.status_code == 401


@pytest.mark.asyncio
async def test_a_sign_in_from_before_families_can_be_ended(client, admin, config):
    """Older rows have no family and no record of their access tokens."""
    async with client, admin:
        tokens = await _sign_in(client)
        with sqlite3.connect(config.auth.sqlite_path) as conn:
            conn.execute("UPDATE refresh_tokens SET family_id = NULL")
            conn.execute("DELETE FROM session_tokens")
        session = (await _list(admin))[0]
        ended = await admin.post(f"/admin/api/sessions/{session['id']}/revoke")
        renewal = await _refresh(client, tokens["refresh_token"])

    assert session["cuts_access"] is False
    assert ended.status_code == 200
    assert renewal.status_code == 400


@pytest.mark.asyncio
async def test_only_an_administrator_may_look(client, config):
    async with client:
        anonymous = await client.get("/admin/api/sessions")
        client.cookies.set("admin_token", create_access_token(1, "alice", False, config.jwt))
        plain_user = await client.get("/admin/api/sessions")

    assert anonymous.status_code == 401
    assert plain_user.status_code == 403


@pytest.mark.asyncio
async def test_ending_an_unknown_sign_in_is_404(admin):
    async with admin:
        await _list(admin)
        response = await admin.post("/admin/api/sessions/nope/revoke")

    assert response.status_code == 404

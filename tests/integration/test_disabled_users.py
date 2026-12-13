"""A disabled or deleted user loses access at once, not when the token expires."""

from __future__ import annotations

import httpx
import pytest

from authmcp_gateway.app import create_app
from authmcp_gateway.auth.jwt_handler import create_access_token
from authmcp_gateway.auth.password import hash_password
from authmcp_gateway.auth.user_store import create_user, delete_user, update_user_status
from authmcp_gateway.config import AppConfig, AuthConfig, JWTConfig, RateLimitConfig
from authmcp_gateway.db import get_db
from authmcp_gateway.mcp import store

PUBLIC_URL = "http://gateway.test"
PASSWORD = "Correct-Horse-9!"
PING = {"jsonrpc": "2.0", "id": 1, "method": "ping"}


@pytest.fixture
def config(initialized_db):
    store.init_mcp_database(initialized_db)
    return AppConfig(
        jwt=JWTConfig(
            algorithm="HS256",
            secret_key="disabled-user-test-secret-key-at-least-32-characters",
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


def _user(config, name: str, superuser: bool) -> int:
    return create_user(
        config.auth.sqlite_path,
        name,
        f"{name}@example.com",
        hash_password(PASSWORD),
        is_superuser=superuser,
    )


def _token(config, user_id: int, superuser: bool) -> str:
    return create_access_token(user_id, "someone", superuser, config.jwt)


def _disable(config, user_id: int) -> None:
    update_user_status(config.auth.sqlite_path, user_id, False)


def _delete(config, user_id: int) -> None:
    delete_user(config.auth.sqlite_path, user_id)


@pytest.mark.asyncio
@pytest.mark.parametrize("remove", [_disable, _delete], ids=["disabled", "deleted"])
@pytest.mark.parametrize("path", ["/mcp", "/mcp/backend"])
async def test_the_mcp_endpoint_refuses_the_token(client, config, remove, path):
    user_id = _user(config, "alice", False)
    headers = {"Authorization": f"Bearer {_token(config, user_id, False)}"}

    async with client:
        before = await client.post(path, json=PING, headers=headers)
        remove(config, user_id)
        after = await client.post(path, json=PING, headers=headers)

    assert before.status_code != 401
    assert after.status_code == 401


@pytest.mark.asyncio
@pytest.mark.parametrize("remove", [_disable, _delete], ids=["disabled", "deleted"])
async def test_the_admin_panel_refuses_the_token(client, config, remove):
    _user(config, "root", True)
    user_id = _user(config, "admin2", True)
    client.cookies.set("admin_token", _token(config, user_id, True))

    async with client:
        before = await client.get("/admin/api/users")
        remove(config, user_id)
        after = await client.get("/admin/api/users")

    assert before.status_code == 200
    assert after.status_code == 401


@pytest.mark.asyncio
async def test_a_demoted_admin_is_no_longer_an_admin(client, config):
    """The token still says superuser; the database is what counts."""
    _user(config, "root", True)
    user_id = _user(config, "admin2", True)
    client.cookies.set("admin_token", _token(config, user_id, True))
    with get_db(config.auth.sqlite_path) as conn:
        conn.execute("UPDATE users SET is_superuser = 0 WHERE id = ?", (user_id,))

    async with client:
        response = await client.get("/admin/api/users")

    assert response.status_code == 403


@pytest.mark.asyncio
@pytest.mark.parametrize("remove", [_disable, _delete], ids=["disabled", "deleted"])
async def test_the_account_portal_refuses_the_token(client, config, remove):
    user_id = _user(config, "alice", False)
    client.cookies.set("user_token", _token(config, user_id, False))

    async with client:
        before = await client.get("/account/info")
        remove(config, user_id)
        after = await client.get("/account/info")
        page = await client.get("/account")

    assert before.status_code == 200
    assert after.status_code == 401
    assert page.status_code == 302


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path, superuser", [("/admin/api/login", True), ("/api/login", False)], ids=["admin", "user"]
)
async def test_a_disabled_user_cannot_sign_in(client, config, path, superuser):
    _disable(config, _user(config, "alice", superuser))

    async with client:
        response = await client.post(path, json={"username": "alice", "password": PASSWORD})

    assert response.status_code in (401, 403)
    assert "set-cookie" not in response.headers or "_token=ey" not in response.headers["set-cookie"]

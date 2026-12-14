"""Every place that asks for a password checks it the same way."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from urllib.parse import urlencode

import httpx
import pytest

from authmcp_gateway import rate_limiter
from authmcp_gateway.app import create_app
from authmcp_gateway.auth.client_store import create_oauth_client
from authmcp_gateway.auth.password import hash_password
from authmcp_gateway.auth.user_store import create_user
from authmcp_gateway.config import AppConfig, AuthConfig, JWTConfig, RateLimitConfig
from authmcp_gateway.mcp import store

PUBLIC_URL = "http://gateway.test"
PASSWORD = "Correct-Horse-9!"
LIMIT = 3


@pytest.fixture
def client(initialized_db, monkeypatch):
    monkeypatch.setattr(rate_limiter, "_rate_limiter", None)
    store.init_mcp_database(initialized_db)
    create_user(initialized_db, "alice", "alice@example.com", hash_password(PASSWORD))
    create_user(
        initialized_db, "root", "root@example.com", hash_password(PASSWORD), is_superuser=True
    )
    config = AppConfig(
        jwt=JWTConfig(algorithm="HS256", secret_key="signin-test-secret-key-of-32-characters!"),
        auth=AuthConfig(sqlite_path=initialized_db, allow_registration=False, allow_dcr=False),
        rate_limit=RateLimitConfig(enabled=True, login_limit=LIMIT, login_window=60),
        mcp_public_url=PUBLIC_URL,
        auth_required=True,
    )
    # the app takes its limits from the settings file the admin panel writes
    Path(initialized_db).parent.joinpath("auth_settings.json").write_text(
        json.dumps({"rate_limit": {"login_limit": LIMIT, "login_window": 60}})
    )
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=create_app(config)), base_url=PUBLIC_URL
    )
    client.db_path = initialized_db
    return client


def _attempt(path: str, username: str, password: str) -> dict:
    """The request each sign-in expects."""
    if path == "/oauth/token":
        return {
            "data": {
                "grant_type": "password",
                "username": username,
                "password": password,
                "client_id": "https://client.example/metadata.json",
            }
        }
    return {"json": {"username": username, "password": password}}


def _consent(client) -> str:
    """The address the consent form of a registered client posts to."""
    registered = create_oauth_client(
        client.db_path,
        {"redirect_uris": ["https://client.example/cb"], "client_name": "Editor"},
        f"{PUBLIC_URL}/oauth/register",
    )
    query = {
        "response_type": "code",
        "client_id": registered["client_id"],
        "redirect_uri": "https://client.example/cb",
        "code_challenge": "c" * 43,
        "code_challenge_method": "S256",
    }
    return f"/authorize?{urlencode(query)}"


@pytest.mark.parametrize(
    "path", ["/auth/login", "/oauth/token", "/authorize", "/admin/api/login", "/api/login"]
)
async def test_password_guessing_is_stopped(client, path):
    url = _consent(client) if path == "/authorize" else path
    form = {"data": {"username": "alice", "password": "wrong"}}
    wrong = form if path == "/authorize" else _attempt(path, "alice", "wrong")
    for _ in range(LIMIT):
        response = await client.post(url, **wrong)
        assert response.status_code != 429, "stopped too early"
    with sqlite3.connect(client.db_path) as db:
        checked = db.execute("SELECT COUNT(*) FROM auth_audit_log WHERE username = 'alice'")
        assert checked.fetchone()[0] == LIMIT, "the requests never reached the password check"

    response = await client.post(url, **wrong)

    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0


async def test_inventing_addresses_does_not_reset_the_limit(client):
    # through a proxy the attacker controls only what stands before the appended address
    for number in range(LIMIT + 1):
        response = await client.post(
            "/api/login",
            headers={"X-Forwarded-For": f"10.0.0.{number}, 203.0.113.5"},
            **_attempt("", "alice", "wrong"),
        )

    assert response.status_code == 429


async def test_admin_sign_in_does_not_tell_which_users_exist(client):
    real = await client.post("/admin/api/login", **_attempt("", "alice", "wrong"))
    invented = await client.post("/admin/api/login", **_attempt("", "nobody", "wrong"))

    assert (real.status_code, real.json()) == (invented.status_code, invented.json())
    assert real.status_code == 401


async def test_admin_sign_in_still_refuses_an_ordinary_user(client):
    response = await client.post("/admin/api/login", **_attempt("", "alice", PASSWORD))

    assert response.status_code == 403
    assert "admin_token" not in response.cookies


def test_passwords_are_checked_in_one_place():
    package = Path(__file__).parents[2] / "src" / "authmcp_gateway"
    callers = [
        str(path.relative_to(package))
        for path in package.rglob("*.py")
        if "verify_password_with_rehash(" in path.read_text() and path.name != "password.py"
    ]
    assert callers == ["auth/signin.py"]

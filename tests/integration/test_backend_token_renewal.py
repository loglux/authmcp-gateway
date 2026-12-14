"""The gateway renews a backend's access token with a refresh token.

The backend and its authorization server are faked at the HTTP transport, so
the whole path runs: the admin API, storage, the token request and the retry
after a 401.
"""

from __future__ import annotations

import base64
import json
from urllib.parse import parse_qs

import httpx
import pytest

from authmcp_gateway.app import create_app
from authmcp_gateway.auth.jwt_handler import create_access_token
from authmcp_gateway.auth.password import hash_password
from authmcp_gateway.auth.user_store import create_user
from authmcp_gateway.config import AppConfig, AuthConfig, JWTConfig, RateLimitConfig
from authmcp_gateway.db import get_db
from authmcp_gateway.mcp import store
from authmcp_gateway.mcp.health import HealthChecker
from authmcp_gateway.mcp.proxy import McpProxy
from authmcp_gateway.mcp.token_manager import get_token_manager, initialize_token_manager

PUBLIC_URL = "http://gateway.test"
BACKEND = "https://backend.example.com/mcp"


class FakeBackend:
    """An MCP server that accepts only the newest access token, and the
    authorization server that hands them out."""

    def __init__(self):
        self.refresh_token = "refresh-1"
        self.access_token = None
        self.issued = 0
        self.token_requests: list[tuple[str, dict, str]] = []
        self.basic_auth_supported = True
        self.rotate = True

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/token"):
            return self._token(request)
        return self._mcp(request)

    def _token(self, request: httpx.Request) -> httpx.Response:
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        authorization = request.headers.get("authorization", "")
        self.token_requests.append((str(request.url), form, authorization))
        if authorization and not self.basic_auth_supported:
            return httpx.Response(401, json={"error": "invalid_client"})
        if form.get("refresh_token") != self.refresh_token:
            return httpx.Response(
                400, json={"error": "invalid_grant", "error_description": "unknown refresh token"}
            )
        self.issued += 1
        self.access_token = f"access-{self.issued}"
        body = {"access_token": self.access_token, "expires_in": 3600}
        if self.rotate:
            self.refresh_token = body["refresh_token"] = f"refresh-{self.issued + 1}"
        return httpx.Response(200, json=body)

    def _mcp(self, request: httpx.Request) -> httpx.Response:
        if request.headers.get("authorization") != f"Bearer {self.access_token}":
            return httpx.Response(401)
        message = json.loads(request.content)
        if "id" not in message:
            return httpx.Response(202)
        if message["method"] == "initialize":
            result = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}}
        else:
            result = {"tools": [{"name": "echo", "inputSchema": {"type": "object"}}]}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": message["id"], "result": result})


@pytest.fixture
def backend(monkeypatch):
    fake = FakeBackend()
    real_client = httpx.AsyncClient

    def client(*args, **kwargs):
        kwargs.setdefault("transport", httpx.MockTransport(fake))
        return real_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", client)
    return fake


@pytest.fixture
def config(initialized_db):
    store.init_mcp_database(initialized_db)
    config = AppConfig(
        jwt=JWTConfig(
            algorithm="HS256",
            secret_key="renewal-test-secret-key-at-least-32-characters",
            enforce_single_session=False,
        ),
        auth=AuthConfig(sqlite_path=initialized_db, allow_registration=False, allow_dcr=False),
        rate_limit=RateLimitConfig(enabled=False),
        mcp_public_url=PUBLIC_URL,
        auth_required=True,
    )
    return config


async def _add_csrf_header(request: httpx.Request) -> None:
    """What the admin pages do: repeat the CSRF cookie in a header."""
    for part in request.headers.get("cookie", "").split("; "):
        if part.startswith("csrf_token="):
            request.headers["X-CSRF-Token"] = part.split("=", 1)[1]


@pytest.fixture
def admin(config, backend):
    app = create_app(config)
    initialize_token_manager(config.auth.sqlite_path)
    user_id = create_user(
        config.auth.sqlite_path,
        "root",
        "root@example.com",
        hash_password("unused"),
        is_superuser=True,
    )
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url=PUBLIC_URL,
        event_hooks={"request": [_add_csrf_header]},
    )
    client.cookies.set("admin_token", create_access_token(user_id, "root", True, config.jwt))
    return client


def _new_server(**extra) -> dict:
    return {
        "name": "Cloud",
        "url": BACKEND,
        "auth_type": "bearer",
        "refresh_token": "refresh-1",
        **extra,
    }


def _row(config, server_id: int) -> dict:
    with get_db(config.auth.sqlite_path) as conn:
        return dict(conn.execute("SELECT * FROM mcp_servers WHERE id = ?", (server_id,)).fetchone())


def _server(config, server_id: int) -> dict:
    server = store.get_mcp_server(config.auth.sqlite_path, server_id)
    assert server is not None
    return server


async def _create(admin, **extra) -> dict:
    await admin.get("/admin/api/mcp-servers")
    response = await admin.post("/admin/api/mcp-servers", json=_new_server(**extra))
    assert response.status_code == 200, response.text
    return response.json()


@pytest.mark.asyncio
async def test_saving_a_refresh_token_fetches_an_access_token_at_once(admin, config, backend):
    async with admin:
        created = await _create(admin)

    assert created["renewal"] == {"ok": True, "error": None}
    server = _server(config, created["id"])
    assert server["auth_token"] == "access-1"
    assert server["token_expires_at"]
    url, form, authorization = backend.token_requests[0]
    assert url == "https://backend.example.com/oauth/token"
    assert form == {
        "grant_type": "refresh_token",
        "refresh_token": "refresh-1",
        "resource": BACKEND,
    }
    assert authorization == ""


@pytest.mark.asyncio
async def test_secrets_are_stored_encrypted_and_never_listed(admin, config, backend):
    async with admin:
        created = await _create(admin, oauth_client_id="gateway", oauth_client_secret="s3cret")
        listed = await admin.get("/admin/api/mcp-servers")

    row = _row(config, created["id"])
    for secret in ("access-1", "refresh-1", "refresh-2", "s3cret"):
        assert secret not in json.dumps(row, default=str)
        assert secret not in listed.text
    server = listed.json()["servers"][0]
    assert server["has_refresh_token"] is True
    assert server["has_client_secret"] is True
    assert server["oauth_client_id"] == "gateway"
    assert not {"auth_token", "refresh_token_hash", "refresh_token_encrypted"} & set(server)


@pytest.mark.asyncio
async def test_a_rotated_refresh_token_is_used_next_time(admin, config, backend):
    async with admin:
        created = await _create(admin)

    ok, error = await get_token_manager().refresh_server_token(created["id"])

    assert (ok, error) == (True, None)
    assert backend.token_requests[1][1]["refresh_token"] == "refresh-2"
    assert _server(config, created["id"])["auth_token"] == "access-2"


@pytest.mark.asyncio
async def test_a_confidential_client_authenticates_with_basic(admin, backend):
    async with admin:
        await _create(admin, oauth_client_id="gate way", oauth_client_secret="s3:cret")

    _, form, authorization = backend.token_requests[0]
    assert base64.b64decode(authorization.split()[1]).decode() == "gate+way:s3%3Acret"
    assert "client_secret" not in form


@pytest.mark.asyncio
async def test_a_server_that_only_takes_the_body_still_works(admin, backend):
    backend.basic_auth_supported = False
    async with admin:
        created = await _create(admin, oauth_client_id="gateway", oauth_client_secret="s3cret")

    assert created["renewal"]["ok"] is True
    _, form, authorization = backend.token_requests[1]
    assert authorization == ""
    assert (form["client_id"], form["client_secret"]) == ("gateway", "s3cret")


@pytest.mark.asyncio
async def test_a_public_client_names_itself(admin, backend):
    async with admin:
        await _create(admin, oauth_client_id="public-app")

    assert backend.token_requests[0][1]["client_id"] == "public-app"


@pytest.mark.asyncio
async def test_the_token_endpoint_may_be_on_another_host(admin, backend):
    async with admin:
        await _create(admin, refresh_endpoint="https://login.example.org/as/token")

    assert backend.token_requests[0][0] == "https://login.example.org/as/token"


@pytest.mark.asyncio
async def test_a_refusal_is_reported_with_its_reason(admin, config, backend):
    async with admin:
        created = await _create(admin, refresh_token="wrong")

    assert created["renewal"] == {"ok": False, "error": "invalid_grant: unknown refresh token"}
    assert _row(config, created["id"])["auth_token"] is None


@pytest.mark.asyncio
@pytest.mark.parametrize("call", ["proxy", "health"])
async def test_an_expired_access_token_is_renewed_and_the_call_repeated(
    admin, config, backend, call
):
    async with admin:
        created = await _create(admin)
    backend.access_token = "revoked-by-the-backend"
    server = _server(config, created["id"])

    if call == "proxy":
        tools = await McpProxy(config.auth.sqlite_path)._fetch_tools_from_server(server)
        assert [tool["name"] for tool in tools] == ["echo"]
    else:
        result = await HealthChecker(config.auth.sqlite_path).check_server(server)
        assert result["status"] == "online"
    assert backend.issued >= 2


@pytest.mark.asyncio
async def test_saving_the_form_again_keeps_the_secrets(admin, config, backend):
    async with admin:
        created = await _create(admin, oauth_client_id="gateway", oauth_client_secret="s3cret")
        response = await admin.patch(
            f"/admin/api/mcp-servers/{created['id']}",
            json={
                "description": "renamed",
                "auth_type": "bearer",
                "refresh_token": "",
                "refresh_endpoint": "",
                "oauth_client_id": "gateway",
                "oauth_client_secret": "",
                "remove_renewal": False,
            },
        )

    assert response.status_code == 200
    assert "renewal" not in response.json()
    assert len(backend.token_requests) == 1
    assert _row(config, created["id"])["refresh_token_encrypted"]
    assert _row(config, created["id"])["oauth_client_secret_encrypted"]


@pytest.mark.asyncio
async def test_a_new_refresh_token_takes_effect_at_once(admin, backend):
    async with admin:
        created = await _create(admin)
        backend.refresh_token = "handed-out-again"
        response = await admin.patch(
            f"/admin/api/mcp-servers/{created['id']}",
            json={"auth_type": "bearer", "refresh_token": "handed-out-again"},
        )

    assert response.json()["renewal"] == {"ok": True, "error": None}
    assert backend.token_requests[-1][1]["refresh_token"] == "handed-out-again"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change", [{"remove_renewal": True}, {"auth_type": "none"}], ids=["removed", "auth-off"]
)
async def test_renewal_can_be_switched_off(admin, config, backend, change):
    async with admin:
        created = await _create(admin, oauth_client_id="gateway", oauth_client_secret="s3cret")
        await admin.patch(f"/admin/api/mcp-servers/{created['id']}", json=change)

    row = _row(config, created["id"])
    for column in (
        "refresh_token_hash",
        "refresh_token_encrypted",
        "oauth_client_id",
        "oauth_client_secret_encrypted",
        "token_expires_at",
    ):
        assert row[column] is None, column


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "extra",
    [{"auth_type": "none"}, {"refresh_endpoint": "ftp://example.com/token"}],
    ids=["not-bearer", "bad-endpoint"],
)
async def test_unusable_settings_are_refused(admin, config, extra):
    async with admin:
        await admin.get("/admin/api/mcp-servers")
        response = await admin.post("/admin/api/mcp-servers", json=_new_server(**extra))

    assert response.status_code == 400
    assert store.list_mcp_servers(config.auth.sqlite_path) == []


@pytest.mark.asyncio
async def test_the_api_cannot_write_the_gateways_own_columns(admin, config, backend):
    async with admin:
        created = await _create(admin)
        response = await admin.patch(
            f"/admin/api/mcp-servers/{created['id']}",
            json={"refresh_token_encrypted": "x", "token_expires_at": "2000-01-01"},
        )

    assert response.status_code == 200
    row = _row(config, created["id"])
    assert row["refresh_token_encrypted"] != "x"
    assert row["token_expires_at"] != "2000-01-01"

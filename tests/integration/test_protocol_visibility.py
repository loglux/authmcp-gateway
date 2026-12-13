"""Which MCP revision each side speaks, recorded so the admin pages can show it."""

from __future__ import annotations

import json

import httpx
import pytest

from authmcp_gateway import config as config_mod
from authmcp_gateway.app import create_app
from authmcp_gateway.auth import client_store
from authmcp_gateway.config import AppConfig, AuthConfig, JWTConfig, RateLimitConfig
from authmcp_gateway.db import get_db
from authmcp_gateway.mcp import store
from authmcp_gateway.mcp.health import HealthChecker
from authmcp_gateway.mcp.proxy import McpProxy
from authmcp_gateway.security.logger import get_mcp_requests, log_mcp_request

TOKEN = "visibility-test-static-token"
BASE = "http://gateway.test"
HEADER = "mcp-protocol-version"
_RealClient = httpx.AsyncClient


class _Backend:
    """A handshake backend without sessions that agrees to ``version``."""

    def __init__(self):
        self.version = "2025-06-18"
        self.seen: list = []  # (method, headers, params)

    def methods(self):
        return [method for method, _, _ in self.seen]

    def headers(self, method):
        return [headers for name, headers, _ in self.seen if name == method]

    async def handle(self, request: httpx.Request) -> httpx.Response:
        message = json.loads(request.content)
        method = message.get("method")
        self.seen.append((method, dict(request.headers), message.get("params") or {}))
        if "id" not in message:
            return httpx.Response(202)
        if method == "initialize":
            result = {"protocolVersion": self.version, "capabilities": {"tools": {}}}
        elif method == "tools/list":
            result = {"tools": []}
        else:
            error = {"code": -32601, "message": "Method not found"}
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": message["id"], "error": error})
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": message["id"], "result": result})


@pytest.fixture
def backend(monkeypatch):
    fake = _Backend()
    transport = httpx.MockTransport(fake.handle)
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: _RealClient(transport=transport))
    return fake


@pytest.fixture
def db(initialized_db):
    store.init_mcp_database(initialized_db)
    client_store.init_oauth_clients_table(initialized_db)
    store.create_mcp_server(initialized_db, "backend", "http://backend.test/mcp")
    return initialized_db


def _server(db):
    return store.list_mcp_servers(db)[0]


def _config(db):
    return AppConfig(
        jwt=JWTConfig(algorithm="HS256", secret_key="visibility-test-secret-key-32-chars!!"),
        auth=AuthConfig(sqlite_path=db, allow_registration=False, allow_dcr=False),
        rate_limit=RateLimitConfig(enabled=False),
        mcp_public_url=BASE,
        auth_required=True,
        static_bearer_tokens=[TOKEN],
        mcp_log_db_enabled=True,
    )


# ---------------------------------------------------------------- servers


async def test_offers_the_newest_handshake_revision_and_keeps_the_answer(db, backend):
    proxy = McpProxy(db)

    await proxy.get_aggregated_capabilities()

    offered = [params for name, _, params in backend.seen if name == "initialize"]
    assert offered[0]["protocolVersion"] == "2025-11-25"
    assert _server(db)["protocol_version"] == "2025-06-18"


async def test_names_the_agreed_revision_on_later_requests(db, backend):
    proxy = McpProxy(db)

    await proxy.get_aggregated_capabilities()
    await proxy.list_tools()

    assert HEADER not in backend.headers("initialize")[0]
    assert backend.headers("notifications/initialized")[0][HEADER] == "2025-06-18"
    assert backend.headers("tools/list")[-1][HEADER] == "2025-06-18"


async def test_sends_no_header_to_a_backend_older_than_the_header(db, backend):
    backend.version = "2025-03-26"
    proxy = McpProxy(db)

    await proxy.get_aggregated_capabilities()
    await proxy.list_tools()

    assert HEADER not in backend.headers("tools/list")[-1]
    assert _server(db)["protocol_version"] == "2025-03-26"


async def test_health_check_learns_the_revision_once(db, backend):
    checker = HealthChecker(db)

    await checker.check_server(_server(db))
    await checker.check_server(_server(db))

    assert backend.methods().count("initialize") == 1
    assert _server(db)["protocol_version"] == "2025-06-18"


# ---------------------------------------------------------------- clients


@pytest.fixture
def app(db, backend, monkeypatch):
    config = _config(db)
    application = create_app(config)
    monkeypatch.setattr(config_mod, "_config_instance", config)
    return application


async def _post(app, method, params=None, headers=None):
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
    async with _RealClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as client:
        return await client.post(
            "/mcp", json=body, headers={"Authorization": f"Bearer {TOKEN}", **(headers or {})}
        )


def _logged(db, method):
    with get_db(db, row_factory=None) as conn:
        rows = conn.execute(
            "SELECT protocol_version FROM mcp_requests WHERE method = ? ORDER BY id", (method,)
        ).fetchall()
    return [row[0] for row in rows]


async def test_logs_the_revision_agreed_on_initialize(db, app):
    await _post(app, "initialize", {"protocolVersion": "2025-11-25"})

    assert _logged(db, "initialize") == ["2025-11-25"]
    assert get_mcp_requests(db)[0]["protocol_version"] == "2025-11-25"


async def test_logs_the_header_revision_and_assumes_the_oldest_without_one(db, app):
    await _post(app, "tools/list", headers={HEADER: "2025-06-18"})
    await _post(app, "tools/list")

    assert _logged(db, "tools/list") == ["2025-06-18", "2025-03-26"]


async def test_does_not_credit_a_revision_the_gateway_does_not_serve(db, app, monkeypatch):
    monkeypatch.delenv("MCP_2026_07_28", raising=False)

    await _post(app, "tools/list", headers={HEADER: "2026-07-28"})

    assert _logged(db, "tools/list") == [None]


async def test_logs_a_modern_client(db, app, monkeypatch):
    monkeypatch.setenv("MCP_2026_07_28", "true")
    meta = {
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
    }

    response = await _post(
        app,
        "tools/list",
        {"_meta": meta},
        {HEADER: "2026-07-28", "Mcp-Method": "tools/list"},
    )

    assert response.status_code == 200
    assert _logged(db, "tools/list") == ["2026-07-28"]


def test_remembers_the_last_revision_of_an_oauth_client(db, monkeypatch):
    monkeypatch.setattr(config_mod, "_config_instance", _config(db))
    created = client_store.create_oauth_client(
        db, {"client_name": "Probe", "redirect_uris": ["http://localhost/cb"]}, BASE
    )
    client_id = created["client_id"]

    log_mcp_request(
        db, None, None, "tools/list", client_id=client_id, protocol_version="2025-11-25"
    )
    log_mcp_request(db, None, None, "tools/list", client_id=client_id)

    listed = client_store.list_oauth_clients(db)
    assert listed[0]["last_seen_protocol"] == "2025-11-25"

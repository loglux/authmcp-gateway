"""MCP 2026-07-28 on the client side: stateless requests, served next to the
old protocol behind a switch. Backends are still spoken to the old way.
"""

from __future__ import annotations

import asyncio
import base64
import json

import httpx
import pytest

from authmcp_gateway.app import create_app
from authmcp_gateway.config import AppConfig, AuthConfig, JWTConfig, RateLimitConfig
from authmcp_gateway.mcp import store

MODERN = "2026-07-28"
TOKEN = "modern-test-static-token"
BASE = "http://gateway.test"
META = {
    "io.modelcontextprotocol/protocolVersion": MODERN,
    "io.modelcontextprotocol/clientCapabilities": {},
    "io.modelcontextprotocol/clientInfo": {"name": "t", "version": "1"},
}
_RealClient = httpx.AsyncClient


class _Backend:
    """A session-less old-protocol backend."""

    def __init__(self):
        self.release = asyncio.Event()
        self.release.set()
        self.started = asyncio.Event()
        self.cancelled: list = []
        self.call_result = {"content": [{"type": "text", "text": "done"}]}

    async def handle(self, request: httpx.Request) -> httpx.Response:
        message = json.loads(request.content)
        method, params = message.get("method"), message.get("params") or {}
        if method == "notifications/cancelled":
            self.cancelled.append(params)
        if method.startswith("notifications/"):
            return httpx.Response(202)
        results = {
            "initialize": {
                "capabilities": {
                    "tools": {"listChanged": True},
                    "resources": {"subscribe": True, "listChanged": True},
                    "prompts": {"listChanged": True},
                    "logging": {},
                }
            },
            "tools/list": {"tools": [{"name": "echo", "inputSchema": {"type": "object"}}]},
            "resources/list": {"resources": [{"uri": "test://a", "name": "a"}]},
            "resources/templates/list": {"resourceTemplates": []},
            "resources/read": {"contents": [{"uri": "test://a", "text": "A"}]},
            "prompts/list": {"prompts": [{"name": "greet"}]},
            "prompts/get": {"messages": []},
            "tools/call": self.call_result,
        }
        if method not in results:  # an old server does not know server/discover
            error = {"code": -32601, "message": "Method not found"}
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": message["id"], "error": error})
        if method == "tools/call":
            self.started.set()
            await self.release.wait()
        return httpx.Response(
            200, json={"jsonrpc": "2.0", "id": message["id"], "result": results[method]}
        )


@pytest.fixture
def backend():
    return _Backend()


@pytest.fixture
def app(initialized_db, backend, monkeypatch):
    monkeypatch.setenv("MCP_2026_07_28", "true")
    store.init_mcp_database(initialized_db)
    store.create_mcp_server(initialized_db, "backend", "http://backend.test/mcp")
    transport = httpx.MockTransport(backend.handle)
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: _RealClient(transport=transport))
    return create_app(
        AppConfig(
            jwt=JWTConfig(algorithm="HS256", secret_key="modern-test-secret-key-32-characters!!"),
            auth=AuthConfig(sqlite_path=initialized_db, allow_registration=False, allow_dcr=False),
            rate_limit=RateLimitConfig(enabled=False),
            mcp_public_url=BASE,
            auth_required=True,
            static_bearer_tokens=[TOKEN],
        )
    )


def _headers(method, params, **override):
    headers = {
        "Authorization": f"Bearer {TOKEN}",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": MODERN,
        "Mcp-Method": method,
    }
    name = params.get("name") or params.get("uri")
    if method in ("tools/call", "resources/read", "prompts/get") and name:
        headers["Mcp-Name"] = name
    headers.update(override)
    return {k: v for k, v in headers.items() if v is not None}


async def _send(app, method, params=None, *, meta=META, request_id=1, **headers):
    params = dict(params or {})
    if meta is not None:
        params["_meta"] = meta
    async with _RealClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as client:
        return await client.post(
            "/mcp",
            json={"jsonrpc": "2.0", "id": request_id, "method": method, "params": params},
            headers=_headers(method, params, **headers),
        )


@pytest.mark.asyncio
async def test_discover_describes_the_gateway(app):
    response = await _send(app, "server/discover")

    assert response.status_code == 200
    result = response.json()["result"]
    assert result["resultType"] == "complete"
    assert result["supportedVersions"] == [MODERN]
    assert result["ttlMs"] >= 0 and result["cacheScope"] == "private"
    assert result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"]
    # Nothing is advertised that this path does not serve.
    assert set(result["capabilities"]) == {"tools", "resources", "prompts"}
    assert all(value == {} for value in result["capabilities"].values())


@pytest.mark.asyncio
async def test_switched_off_the_gateway_answers_as_before(app, monkeypatch):
    monkeypatch.setenv("MCP_2026_07_28", "false")

    response = await _send(app, "server/discover")

    assert response.status_code == 200
    assert response.json()["error"]["code"] == -32601


@pytest.mark.asyncio
async def test_discover_needs_a_token(app):
    response = await _send(app, "server/discover", Authorization=None)

    assert response.status_code == 401


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "meta",
    [
        None,
        {"io.modelcontextprotocol/clientCapabilities": {}},
        {"io.modelcontextprotocol/protocolVersion": MODERN},
    ],
    ids=["no-meta", "no-version", "no-capabilities"],
)
async def test_missing_meta_is_invalid_params(app, meta):
    response = await _send(app, "server/discover", meta=meta, request_id=101)

    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32602
    assert response.json()["id"] == 101


@pytest.mark.asyncio
async def test_unsupported_version_lists_what_is_supported(app):
    meta = {**META, "io.modelcontextprotocol/protocolVersion": "v999.0.0"}

    response = await _send(
        app, "server/discover", meta=meta, **{"MCP-Protocol-Version": "v999.0.0"}
    )

    assert response.status_code == 400
    error = response.json()["error"]
    assert error["code"] == -32022
    assert error["data"] == {"supported": [MODERN], "requested": "v999.0.0"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method,params,headers",
    [
        ("tools/list", {}, {"MCP-Protocol-Version": None}),
        ("tools/list", {}, {"MCP-Protocol-Version": "2025-11-25"}),
        ("tools/list", {}, {"Mcp-Method": None}),
        ("tools/list", {}, {"Mcp-Method": "tools/call"}),
        ("tools/call", {"name": "echo"}, {"Mcp-Name": None}),
        ("tools/call", {"name": "echo"}, {"Mcp-Name": "other"}),
    ],
)
async def test_headers_must_mirror_the_body(app, method, params, headers):
    response = await _send(app, method, params, **headers)

    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32020


@pytest.mark.asyncio
async def test_base64_encoded_name_header_is_decoded(app):
    encoded = "=?base64?" + base64.b64encode(b"echo").decode() + "?="

    response = await _send(app, "tools/call", {"name": "echo"}, **{"Mcp-Name": encoded})

    assert response.status_code == 200


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method",
    [
        "initialize",
        "ping",
        "logging/setLevel",
        "resources/subscribe",
        "resources/unsubscribe",
        "subscriptions/listen",
        "unknown/method",
        "echo",
    ],
)
async def test_removed_and_unknown_methods_are_404(app, method):
    response = await _send(app, method)

    assert response.status_code == 404
    assert response.json()["error"]["code"] == -32601


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "method,params,key,cacheable",
    [
        ("tools/list", {}, "tools", True),
        ("resources/list", {}, "resources", True),
        ("resources/templates/list", {}, "resourceTemplates", True),
        ("resources/read", {"uri": "test://a"}, "contents", True),
        ("prompts/list", {}, "prompts", True),
        ("prompts/get", {"name": "greet"}, "messages", False),
        ("tools/call", {"name": "echo"}, "content", False),
    ],
)
async def test_results_have_the_modern_shape(app, method, params, key, cacheable):
    response = await _send(app, method, params)

    assert response.status_code == 200, response.text
    result = response.json()["result"]
    assert key in result
    assert result["resultType"] == "complete"
    assert ("ttlMs" in result) == cacheable
    assert result.get("cacheScope") == ("private" if cacheable else None)
    assert result["_meta"]["io.modelcontextprotocol/serverInfo"]["version"]


@pytest.mark.asyncio
async def test_a_backend_result_type_is_kept(app, backend):
    backend.call_result = {"resultType": "input_required", "requestState": "opaque"}

    result = (await _send(app, "tools/call", {"name": "echo"})).json()["result"]

    assert result["resultType"] == "input_required"
    assert result["requestState"] != "opaque"  # sealed to this user and request


@pytest.mark.asyncio
async def test_missing_resource_is_invalid_params_with_the_uri(app):
    response = await _send(app, "resources/read", {"uri": "test://nope"})

    error = response.json()["error"]
    assert error["code"] == -32602
    assert error["data"] == {"uri": "test://nope"}


@pytest.mark.asyncio
async def test_old_protocol_is_untouched_when_switched_on(app):
    async with _RealClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as client:
        auth = {"Authorization": f"Bearer {TOKEN}"}
        started = await client.post(
            "/mcp",
            headers=auth,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-11-25"},
            },
        )
        listed = await client.post(
            "/mcp",
            headers={**auth, "MCP-Protocol-Version": "2025-11-25"},
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        )

    assert started.json()["result"]["protocolVersion"] == "2025-11-25"
    assert set(listed.json()["result"]) == {"tools"}


@pytest.mark.asyncio
async def test_closing_the_connection_cancels_the_call(app, backend):
    """On the modern protocol, disconnecting is how a client cancels."""
    backend.release.clear()
    params = {"name": "echo", "_meta": META}
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
    disconnect = asyncio.Event()
    sent: list = []
    delivered = False

    async def receive():
        nonlocal delivered
        if not delivered:
            delivered = True
            return {"type": "http.request", "body": body.encode(), "more_body": False}
        await disconnect.wait()
        return {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    headers = _headers("tools/call", params)
    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/mcp",
        "raw_path": b"/mcp",
        "query_string": b"",
        "root_path": "",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        "client": ("127.0.0.1", 1),
        "server": ("gateway.test", 80),
    }
    call = asyncio.create_task(app(scope, receive, send))
    await asyncio.wait_for(backend.started.wait(), 10)

    disconnect.set()
    await asyncio.wait_for(call, 10)

    assert len(backend.cancelled) == 1

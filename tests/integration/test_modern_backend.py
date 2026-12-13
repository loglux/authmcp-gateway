"""MCP 2026-07-28 on the backend side: the gateway finds out which revision a
backend speaks, talks to it that way, and carries its questions to the client
and the answers back.
"""

from __future__ import annotations

import json

import httpx
import pytest

from authmcp_gateway.app import create_app
from authmcp_gateway.config import AppConfig, AuthConfig, JWTConfig, RateLimitConfig
from authmcp_gateway.mcp import store
from authmcp_gateway.mcp.health import HealthChecker
from authmcp_gateway.mcp.proxy import McpProxy

MODERN = "2026-07-28"
VERSION = "io.modelcontextprotocol/protocolVersion"
CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"
TOKEN = "modern-test-static-token"
BASE = "http://gateway.test"
ELICIT = {
    "method": "elicitation/create",
    "params": {"message": "name?", "requestedSchema": {"type": "object", "properties": {}}},
}
_RealClient = httpx.AsyncClient


def _meta(**capabilities):
    return {VERSION: MODERN, CAPABILITIES: capabilities}


class _Backend:
    """A backend that speaks only 2026-07-28."""

    def __init__(self):
        self.seen: list = []  # (method, headers, params)
        self.discover_status = 200
        self.tools = [{"name": "ask", "inputSchema": {"type": "object"}}]
        self.call_results: list = []
        self.call_error = None  # (status, error)

    def methods(self):
        return [method for method, _, _ in self.seen]

    def calls(self, method="tools/call"):
        return [(headers, params) for name, headers, params in self.seen if name == method]

    async def handle(self, request: httpx.Request) -> httpx.Response:
        message = json.loads(request.content)
        method, params = message.get("method"), message.get("params") or {}
        self.seen.append((method, dict(request.headers), params))
        if method == "server/discover" and self.discover_status != 200:
            return httpx.Response(self.discover_status, text="unavailable")
        if request.headers.get("mcp-protocol-version") != MODERN or VERSION not in params.get(
            "_meta", {}
        ):
            return self._error(message, 400, {"code": -32602, "message": "modern only"})
        if method == "tools/call" and self.call_error:
            return self._error(message, *self.call_error)
        if method == "resources/read" and params["uri"] == "test://gone":
            error = {"code": -32602, "message": "gone", "data": {"uri": "test://gone"}}
            return self._error(message, 200, error)
        done = {"content": [{"type": "text", "text": "done"}]}
        results = {
            "server/discover": {
                "supportedVersions": [MODERN],
                "capabilities": {"tools": {}, "resources": {}},
                "ttlMs": 1000,
                "cacheScope": "public",
            },
            "tools/list": {"tools": self.tools, "ttlMs": 1000, "cacheScope": "public"},
            "resources/list": {"resources": [{"uri": "test://gone", "name": "g"}]},
            "resources/templates/list": {"resourceTemplates": []},
            "prompts/list": {"prompts": []},
        }
        if method == "tools/call":
            result = self.call_results.pop(0) if self.call_results else done
        else:
            result = results[method]
        result = {"resultType": "complete", **result}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": message["id"], "result": result})

    @staticmethod
    def _error(message, status, error):
        return httpx.Response(
            status, json={"jsonrpc": "2.0", "id": message.get("id"), "error": error}
        )


def _asks(state="backend-state", **extra):
    result = {"resultType": "input_required", **extra}
    if state is not None:
        result["requestState"] = state
    return result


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


async def _post(app, body, headers):
    async with _RealClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as client:
        return await client.post(
            "/mcp", json=body, headers={"Authorization": f"Bearer {TOKEN}", **headers}
        )


async def _modern(app, method, params, capabilities=None, **headers):
    params = {**params, "_meta": _meta(**(capabilities or {}))}
    send = {"MCP-Protocol-Version": MODERN, "Mcp-Method": method}
    name = params.get("name") or params.get("uri")
    if name:
        send["Mcp-Name"] = name
    send.update(headers)
    return await _post(app, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, send)


async def _legacy(app, method, params):
    return await _post(app, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, {})


@pytest.mark.asyncio
async def test_modern_backend_is_probed_once_and_never_initialized(app, backend):
    await _legacy(app, "tools/list", {})
    response = await _legacy(app, "tools/list", {})

    assert [t["name"] for t in response.json()["result"]["tools"]] == ["ask"]
    assert backend.methods().count("server/discover") == 1
    assert "initialize" not in backend.methods()
    headers, params = backend.calls("tools/list")[0]
    assert headers["mcp-method"] == "tools/list"
    assert headers["mcp-protocol-version"] == MODERN
    assert params["_meta"][CAPABILITIES] == {}
    assert params["_meta"]["io.modelcontextprotocol/clientInfo"]["name"] == "authmcp-gateway"


@pytest.mark.asyncio
async def test_a_probe_that_could_not_be_answered_is_not_remembered(app, backend):
    backend.discover_status = 503
    await _legacy(app, "tools/list", {})
    backend.discover_status = 200

    response = await _legacy(app, "tools/list", {})

    assert [t["name"] for t in response.json()["result"]["tools"]] == ["ask"]


@pytest.mark.asyncio
async def test_switched_off_backends_are_spoken_to_the_old_way(app, backend, monkeypatch):
    monkeypatch.setenv("MCP_2026_07_28", "false")

    await _legacy(app, "tools/list", {})

    assert "server/discover" not in backend.methods()


@pytest.mark.asyncio
async def test_call_carries_name_header_and_what_the_client_can_answer(app, backend):
    capabilities = {"elicitation": {}, "extensions": {"io.modelcontextprotocol/tasks": {}}}

    await _modern(app, "tools/call", {"name": "ask", "arguments": {}}, capabilities)

    headers, params = backend.calls()[0]
    assert headers["mcp-name"] == "ask"
    # Only what the gateway can carry through; it does not do tasks.
    assert params["_meta"][CAPABILITIES] == {"elicitation": {}}


@pytest.mark.asyncio
async def test_old_client_gets_an_old_shaped_answer(app, backend):
    listed = await _legacy(app, "tools/list", {})
    called = await _legacy(app, "tools/call", {"name": "ask", "arguments": {}})

    assert set(listed.json()["result"]) == {"tools"}
    result = called.json()["result"]
    assert "resultType" not in result
    assert result["content"][0]["text"] == "done"
    assert backend.calls()[0][1]["_meta"][CAPABILITIES] == {}


@pytest.mark.asyncio
async def test_question_reaches_the_client_and_the_answer_reaches_the_backend(app, backend):
    backend.call_results = [_asks(inputRequests={"who": ELICIT})]
    call = {"name": "ask", "arguments": {}}
    capabilities = {"elicitation": {}}

    first = (await _modern(app, "tools/call", call, capabilities)).json()["result"]
    answers = {"who": {"action": "accept", "content": {}}}
    retry = {**call, "inputResponses": answers, "requestState": first["requestState"]}
    second = (await _modern(app, "tools/call", retry, capabilities)).json()["result"]

    assert first["resultType"] == "input_required"
    assert first["inputRequests"] == {"who": ELICIT}
    assert "ttlMs" not in first
    assert first["requestState"] != "backend-state"  # sealed by the gateway
    assert second["resultType"] == "complete"
    sent = backend.calls()[1][1]
    assert sent["inputResponses"] == answers
    assert sent["requestState"] == "backend-state"


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["tampered", "foreign", "other-tool"])
async def test_state_the_gateway_did_not_issue_for_this_request_is_refused(app, backend, change):
    backend.tools.append({"name": "other", "inputSchema": {"type": "object"}})
    backend.call_results = [_asks()]
    first = (await _modern(app, "tools/call", {"name": "ask", "arguments": {}})).json()["result"]
    state = {"tampered": first["requestState"] + "x", "foreign": "backend-state"}.get(
        change, first["requestState"]
    )
    name = "other" if change == "other-tool" else "ask"

    response = await _modern(
        app, "tools/call", {"name": name, "arguments": {}, "requestState": state}
    )

    assert response.json()["error"]["code"] == -32602
    assert len(backend.calls()) == 1


@pytest.mark.asyncio
async def test_retry_of_a_mutating_tool_keeps_its_idempotency_key(app, backend):
    backend.tools = [
        {
            "name": "ask",
            "inputSchema": {"type": "object"},
            "annotations": {"readOnlyHint": False, "idempotentHint": True},
        }
    ]
    backend.call_results = [_asks(state=None, inputRequests={"who": ELICIT})]
    call = {"name": "ask", "arguments": {}}

    first = (await _modern(app, "tools/call", call, {"elicitation": {}})).json()["result"]
    retry = {**call, "inputResponses": {"who": {"action": "decline"}}}
    retry["requestState"] = first["requestState"]
    second = (await _modern(app, "tools/call", retry, {"elicitation": {}})).json()["result"]

    assert second["resultType"] == "complete"  # the question was not replayed from a cache
    keys = [params["arguments"]["idempotency_key"] for _, params in backend.calls()]
    assert keys[0] == keys[1]
    assert "requestState" not in backend.calls()[1][1]  # the backend had sent none


@pytest.mark.asyncio
async def test_old_client_cannot_be_asked(app, backend):
    backend.call_results = [_asks(inputRequests={"who": ELICIT})]

    response = await _legacy(app, "tools/call", {"name": "ask", "arguments": {}})

    assert response.json()["error"]["code"] == -32603


@pytest.mark.asyncio
async def test_old_client_is_retried_when_the_backend_only_wants_a_retry(app, backend):
    backend.call_results = [_asks()]

    response = await _legacy(app, "tools/call", {"name": "ask", "arguments": {}})

    assert response.json()["result"]["content"][0]["text"] == "done"
    assert backend.calls()[1][1]["requestState"] == "backend-state"


@pytest.mark.asyncio
async def test_backend_error_sent_with_an_http_error_status_is_passed_on(app, backend):
    backend.call_error = (400, {"code": -32021, "message": "needs elicitation"})

    response = await _legacy(app, "tools/call", {"name": "ask", "arguments": {}})

    assert response.json()["error"]["code"] == -32021


@pytest.mark.asyncio
async def test_missing_resource_keeps_the_old_code_for_old_clients(app, backend):
    old = await _legacy(app, "resources/read", {"uri": "test://gone"})
    new = await _modern(app, "resources/read", {"uri": "test://gone"})

    assert old.json()["error"]["code"] == -32002
    assert new.json()["error"]["code"] == -32602


@pytest.mark.asyncio
async def test_no_cancel_notification_to_a_modern_backend(db_path, backend, monkeypatch):
    """There, closing the connection is the signal."""
    monkeypatch.setenv("MCP_2026_07_28", "true")
    store.init_mcp_database(db_path)
    store.create_mcp_server(db_path, "backend", "http://backend.test/mcp")
    transport = httpx.MockTransport(backend.handle)
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: _RealClient(transport=transport))
    proxy = McpProxy(db_path)
    server = store.list_mcp_servers(db_path)[0]
    await proxy.list_tools()

    await proxy.notify_cancelled(server, 1)

    assert "notifications/cancelled" not in backend.methods()


@pytest.mark.asyncio
async def test_health_check_speaks_modern_and_records_the_revision(db_path, backend, monkeypatch):
    monkeypatch.setenv("MCP_2026_07_28", "true")
    store.init_mcp_database(db_path)
    store.create_mcp_server(db_path, "backend", "http://backend.test/mcp")
    transport = httpx.MockTransport(backend.handle)
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: _RealClient(transport=transport))
    proxy = McpProxy(db_path)
    checker = HealthChecker(db_path, shared_eras=proxy.eras)

    result = await checker.check_server(store.list_mcp_servers(db_path)[0])

    assert result["status"] == "online" and result["tools_count"] == 1
    assert "initialize" not in backend.methods()
    assert store.list_mcp_servers(db_path)[0]["protocol_version"] == MODERN


def _annotated(header="Region"):
    """A tool that wants one argument repeated in an HTTP header."""
    region = {"type": "string", "x-mcp-header": header}
    place = {"type": "object", "properties": {"region": region}}
    return {"name": "ask", "inputSchema": {"type": "object", "properties": {"at": place}}}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "value,header",
    [("eu-west", "eu-west"), ("Zürich", "=?base64?WsO8cmljaA==?=")],
    ids=["ascii", "encoded"],
)
async def test_annotated_argument_is_repeated_in_a_header(app, backend, value, header):
    backend.tools = [_annotated()]

    await _legacy(app, "tools/call", {"name": "ask", "arguments": {"at": {"region": value}}})

    assert backend.calls()[0][0]["mcp-param-region"] == header


@pytest.mark.asyncio
async def test_tool_with_an_unusable_annotation_is_not_offered(app, backend):
    backend.tools = [_annotated("bad name"), {"name": "ok", "inputSchema": {"type": "object"}}]

    response = await _legacy(app, "tools/list", {})

    assert [t["name"] for t in response.json()["result"]["tools"]] == ["ok"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "header,accepted",
    [("eu", True), ("=?base64?ZXU=?=", True), ("us", False), (None, False)],
    ids=["same", "same-encoded", "different", "missing"],
)
async def test_client_header_must_match_the_argument(app, backend, header, accepted):
    backend.tools = [_annotated()]
    extra = {} if header is None else {"Mcp-Param-Region": header}
    call = {"name": "ask", "arguments": {"at": {"region": "eu"}}}

    response = await _modern(app, "tools/call", call, **extra)

    if accepted:
        assert response.json()["result"]["resultType"] == "complete"
    else:
        assert response.status_code == 400
        assert response.json()["error"]["code"] == -32020
        assert backend.calls() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("answers", [5, {"who": 5}, ["x"]], ids=["number", "value", "list"])
async def test_answers_of_the_wrong_shape_are_refused(app, backend, answers):
    response = await _modern(
        app, "tools/call", {"name": "ask", "arguments": {}, "inputResponses": answers}
    )

    assert response.json()["error"]["code"] == -32602
    assert backend.calls() == []


@pytest.mark.asyncio
async def test_missing_client_capability_is_a_400_for_a_modern_client(app, backend):
    backend.call_error = (400, {"code": -32021, "message": "needs sampling"})

    response = await _modern(app, "tools/call", {"name": "ask", "arguments": {}})

    assert response.status_code == 400
    assert response.json()["error"]["code"] == -32021

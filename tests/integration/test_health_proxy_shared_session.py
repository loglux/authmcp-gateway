"""The health checker and the proxy share backend sessions, so they must also
share what the backend said it can do when the session was opened.

Found by the official conformance suite: after a restart the health check
opened the session first, the proxy then never ran `initialize`, assumed a
tools-only backend, and resources and prompts silently disappeared.
"""

from __future__ import annotations

import json

import httpx
import pytest

from authmcp_gateway.mcp import store
from authmcp_gateway.mcp.health import HealthChecker
from authmcp_gateway.mcp.proxy import McpProxy

CAPABILITIES = {"tools": {}, "resources": {}, "prompts": {}}


def _backend(sse: bool):
    """A session-based Streamable HTTP backend."""

    def handle(request: httpx.Request) -> httpx.Response:
        message = json.loads(request.content)
        method = message.get("method")
        if method == "initialize":
            result = {"protocolVersion": "2025-03-26", "capabilities": CAPABILITIES}
            headers = {"mcp-session-id": "session-1"}
        elif "mcp-session-id" not in request.headers:
            return httpx.Response(400, text="Bad Request: no session")
        elif method.startswith("notifications/"):
            return httpx.Response(202)
        else:
            key = {"tools/list": "tools", "resources/list": "resources"}.get(method, "prompts")
            item = {"name": "one", "uri": "test://one", "inputSchema": {"type": "object"}}
            result, headers = {key: [item]}, {}
        body = {"jsonrpc": "2.0", "id": message.get("id"), "result": result}
        if sse:
            headers["content-type"] = "text/event-stream"
            return httpx.Response(200, text=f"data: {json.dumps(body)}\n\n", headers=headers)
        return httpx.Response(200, json=body, headers=headers)

    return handle


@pytest.mark.asyncio
@pytest.mark.parametrize("sse", [False, True], ids=["json", "sse"])
async def test_resources_and_prompts_survive_a_health_check_opening_the_session(
    db_path, monkeypatch, sse
):
    store.init_mcp_database(db_path)
    store.create_mcp_server(db_path, "backend", "http://backend.test/mcp")
    real_client = httpx.AsyncClient
    transport = httpx.MockTransport(_backend(sse))
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: real_client(transport=transport))
    proxy = McpProxy(db_path)
    checker = HealthChecker(
        db_path,
        shared_session_ids=proxy._session_ids,
        shared_recovery_locks=proxy._session_recovery_locks,
        shared_capabilities=proxy._capabilities_cache,
    )

    await checker.check_server(store.list_mcp_servers(db_path)[0])

    assert set(await proxy.get_aggregated_capabilities()) >= set(CAPABILITIES)
    assert [r["uri"] for r in await proxy.list_resources()] == ["test://one"]
    assert [p["name"] for p in await proxy.list_prompts()] == ["one"]

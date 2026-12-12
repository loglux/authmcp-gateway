"""Tests for `mcp/handler.py` — JSON-RPC dispatcher with a mocked proxy.

The handler is a thin layer over `McpProxy`: it parses the JSON-RPC
envelope, dispatches to the right `_handle_*` method, formats the
response, and translates exceptions into JSON-RPC error codes. We mock
`McpProxy` whole — none of these tests need real httpx, real backends,
or real DB beyond the `mcp_db` fixture for `_log_mcp` writes.
"""

from __future__ import annotations

import json
import logging
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from starlette.requests import Request

from authmcp_gateway.mcp import store
from authmcp_gateway.mcp.handler import McpHandler
from authmcp_gateway.mcp.proxy import (
    PromptNotFoundError,
    ResourceNotFoundError,
    ToolNotFoundError,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def mcp_db(initialized_db):
    """auth + mcp tables ready (so _log_mcp writes don't crash)."""
    store.init_mcp_database(initialized_db)
    return initialized_db


@pytest.fixture
def fake_proxy():
    """A McpProxy stand-in where every async method is an AsyncMock."""
    proxy = MagicMock()
    proxy.get_aggregated_capabilities = AsyncMock(return_value={"tools": {}, "resources": {}})
    proxy.list_tools = AsyncMock(return_value=[])
    proxy.call_tool = AsyncMock()
    proxy.list_resources = AsyncMock(return_value=[])
    proxy.read_resource = AsyncMock()
    proxy.list_resource_templates = AsyncMock(return_value=[])
    proxy.list_prompts = AsyncMock(return_value=[])
    proxy.get_prompt = AsyncMock()
    proxy.complete = AsyncMock()
    return proxy


@pytest.fixture
def handler(mcp_db, fake_proxy):
    return McpHandler(db_path=mcp_db, proxy=fake_proxy)


def _make_request(*, body: dict, path: str = "/mcp", headers: dict | None = None) -> Request:
    """Build a Starlette Request with a stubbed json() method."""
    raw_headers = [(b"content-type", b"application/json")]
    raw_headers += [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    scope = {
        "type": "http",
        "method": "POST",
        "path": path,
        "headers": raw_headers,
        "client": ("127.0.0.1", 12345),
        "state": {},
    }
    request = Request(scope)
    request.json = AsyncMock(return_value=body)  # type: ignore[assignment]
    return request


def _body(response) -> dict:
    return json.loads(response.body)


# ---------------------------------------------------------------------------
# handle_request — dispatch
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dispatch_initialize(handler, fake_proxy):
    fake_proxy.get_aggregated_capabilities.return_value = {"tools": {}, "prompts": {}}

    response = await handler.handle_request(
        _make_request(body={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    )
    body = _body(response)
    assert body["id"] == 1
    assert body["result"]["protocolVersion"] == "2025-11-25"
    assert body["result"]["capabilities"] == {"tools": {}, "prompts": {}}
    assert body["result"]["serverInfo"]["name"] == "authmcp-gateway"


@pytest.mark.asyncio
async def test_dispatch_initialize_with_server_name_uses_server_name_as_display(handler):
    response = await handler.handle_request(
        _make_request(body={"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
        server_name="github",
    )
    body = _body(response)
    assert body["result"]["serverInfo"]["name"] == "github"


@pytest.mark.asyncio
async def test_dispatch_initialize_degrades_on_proxy_discovery_error(handler, fake_proxy):
    """If capability discovery raises, handler returns a default {tools: {}}."""
    import sqlite3

    fake_proxy.get_aggregated_capabilities.side_effect = sqlite3.OperationalError("db gone")
    response = await handler.handle_request(
        _make_request(body={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    )
    body = _body(response)
    assert body["result"]["capabilities"] == {"tools": {}}


@pytest.mark.asyncio
async def test_dispatch_ping_returns_empty_result(handler):
    response = await handler.handle_request(
        _make_request(body={"jsonrpc": "2.0", "id": 7, "method": "ping"})
    )
    body = _body(response)
    assert body == {"jsonrpc": "2.0", "id": 7, "result": {}}


@pytest.mark.asyncio
async def test_dispatch_notifications_initialized_with_id_returns_200_empty(handler):
    response = await handler.handle_request(
        _make_request(body={"jsonrpc": "2.0", "id": 99, "method": "notifications/initialized"})
    )
    body = _body(response)
    assert body == {"jsonrpc": "2.0", "id": 99, "result": {}}


@pytest.mark.asyncio
async def test_dispatch_notifications_initialized_without_id_returns_202(handler):
    """Streamable HTTP: an accepted notification gets 202 Accepted, no body (MUST)."""
    response = await handler.handle_request(
        _make_request(body={"jsonrpc": "2.0", "method": "notifications/initialized"})
    )
    assert response.status_code == 202
    assert response.body == b""


@pytest.mark.asyncio
async def test_dispatch_other_notification_without_id_returns_202_no_body(handler):
    """Any non-`initialized` notification (no id) takes the catch-all branch.
    The response must carry no body — uvicorn/h11 raises LocalProtocolError if
    we declare Content-Length and then send bytes. Regression for a real
    incident triggered by a client sending `notifications/cancelled`."""
    response = await handler.handle_request(
        _make_request(body={"jsonrpc": "2.0", "method": "notifications/cancelled"})
    )
    assert response.status_code == 202
    assert response.body == b""


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "message",
    [
        {"jsonrpc": "2.0", "id": 7, "result": {}},
        {"jsonrpc": "2.0", "id": "a", "error": {"code": -32000, "message": "x"}},
    ],
)
async def test_dispatch_client_response_is_accepted_with_202(handler, message):
    """A JSON-RPC response from the client (to a server request) is accepted
    with 202; it used to be answered with 'Method not found: None'."""
    response = await handler.handle_request(_make_request(body=message))
    assert response.status_code == 202
    assert response.body == b""


@pytest.mark.asyncio
@pytest.mark.parametrize("version", ["1900-01-01", "banana", "2025-3-26", ""])
async def test_unknown_protocol_version_header_is_rejected_with_400(handler, version):
    """2025-06-18 and later: an invalid or unsupported MCP-Protocol-Version is a 400."""
    response = await handler.handle_request(
        _make_request(
            body={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            headers={"MCP-Protocol-Version": version},
        )
    )
    assert response.status_code == 400
    body = _body(response)
    assert body["error"]["code"] == -32600
    assert "2025-03-26" in body["error"]["data"]["supported"]


@pytest.mark.asyncio
async def test_rejected_header_lists_exactly_the_revisions_the_gateway_answers_with(handler):
    """The list in the 400 is what a client can retry with, so it must be the
    revisions `initialize` really answers with: not 2024-11-05 (answered with
    a newer one) and not 2026-07-28 (not served yet)."""
    response = await handler.handle_request(
        _make_request(
            body={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            headers={"MCP-Protocol-Version": "1900-01-01"},
        )
    )

    supported = _body(response)["error"]["data"]["supported"]
    assert supported == ["2025-03-26", "2025-06-18", "2025-11-25"]


@pytest.mark.asyncio
@pytest.mark.parametrize("version", ["2025-03-26", "2025-06-18", "2025-11-25", "2024-11-05"])
async def test_known_protocol_version_header_is_served_normally(handler, version):
    response = await handler.handle_request(
        _make_request(
            body={"jsonrpc": "2.0", "id": 1, "method": "ping"},
            headers={"MCP-Protocol-Version": version},
        )
    )
    assert response.status_code == 200
    assert _body(response)["result"] == {}


@pytest.mark.asyncio
async def test_missing_protocol_version_header_is_served_normally(handler):
    response = await handler.handle_request(
        _make_request(body={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    )
    assert response.status_code == 200


@pytest.mark.asyncio
async def test_modern_version_header_is_not_rejected_so_clients_fall_back(handler):
    """A 2026-07-28 client probes server/discover with this header and falls
    back to initialize because it gets an error it does not recognise. A 400
    here would change what that client sees, so the header passes and the
    unknown method answers -32601 as before."""
    response = await handler.handle_request(
        _make_request(
            body={"jsonrpc": "2.0", "id": 1, "method": "server/discover"},
            headers={"MCP-Protocol-Version": "2026-07-28"},
        )
    )
    assert response.status_code == 200
    assert _body(response)["error"]["code"] == -32601


@pytest.mark.asyncio
async def test_dispatch_logging_setlevel_returns_empty_result(handler):
    response = await handler.handle_request(
        _make_request(
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "logging/setLevel",
                "params": {"level": "debug"},
            }
        )
    )
    body = _body(response)
    assert body["result"] == {}


@pytest.mark.asyncio
async def test_dispatch_unknown_namespaced_method_returns_method_not_found(handler):
    response = await handler.handle_request(
        _make_request(body={"jsonrpc": "2.0", "id": 1, "method": "unknown/method"})
    )
    body = _body(response)
    assert body["error"]["code"] == -32601
    assert "Method not found" in body["error"]["message"]


@pytest.mark.asyncio
async def test_dispatch_codex_style_direct_call_routes_to_tool_call(handler, fake_proxy):
    """Non-namespaced unknown method (no `/`) is routed to tools/call (Codex compat)."""
    fake_proxy.call_tool.return_value = ({"result": {"content": "hi"}}, {"id": 1})

    response = await handler.handle_request(
        _make_request(
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "do_thing",
                "params": {"x": 1},
            }
        )
    )
    body = _body(response)
    assert body["id"] == 1
    assert body["result"] == {"content": "hi"}

    # Verify the call was routed with the method name as tool_name
    call_kwargs = fake_proxy.call_tool.call_args.kwargs
    assert call_kwargs["tool_name"] == "do_thing"


@pytest.mark.asyncio
async def test_dispatch_top_level_exception_returns_minus_32603(handler, fake_proxy):
    """Unexpected exception in any handler is caught at the top and surfaces as -32603."""
    fake_proxy.list_tools.side_effect = RuntimeError("boom")

    response = await handler.handle_request(
        _make_request(body={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    )
    body = _body(response)
    assert body["error"]["code"] == -32603


@pytest.mark.asyncio
async def test_dispatch_handles_invalid_json_body(handler):
    """Unparseable JSON is a JSON-RPC parse error (-32700) with a null id."""
    request = _make_request(body={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    request.json = AsyncMock(side_effect=json.JSONDecodeError("invalid", "", 0))

    response = await handler.handle_request(request)
    body = _body(response)
    assert body["error"]["code"] == -32700
    assert body["id"] is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload", [[{"jsonrpc": "2.0", "id": 1, "method": "ping"}], 42, "x", None]
)
async def test_dispatch_rejects_non_object_body_as_invalid_request(handler, payload):
    """JSON that parses but is not a request object (including a batch array,
    which the gateway does not support) is -32600, not an internal error."""
    request = _make_request(body={})
    request.json = AsyncMock(return_value=payload)

    body = _body(await handler.handle_request(request))

    assert body["error"]["code"] == -32600
    assert body["id"] is None


@pytest.mark.asyncio
@pytest.mark.parametrize("request_id", [0, "abc-1", 7])
async def test_error_responses_echo_the_request_id(handler, fake_proxy, request_id):
    """An id of 0 used to be replaced by 1 because of a truthiness check."""
    unknown = _body(
        await handler.handle_request(
            _make_request(body={"jsonrpc": "2.0", "id": request_id, "method": "unknown/method"})
        )
    )
    assert unknown["id"] == request_id

    fake_proxy.list_tools.side_effect = RuntimeError("boom")
    internal = _body(
        await handler.handle_request(
            _make_request(body={"jsonrpc": "2.0", "id": request_id, "method": "tools/list"})
        )
    )
    assert internal["id"] == request_id


@pytest.mark.asyncio
async def test_non_object_params_are_invalid_params_not_internal_error(handler):
    body = _body(
        await handler.handle_request(
            _make_request(body={"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": [1]})
        )
    )

    assert body["error"]["code"] == -32602
    assert body["id"] == 5


@pytest.mark.asyncio
@pytest.mark.parametrize("offered", ["2025-03-26", "2025-06-18", "2025-11-25"])
async def test_initialize_answers_with_the_clients_version_when_served(handler, offered):
    """Lifecycle: if the server supports the version the client offers, it
    answers with that same version."""
    body = _body(
        await handler.handle_request(
            _make_request(
                body={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": offered},
                }
            )
        )
    )

    assert body["result"]["protocolVersion"] == offered


@pytest.mark.asyncio
@pytest.mark.parametrize("offered", ["2024-11-05", "2099-01-01", "banana", 7, None, ""])
async def test_initialize_falls_back_to_newest_served_for_other_offers(handler, offered):
    """An offer the gateway does not serve gets the newest revision it does
    serve (the spec says the newest supported, and the client then decides
    whether it can use it), not the oldest."""
    body = _body(
        await handler.handle_request(
            _make_request(
                body={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": offered},
                }
            )
        )
    )

    assert body["result"]["protocolVersion"] == "2025-11-25"


@pytest.mark.asyncio
async def test_initialize_without_params_answers_newest_served(handler):
    body = _body(
        await handler.handle_request(
            _make_request(body={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        )
    )

    assert body["result"]["protocolVersion"] == "2025-11-25"


def _reply_lines(caplog):
    return [r.getMessage() for r in caplog.records if r.getMessage().startswith("MCP-PROTO-REPLY ")]


@pytest.mark.asyncio
async def test_initialize_logs_offered_and_answered_version(handler, caplog):
    """The request-side MCP-PROTO line shows what a client offered; this one
    shows what the gateway answered, so the two can be read side by side."""
    with caplog.at_level(logging.INFO, logger="authmcp_gateway.mcp.handler"):
        await handler.handle_request(
            _make_request(
                body={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2026-07-28"},
                }
            )
        )

    assert _reply_lines(caplog) == [
        "MCP-PROTO-REPLY method=initialize offered='2026-07-28' answered='2025-11-25'"
    ]


@pytest.mark.asyncio
async def test_rejected_header_logs_what_was_answered(handler, caplog):
    with caplog.at_level(logging.INFO, logger="authmcp_gateway.mcp.handler"):
        await handler.handle_request(
            _make_request(
                body={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                headers={"MCP-Protocol-Version": "1900-01-01"},
            )
        )

    assert _reply_lines(caplog) == [
        "MCP-PROTO-REPLY header='1900-01-01' answered=400 "
        "supported=['2025-03-26', '2025-06-18', '2025-11-25']"
    ]


@pytest.mark.asyncio
async def test_ordinary_requests_log_no_reply_line(handler, caplog):
    with caplog.at_level(logging.INFO, logger="authmcp_gateway.mcp.handler"):
        await handler.handle_request(
            _make_request(body={"jsonrpc": "2.0", "id": 1, "method": "ping"})
        )

    assert _reply_lines(caplog) == []


@pytest.mark.asyncio
async def test_initialize_reports_the_package_version(handler):
    from authmcp_gateway import __version__

    body = _body(
        await handler.handle_request(
            _make_request(body={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        )
    )

    assert body["result"]["serverInfo"]["version"] == __version__


# ---------------------------------------------------------------------------
# tools/list
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_tools_list_strips_internal_fields_and_keeps_annotations(handler, fake_proxy):
    fake_proxy.list_tools.return_value = [
        {
            "name": "search",
            "description": "Search the KB",
            "inputSchema": {"type": "object"},
            "annotations": {"readOnly": True},
            "_server_id": 7,  # internal — must NOT round-trip
            "_server_name": "rag",
        },
    ]

    response = await handler.handle_request(
        _make_request(body={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    )
    body = _body(response)
    tools = body["result"]["tools"]
    assert len(tools) == 1
    t = tools[0]
    assert t["name"] == "search"
    assert t["description"] == "Search the KB"
    assert t["annotations"] == {"readOnly": True}
    # internals stripped
    assert "_server_id" not in t
    assert "_server_name" not in t


@pytest.mark.asyncio
async def test_tools_list_preserves_spec_fields_from_backend(handler, fake_proxy):
    """Fields added in later MCP revisions (title, outputSchema, icons, _meta)
    and any field this gateway does not know must survive proxying; only the
    gateway's own underscore-prefixed bookkeeping is stripped."""
    fake_proxy.list_tools.return_value = [
        {
            "name": "search",
            "title": "Search the KB",
            "description": "d",
            "inputSchema": {"type": "object"},
            "outputSchema": {"type": "object", "properties": {"n": {"type": "integer"}}},
            "icons": [{"src": "https://example.com/i.png"}],
            "execution": {"taskSupport": "optional"},
            "_meta": {"vendor/key": 1},
            "_server_id": 7,
            "_server_name": "rag",
        },
    ]

    response = await handler.handle_request(
        _make_request(body={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    )
    t = _body(response)["result"]["tools"][0]

    assert t["title"] == "Search the KB"
    assert t["outputSchema"]["properties"] == {"n": {"type": "integer"}}
    assert t["icons"] == [{"src": "https://example.com/i.png"}]
    assert t["execution"] == {"taskSupport": "optional"}
    assert t["_meta"] == {"vendor/key": 1}
    assert "_server_id" not in t
    assert "_server_name" not in t


@pytest.mark.asyncio
async def test_tools_list_legacy_shape_unchanged_for_minimal_tool(handler, fake_proxy):
    """A tool with only the old fields must serialise exactly as before:
    no new keys appear, empty annotations stay omitted."""
    fake_proxy.list_tools.return_value = [
        {"name": "a", "description": "d", "inputSchema": {}, "annotations": {}, "_server_id": 1}
    ]

    response = await handler.handle_request(
        _make_request(body={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    )

    assert _body(response)["result"]["tools"] == [
        {"name": "a", "description": "d", "inputSchema": {}}
    ]


# ---------------------------------------------------------------------------
# tools/call
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_tools_call_missing_name_returns_invalid_params(handler):
    response = await handler.handle_request(
        _make_request(body={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {}})
    )
    body = _body(response)
    assert body["error"]["code"] == -32602
    assert "name" in body["error"]["message"].lower()


@pytest.mark.asyncio
async def test_tools_call_happy_path(handler, fake_proxy):
    fake_proxy.call_tool.return_value = (
        {"result": {"content": [{"type": "text", "text": "ok"}]}},
        {"id": 7, "name": "rag"},
    )

    response = await handler.handle_request(
        _make_request(
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "search", "arguments": {"q": "hello"}},
            }
        )
    )
    body = _body(response)
    assert body["result"] == {"content": [{"type": "text", "text": "ok"}]}


@pytest.mark.asyncio
async def test_tools_call_propagates_backend_error_object(handler, fake_proxy):
    fake_proxy.call_tool.return_value = (
        {"error": {"code": -32000, "message": "backend exploded"}},
        {"id": 7},
    )

    response = await handler.handle_request(
        _make_request(
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "search", "arguments": {}},
            }
        )
    )
    body = _body(response)
    assert body["error"]["message"] == "backend exploded"


@pytest.mark.asyncio
async def test_tools_call_invalid_response_returns_minus_32603(handler, fake_proxy):
    """Backend response with neither `result` nor `error` is treated as malformed."""
    fake_proxy.call_tool.return_value = ({"unexpected": "shape"}, {"id": 7})

    response = await handler.handle_request(
        _make_request(
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "search", "arguments": {}},
            }
        )
    )
    body = _body(response)
    assert body["error"]["code"] == -32603


@pytest.mark.asyncio
async def test_tools_call_tool_not_found_returns_minus_32602(handler, fake_proxy):
    """Every MCP revision (2025-03-26 to 2026-07-28) specifies -32602 for an
    unknown tool in tools/call."""
    fake_proxy.call_tool.side_effect = ToolNotFoundError("no such tool: x")

    response = await handler.handle_request(
        _make_request(
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "x", "arguments": {}},
            }
        )
    )
    body = _body(response)
    assert body["error"]["code"] == -32602


@pytest.mark.asyncio
async def test_direct_style_call_of_unknown_tool_stays_method_not_found(handler, fake_proxy):
    """Codex-style calls use the tool name as the method, so an unknown name
    really is an unknown method (-32601)."""
    fake_proxy.call_tool.side_effect = ToolNotFoundError("no such tool: x")

    body = _body(
        await handler.handle_request(
            _make_request(body={"jsonrpc": "2.0", "id": 1, "method": "my_tool", "params": {}})
        )
    )

    assert body["error"]["code"] == -32601


@pytest.mark.asyncio
async def test_tools_call_permission_error_returns_minus_32000(handler, fake_proxy):
    fake_proxy.call_tool.side_effect = PermissionError("user 5 cannot access server 7")

    response = await handler.handle_request(
        _make_request(
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "x", "arguments": {}},
            }
        )
    )
    body = _body(response)
    assert body["error"]["code"] == -32000


@pytest.mark.asyncio
async def test_tools_call_value_error_returns_invalid_params(handler, fake_proxy):
    fake_proxy.call_tool.side_effect = ValueError("argument schema mismatch")

    response = await handler.handle_request(
        _make_request(
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "x", "arguments": {}},
            }
        )
    )
    body = _body(response)
    assert body["error"]["code"] == -32602


# ---------------------------------------------------------------------------
# resources/*
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_resources_list_returns_proxy_payload(handler, fake_proxy):
    fake_proxy.list_resources.return_value = [{"uri": "file:///x.md", "name": "x", "_server_id": 1}]
    response = await handler.handle_request(
        _make_request(body={"jsonrpc": "2.0", "id": 1, "method": "resources/list"})
    )
    body = _body(response)
    # _server_id is preserved in resources/list (handler doesn't filter it)
    assert "uri" in body["result"]["resources"][0]


@pytest.mark.asyncio
async def test_resources_read_missing_uri_returns_invalid_params(handler):
    response = await handler.handle_request(
        _make_request(
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "resources/read",
                "params": {},
            }
        )
    )
    body = _body(response)
    assert body["error"]["code"] == -32602


@pytest.mark.asyncio
async def test_resources_read_happy_path(handler, fake_proxy):
    fake_proxy.read_resource.return_value = (
        {"result": {"contents": [{"uri": "file:///x", "text": "hi"}]}},
        {"id": 7},
    )
    response = await handler.handle_request(
        _make_request(
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "resources/read",
                "params": {"uri": "file:///x"},
            }
        )
    )
    body = _body(response)
    assert body["result"]["contents"][0]["text"] == "hi"


@pytest.mark.asyncio
async def test_resources_read_resource_not_found(handler, fake_proxy):
    fake_proxy.read_resource.side_effect = ResourceNotFoundError("no such resource")
    response = await handler.handle_request(
        _make_request(
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "resources/read",
                "params": {"uri": "file:///nope"},
            }
        )
    )
    body = _body(response)
    # -32002 is the resource-not-found code in every revision before 2026-07-28
    # (which accepts it from servers for backwards compatibility).
    assert body["error"]["code"] == -32002


@pytest.mark.asyncio
async def test_resource_templates_list_strips_underscore_fields(handler, fake_proxy):
    fake_proxy.list_resource_templates.return_value = [
        {
            "uriTemplate": "file:///{name}",
            "name": "files",
            "_server_id": 1,
            "_internal": "x",
        }
    ]
    response = await handler.handle_request(
        _make_request(body={"jsonrpc": "2.0", "id": 1, "method": "resources/templates/list"})
    )
    body = _body(response)
    template = body["result"]["resourceTemplates"][0]
    assert "uriTemplate" in template
    assert "_server_id" not in template
    assert "_internal" not in template


@pytest.mark.asyncio
async def test_resources_and_templates_and_prompts_keep_meta_and_title(handler, fake_proxy):
    """`_meta` is a spec field, not gateway bookkeeping: it must pass through
    while `_server_*` is stripped."""
    fake_proxy.list_resources.return_value = [
        {"uri": "file:///a", "name": "a", "title": "A", "_meta": {"k": 1}, "_server_id": 1}
    ]
    fake_proxy.list_resource_templates.return_value = [
        {"uriTemplate": "file:///{n}", "name": "t", "_meta": {"k": 2}, "_server_id": 1}
    ]
    fake_proxy.list_prompts.return_value = [
        {"name": "p", "title": "P", "_meta": {"k": 3}, "_server_id": 1}
    ]

    res = _body(
        await handler.handle_request(
            _make_request(body={"jsonrpc": "2.0", "id": 1, "method": "resources/list"})
        )
    )["result"]["resources"][0]
    tpl = _body(
        await handler.handle_request(
            _make_request(body={"jsonrpc": "2.0", "id": 1, "method": "resources/templates/list"})
        )
    )["result"]["resourceTemplates"][0]
    prm = _body(
        await handler.handle_request(
            _make_request(body={"jsonrpc": "2.0", "id": 1, "method": "prompts/list"})
        )
    )["result"]["prompts"][0]

    assert res["_meta"] == {"k": 1} and res["title"] == "A"
    assert tpl["_meta"] == {"k": 2}
    assert prm["_meta"] == {"k": 3} and prm["title"] == "P"
    for item in (res, tpl, prm):
        assert "_server_id" not in item


# ---------------------------------------------------------------------------
# prompts/*
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_prompts_list_returns_proxy_payload(handler, fake_proxy):
    fake_proxy.list_prompts.return_value = [{"name": "summarize"}]
    response = await handler.handle_request(
        _make_request(body={"jsonrpc": "2.0", "id": 1, "method": "prompts/list"})
    )
    body = _body(response)
    assert body["result"]["prompts"] == [{"name": "summarize"}]


@pytest.mark.asyncio
async def test_prompts_get_missing_name_returns_invalid_params(handler):
    response = await handler.handle_request(
        _make_request(
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "prompts/get",
                "params": {},
            }
        )
    )
    body = _body(response)
    assert body["error"]["code"] == -32602


@pytest.mark.asyncio
async def test_prompts_get_happy_path(handler, fake_proxy):
    fake_proxy.get_prompt.return_value = (
        {"result": {"messages": [{"role": "user", "content": "hi"}]}},
        {"id": 7},
    )
    response = await handler.handle_request(
        _make_request(
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "prompts/get",
                "params": {"name": "summarize", "arguments": {"topic": "x"}},
            }
        )
    )
    body = _body(response)
    assert body["result"]["messages"][0]["role"] == "user"


@pytest.mark.asyncio
async def test_prompts_get_prompt_not_found(handler, fake_proxy):
    fake_proxy.get_prompt.side_effect = PromptNotFoundError("no prompt: x")
    response = await handler.handle_request(
        _make_request(
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "prompts/get",
                "params": {"name": "x"},
            }
        )
    )
    body = _body(response)
    assert body["error"]["code"] == -32602


# ---------------------------------------------------------------------------
# completion/complete
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_completion_missing_params_returns_invalid_params(handler):
    response = await handler.handle_request(
        _make_request(
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "completion/complete",
                "params": {"ref": "x"},  # missing argument
            }
        )
    )
    body = _body(response)
    assert body["error"]["code"] == -32602
    assert "argument" in body["error"]["message"].lower()


@pytest.mark.asyncio
async def test_completion_happy_path(handler, fake_proxy):
    fake_proxy.complete.return_value = (
        {"result": {"completion": {"values": ["alpha", "beta"]}}},
        {"id": 7},
    )
    response = await handler.handle_request(
        _make_request(
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "completion/complete",
                "params": {
                    "ref": {"type": "ref/prompt", "name": "x"},
                    "argument": {"name": "topic", "value": "a"},
                },
            }
        )
    )
    body = _body(response)
    assert body["result"]["completion"]["values"] == ["alpha", "beta"]


@pytest.mark.asyncio
async def test_completion_forwards_context_to_proxy(handler, fake_proxy):
    """`context.arguments` (previously resolved arguments) is part of the
    completion request and must reach the backend."""
    fake_proxy.complete.return_value = ({"result": {"completion": {"values": []}}}, {"id": 7})
    context = {"arguments": {"language": "python"}}

    await handler.handle_request(
        _make_request(
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "completion/complete",
                "params": {
                    "ref": {"type": "ref/prompt", "name": "x"},
                    "argument": {"name": "framework", "value": "fl"},
                    "context": context,
                },
            }
        )
    )

    assert fake_proxy.complete.call_args.kwargs.get("context") == context


# ---------------------------------------------------------------------------
# _error_response shape
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_error_response_uses_jsonrpc_error_envelope(handler):
    """Spot-check the error envelope shape via a trigger we already have."""
    response = await handler.handle_request(
        _make_request(
            body={
                "jsonrpc": "2.0",
                "id": 42,
                "method": "tools/call",
                "params": {},  # missing name → -32602
            }
        )
    )
    body = _body(response)
    assert body == {
        "jsonrpc": "2.0",
        "id": 42,
        "error": {
            "code": -32602,
            "message": "Missing required parameter: name",
        },
    }
    # Even error responses use HTTP 200 (JSON-RPC convention).
    assert response.status_code == 200


# Quiet unused-import warning for SimpleNamespace if linter flags it.
_ = SimpleNamespace

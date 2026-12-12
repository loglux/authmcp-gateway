"""``notifications/cancelled`` stops the call it names.

The receiver SHOULD stop processing and not answer the request. For a gateway
that means dropping its own wait and telling the backend. Clients get no
session here and number requests from zero, so a cancellation only ever
touches the caller's own, unambiguous request.
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from starlette.requests import Request

from authmcp_gateway.mcp import store
from authmcp_gateway.mcp.handler import McpHandler
from authmcp_gateway.mcp.proxy import McpProxy


def _request(body: dict, token: str = "alice") -> Request:
    payload = json.dumps(body).encode()

    async def receive():
        return {"type": "http.request", "body": payload, "more_body": False}

    scope = {
        "type": "http",
        "method": "POST",
        "path": "/mcp",
        "headers": [(b"authorization", f"Bearer {token}".encode())],
        "client": ("127.0.0.1", 1),
        "state": {},
    }
    return Request(scope, receive)


def _call(request_id, **arguments) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {"name": "slow", "arguments": arguments},
    }


def _cancel(request_id) -> dict:
    return {
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": {"requestId": request_id, "reason": "user gave up"},
    }


class _Backend:
    """A backend whose tool only answers when the test releases it."""

    def __init__(self):
        self.release = asyncio.Event()
        self.started = asyncio.Queue()
        self.calls: list = []
        self.cancelled: list = []

    async def handle(self, request: httpx.Request) -> httpx.Response:
        message = json.loads(request.content)
        method = message.get("method")
        if method == "notifications/cancelled":
            self.cancelled.append(message["params"])
            return httpx.Response(202)
        if method.startswith("notifications/"):
            return httpx.Response(202)
        if method == "initialize":
            result: dict = {"capabilities": {"tools": {}}}
        elif method == "tools/list":
            result = {"tools": [{"name": "slow", "inputSchema": {"type": "object"}}]}
        else:
            self.calls.append(message["id"])
            self.started.put_nowait(message["id"])
            await self.release.wait()
            result = {"content": [{"type": "text", "text": "done"}]}
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": message["id"], "result": result})


@pytest.fixture
def backend():
    return _Backend()


@pytest.fixture
def handler(db_path, backend, monkeypatch):
    from authmcp_gateway.auth.user_store import init_database

    init_database(db_path)
    store.init_mcp_database(db_path)
    store.create_mcp_server(db_path, "backend", "http://backend.test/mcp")
    real_client = httpx.AsyncClient
    transport = httpx.MockTransport(backend.handle)
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: real_client(transport=transport))
    return McpHandler(db_path, proxy=McpProxy(db_path))


async def _start(handler, backend, body, token="alice"):
    task = asyncio.create_task(handler.handle_request(_request(body, token)))
    backend_id = await asyncio.wait_for(backend.started.get(), 10)
    return task, backend_id


def _result_text(response) -> str:
    return json.loads(response.body)["result"]["content"][0]["text"]


@pytest.mark.asyncio
async def test_cancel_stops_the_call_and_tells_the_backend(handler, backend):
    call, backend_id = await _start(handler, backend, _call(7))

    ack = await handler.handle_request(_request(_cancel(7)))
    response = await asyncio.wait_for(call, 5)

    assert ack.status_code == 202
    assert response.body == b""  # no JSON-RPC answer for a cancelled request
    assert response.media_type == "text/event-stream"
    assert backend.cancelled == [{"requestId": backend_id, "reason": "user gave up"}]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "request_id,token",
    [(8, "alice"), ("7", "alice"), (7, "mallory")],
    ids=["other-id", "string-is-not-int", "other-caller"],
)
async def test_cancel_that_does_not_match_leaves_the_call_alone(
    handler, backend, request_id, token
):
    call, _ = await _start(handler, backend, _call(7))

    ack = await handler.handle_request(_request(_cancel(request_id), token))
    backend.release.set()

    assert ack.status_code == 202
    assert _result_text(await asyncio.wait_for(call, 5)) == "done"
    assert backend.cancelled == []


@pytest.mark.asyncio
async def test_an_ambiguous_cancel_cancels_nothing(handler, backend):
    """Two connections of one caller may both be on request 7."""
    first, _ = await _start(handler, backend, _call(7))
    second, _ = await _start(handler, backend, _call(7))

    await handler.handle_request(_request(_cancel(7)))
    backend.release.set()

    assert _result_text(await asyncio.wait_for(first, 5)) == "done"
    assert _result_text(await asyncio.wait_for(second, 5)) == "done"
    assert backend.cancelled == []


@pytest.mark.asyncio
async def test_cancelling_a_waiting_duplicate_spares_the_original(handler, backend):
    original, _ = await _start(handler, backend, _call(1, client_request_id="x"))
    duplicate = asyncio.create_task(
        handler.handle_request(_request(_call(2, client_request_id="x")))
    )
    await asyncio.sleep(0.3)

    await handler.handle_request(_request(_cancel(2)))
    assert (await asyncio.wait_for(duplicate, 5)).body == b""
    backend.release.set()

    assert _result_text(await asyncio.wait_for(original, 5)) == "done"
    assert len(backend.calls) == 1
    assert backend.cancelled == []


@pytest.mark.asyncio
async def test_cancelling_the_original_does_not_strand_duplicates(handler, backend):
    original, _ = await _start(handler, backend, _call(1, client_request_id="x"))
    duplicate = asyncio.create_task(
        handler.handle_request(_request(_call(2, client_request_id="x")))
    )
    await asyncio.sleep(0.3)

    await handler.handle_request(_request(_cancel(1)))
    await asyncio.wait_for(original, 5)
    answer = json.loads((await asyncio.wait_for(duplicate, 5)).body)

    assert "error" in answer
    # and a later retry runs again instead of waiting on the dead call
    backend.release.set()
    retry = await asyncio.wait_for(
        handler.handle_request(_request(_call(3, client_request_id="x"))), 5
    )
    assert _result_text(retry) == "done"

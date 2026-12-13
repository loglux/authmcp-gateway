"""What a backend says while a call is still running (progress, log messages)
reaches the client as it happens, in either protocol era.
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from authmcp_gateway.app import create_app
from authmcp_gateway.config import AppConfig, AuthConfig, JWTConfig, RateLimitConfig
from authmcp_gateway.mcp import store

MODERN = "2026-07-28"
META = "io.modelcontextprotocol/"
TOKEN = "modern-test-static-token"
BASE = "http://gateway.test"
_RealClient = httpx.AsyncClient


def _note(method, **params):
    return {"jsonrpc": "2.0", "method": method, "params": params}


class _Backend:
    """A backend that reports progress and logs while a tool runs."""

    def __init__(self):
        self.modern = False
        self.release = asyncio.Event()
        self.release.set()
        self.closed = asyncio.Event()
        self.finished = asyncio.Event()
        self.quiet = False
        self.calls: list = []
        self.cancelled: list = []

    async def handle(self, request: httpx.Request) -> httpx.Response:
        message = json.loads(request.content)
        method, params = message.get("method"), message.get("params") or {}
        if method == "notifications/cancelled":
            self.cancelled.append(params)
        if method.startswith("notifications/"):
            return httpx.Response(202)
        answer = {"jsonrpc": "2.0", "id": message["id"]}
        if method == "server/discover":
            if not self.modern:
                error = {"code": -32601, "message": "Method not found"}
                return httpx.Response(200, json={**answer, "error": error})
            result = {"supportedVersions": [MODERN], "capabilities": {"tools": {}}}
        elif method == "initialize":
            result = {"capabilities": {"tools": {}}}
        elif method == "tools/list":
            result = {"tools": [{"name": "work", "inputSchema": {"type": "object"}}]}
        else:
            self.calls.append(params)
            done = {**answer, "result": {"content": [{"type": "text", "text": "done"}]}}
            if self.quiet:
                return httpx.Response(200, json=done)
            token = (params.get("_meta") or {}).get("progressToken")
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                content=self._stream(token, done),
            )
        return httpx.Response(200, json={**answer, "result": result})

    async def _stream(self, token, done):
        def event(message):
            return f"data: {json.dumps(message)}\n\n".encode()

        try:
            if token is not None:
                yield event(_note("notifications/progress", progressToken=token, progress=1))
                yield event(_note("notifications/progress", progressToken="other", progress=9))
            yield event(_note("notifications/message", level="debug", data="detail"))
            yield event(_note("notifications/message", level="error", data="trouble"))
            await self.release.wait()
            yield event(done)
            self.finished.set()
        finally:
            self.closed.set()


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


class _Exchange:
    """One POST /mcp driven over ASGI, so that output can be read as it comes."""

    def __init__(self, app, body, headers):
        self.sent: asyncio.Queue = asyncio.Queue()
        self.disconnect = asyncio.Event()
        self.status = None
        self.content_type = ""
        self.text = ""
        payload = json.dumps(body).encode()
        delivered = False

        async def receive():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": payload, "more_body": False}
            await self.disconnect.wait()
            return {"type": "http.disconnect"}

        headers = {
            "authorization": f"Bearer {TOKEN}",
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
            **{k.lower(): v for k, v in headers.items()},
        }
        scope = {
            "type": "http",
            "asgi": {"version": "3.0", "spec_version": "2.3"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/mcp",
            "raw_path": b"/mcp",
            "query_string": b"",
            "root_path": "",
            "headers": [(k.encode(), v.encode()) for k, v in headers.items()],
            "client": ("127.0.0.1", 1),
            "server": ("gateway.test", 80),
        }
        self.task = asyncio.create_task(app(scope, receive, self.sent.put))

    async def read(self):
        message = await asyncio.wait_for(self.sent.get(), 10)
        if message["type"] == "http.response.start":
            self.status = message["status"]
            self.content_type = dict(message["headers"]).get(b"content-type", b"").decode()
            return True
        self.text += message.get("body", b"").decode()
        return message.get("more_body", False)

    async def until(self, needle):
        while needle not in self.text:
            assert await self.read(), self.text

    async def finish(self):
        while await self.read():
            pass
        await asyncio.wait_for(self.task, 10)
        return self

    def events(self):
        return [json.loads(x[5:]) for x in self.text.splitlines() if x.startswith("data:")]


def _old(app, request_id=1, method="tools/call", accept=None, **meta):
    params = {"name": "work", "arguments": {}}
    if meta:
        params["_meta"] = meta
    body = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
    return _Exchange(app, body, {"accept": accept} if accept else {})


def _new(app, **meta):
    meta = {META + "protocolVersion": MODERN, META + "clientCapabilities": {}, **meta}
    params = {"name": "work", "arguments": {}, "_meta": meta}
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
    headers = {"MCP-Protocol-Version": MODERN, "Mcp-Method": "tools/call", "Mcp-Name": "work"}
    return _Exchange(app, body, headers)


def _methods(events):
    return [e.get("method", "result") for e in events]


@pytest.mark.asyncio
async def test_old_client_gets_progress_and_logs_with_its_own_token(app, backend):
    reply = await _old(app, progressToken="mine").finish()

    assert reply.status == 200 and "text/event-stream" in reply.content_type
    events = reply.events()
    assert _methods(events) == [
        "notifications/progress",
        "notifications/message",
        "notifications/message",
        "result",
    ]
    assert events[0]["params"] == {"progressToken": "mine", "progress": 1}
    assert events[-1]["id"] == 1
    assert events[-1]["result"]["content"][0]["text"] == "done"
    # The backend session is shared, so it is given a token of the gateway's.
    assert backend.calls[0]["_meta"]["progressToken"] != "mine"


@pytest.mark.asyncio
async def test_progress_arrives_while_the_call_is_still_running(app, backend):
    backend.release.clear()
    reply = _old(app, progressToken="mine")

    await reply.until("notifications/progress")

    assert not backend.finished.is_set()
    backend.release.set()
    await reply.finish()
    assert _methods(reply.events())[-1] == "result"


@pytest.mark.asyncio
async def test_a_call_with_nothing_to_report_is_answered_as_before(app, backend):
    backend.quiet = True

    reply = await _old(app, progressToken="mine").finish()

    assert reply.content_type.startswith("application/json")
    assert json.loads(reply.text)["result"]["content"][0]["text"] == "done"


@pytest.mark.asyncio
async def test_client_that_cannot_read_a_stream_gets_plain_json(app, backend):
    reply = await _old(app, accept="application/json", progressToken="mine").finish()

    assert reply.content_type.startswith("application/json")
    assert json.loads(reply.text)["result"]["content"][0]["text"] == "done"


@pytest.mark.asyncio
@pytest.mark.parametrize("backend_is_modern", [False, True], ids=["old", "new"])
async def test_modern_client_gets_progress_but_no_unasked_logs(app, backend, backend_is_modern):
    backend.modern = backend_is_modern

    reply = await _new(app, progressToken=7).finish()

    events = reply.events()
    assert _methods(events) == ["notifications/progress", "result"]
    assert events[0]["params"]["progressToken"] == 7
    assert events[-1]["result"]["resultType"] == "complete"
    assert META + "logLevel" not in backend.calls[0].get("_meta", {})


@pytest.mark.asyncio
@pytest.mark.parametrize("backend_is_modern", [False, True], ids=["old", "new"])
async def test_modern_client_gets_logs_at_the_level_it_asked_for(app, backend, backend_is_modern):
    backend.modern = backend_is_modern

    reply = await _new(app, **{META + "logLevel": "warning"}).finish()

    logs = [e["params"]["data"] for e in reply.events() if e.get("method")]
    assert logs == ["trouble"]
    if backend_is_modern:
        assert backend.calls[0]["_meta"][META + "logLevel"] == "warning"


@pytest.mark.asyncio
async def test_modern_client_leaving_mid_stream_stops_the_backend_call(app, backend):
    backend.release.clear()
    reply = _new(app, progressToken=7)
    await reply.until("notifications/progress")

    reply.disconnect.set()

    await asyncio.wait_for(backend.closed.wait(), 10)
    assert not backend.finished.is_set()


@pytest.mark.asyncio
async def test_old_client_leaving_mid_stream_does_not_cancel(app, backend):
    """Before 2026-07-28 a dropped connection is not a cancellation."""
    backend.release.clear()
    reply = _old(app, progressToken="mine")
    await reply.until("notifications/progress")

    reply.disconnect.set()
    await asyncio.wait_for(reply.task, 10)
    backend.release.set()

    await asyncio.wait_for(backend.finished.wait(), 10)


@pytest.mark.asyncio
async def test_cancel_notification_ends_the_stream(app, backend):
    backend.release.clear()
    reply = _old(app, request_id=5, progressToken="mine")
    await reply.until("notifications/progress")

    cancel = _note("notifications/cancelled", requestId=5)
    ack = await _Exchange(app, cancel, {}).finish()
    await reply.finish()

    assert ack.status == 202
    assert "result" not in _methods(reply.events())
    assert backend.cancelled

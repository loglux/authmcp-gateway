"""Carry what a backend says during a call to the client that made it.

A call normally ends in one JSON answer. If the backend reports progress or
logs while it works, and the client can read an event stream, the answer
becomes a stream: each report as it arrives, then the result. A call with
nothing to report is answered exactly as before.

The proxy feeds the relay through :func:`post`; :func:`serve` turns what was
fed into the response.
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from contextvars import ContextVar
from typing import Any, AsyncIterator, Awaitable, Callable, Dict, Optional, Set, cast

import httpx
from starlette.requests import Request
from starlette.responses import Response, StreamingResponse

logger = logging.getLogger(__name__)

#: Methods a backend may talk during.
RELAYED_METHODS = frozenset({"tools/call", "prompts/get", "resources/read"})
_LEVELS = ("debug", "info", "notice", "warning", "error", "critical", "alert", "emergency")
_META = "io.modelcontextprotocol/"
_INTERNAL_ERROR = -32603

# Calls whose client went away without cancelling; kept until they finish.
_detached: Set["asyncio.Task[Any]"] = set()


class Relay:
    """What one client asked to hear about its call."""

    def __init__(self, progress_token: Any, log_level: Optional[str], all_logs: bool) -> None:
        self.progress_token = progress_token
        self.log_level = log_level
        #: Older clients take whatever the backend logs.
        self.all_logs = all_logs
        #: The token the backend was given in place of the client's: backend
        #: sessions are shared, so two clients' tokens could collide.
        self.backend_token: Optional[str] = None
        self.queue: "asyncio.Queue[Dict[str, Any]]" = asyncio.Queue()

    def accept(self, message: Dict[str, Any]) -> None:
        """Keep a backend notification if this client wants it."""
        method, params = message.get("method"), message.get("params")
        if not isinstance(params, dict):
            return
        if method == "notifications/progress":
            if self.backend_token is None or params.get("progressToken") != self.backend_token:
                return
            params = {**params, "progressToken": self.progress_token}
        elif method == "notifications/message":
            if not self.all_logs and not self._loud_enough(params.get("level")):
                return
        else:
            return
        self.queue.put_nowait({"jsonrpc": "2.0", "method": method, "params": params})

    def _loud_enough(self, level: Any) -> bool:
        if self.log_level not in _LEVELS or level not in _LEVELS:
            return False
        return _LEVELS.index(level) >= _LEVELS.index(self.log_level)

    def outgoing(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """The request to the backend, asking for what this client wants."""
        params = dict(payload.get("params") or {})
        meta = dict(params.get("_meta") or {})
        if self.progress_token is not None:
            self.backend_token = f"gw-{uuid.uuid4().hex}"
            meta["progressToken"] = self.backend_token
        if _META + "protocolVersion" in meta:  # a 2026-07-28 backend logs on request
            level = self.log_level or ("info" if self.all_logs else None)
            if level:
                meta[_META + "logLevel"] = level
        if not meta:
            return payload
        params["_meta"] = meta
        return {**payload, "params": params}


#: Set while a call whose client can be told things is served.
current_relay: ContextVar[Optional[Relay]] = ContextVar("mcp_relay", default=None)


def relay_for(request: Request, params: Any, modern: bool) -> Optional[Relay]:
    """The relay for this request, or None if there is nothing it could get."""
    if "text/event-stream" not in request.headers.get("accept", ""):
        return None
    meta = params.get("_meta") if isinstance(params, dict) else None
    meta = meta if isinstance(meta, dict) else {}
    token = meta.get("progressToken")
    if isinstance(token, bool) or not isinstance(token, (str, int)):
        token = None
    if not modern:
        return Relay(token, None, all_logs=True)
    level = meta.get(_META + "logLevel")
    level = level if level in _LEVELS else None
    if token is None and level is None:
        return None
    return Relay(token, level, all_logs=False)


async def post(
    client: httpx.AsyncClient,
    url: str,
    payload: Dict[str, Any],
    headers: Dict[str, str],
    timeout: float,
) -> httpx.Response:
    """POST to a backend, passing on what it says while the call runs.

    Returns the response as ``client.post`` would, without the notifications.
    """
    relay = current_relay.get()
    if relay is None or payload.get("method") not in RELAYED_METHODS:
        return await client.post(url, json=payload, headers=headers, timeout=timeout)

    async with client.stream(
        "POST", url, json=relay.outgoing(payload), headers=headers, timeout=timeout
    ) as response:
        if "text/event-stream" not in response.headers.get("content-type", ""):
            await response.aread()
            return response
        kept = []
        async for line in response.aiter_lines():
            if line.startswith("data:"):
                try:
                    message = json.loads(line[5:])
                except json.JSONDecodeError:
                    message = None
                if isinstance(message, dict) and "method" in message and "id" not in message:
                    relay.accept(message)
                    continue
            kept.append(line)
        # The body is already decoded; drop what described it on the wire.
        wire = ("content-encoding", "content-length", "transfer-encoding")
        return httpx.Response(
            response.status_code,
            headers={k: v for k, v in response.headers.items() if k.lower() not in wire},
            content="\n".join(kept).encode("utf-8"),
            request=response.request,
        )


def _event(data: str) -> bytes:
    return f"event: message\ndata: {data}\n\n".encode("utf-8")


async def serve(
    relay: Relay,
    request_id: Any,
    run: Callable[[], Awaitable[Response]],
    abandon: Optional[Callable[[], Awaitable[None]]] = None,
) -> Response:
    """Run a call; answer with a stream if the backend has something to say.

    ``abandon`` is given when a client that goes away means the call is off.
    Without it the call is left to finish.
    """
    token = current_relay.set(relay)
    try:
        task = asyncio.ensure_future(run())  # the task inherits the relay
    finally:
        current_relay.reset(token)
    first = asyncio.ensure_future(relay.queue.get())
    try:
        await asyncio.wait({task, first}, return_when=asyncio.FIRST_COMPLETED)
    except asyncio.CancelledError:
        task.cancel()
        first.cancel()
        raise
    if not first.done() and relay.queue.empty():
        first.cancel()
        return task.result()
    return StreamingResponse(
        _events(relay, request_id, task, first, abandon),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


async def _events(
    relay: Relay,
    request_id: Any,
    task: "asyncio.Task[Response]",
    waiting: "asyncio.Future[Dict[str, Any]]",
    abandon: Optional[Callable[[], Awaitable[None]]],
) -> AsyncIterator[bytes]:
    try:
        while True:
            if waiting.done():
                yield _event(json.dumps(waiting.result()))
            elif not relay.queue.empty():
                waiting.cancel()
                yield _event(json.dumps(relay.queue.get_nowait()))
            elif task.done():
                break
            else:
                await asyncio.wait(
                    cast("Set[asyncio.Future[Any]]", {task, waiting}),
                    return_when=asyncio.FIRST_COMPLETED,
                )
                continue
            waiting = asyncio.ensure_future(relay.queue.get())
        try:
            body = bytes(task.result().body)
        except Exception as exc:  # noqa: BLE001 — the stream has to end with an answer
            logger.exception("Call failed while streaming: %s", exc)
            error = {"code": _INTERNAL_ERROR, "message": "Internal error"}
            body = json.dumps({"jsonrpc": "2.0", "id": request_id, "error": error}).encode()
        if body:  # a cancelled call has no answer
            yield _event(body.decode("utf-8"))
    finally:
        waiting.cancel()
        if not task.done():
            if abandon is None:
                _detached.add(task)
                task.add_done_callback(_detached.discard)
            else:
                task.cancel()
                # Not awaited: this scope is itself being cancelled.
                notice = asyncio.ensure_future(abandon())
                _detached.add(notice)
                notice.add_done_callback(_detached.discard)

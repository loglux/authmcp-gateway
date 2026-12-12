"""Calls in progress, so ``notifications/cancelled`` can stop one.

Clients get no session from the gateway and number their requests from zero,
so a request id alone says little. A call is found by who made it (their
credential) and the id together, and only when that names exactly one call.
"""

from __future__ import annotations

import asyncio
import hashlib
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

from starlette.requests import Request

#: Requests that wait on a backend and are worth stopping.
CANCELLABLE_METHODS = frozenset(
    {"tools/call", "resources/read", "prompts/get", "completion/complete"}
)


@dataclass
class InFlightCall:
    """One client request being served."""

    task: Optional[asyncio.Future] = None
    cancelled_by_client: bool = False
    #: (server, request id) once the request has been sent to a backend.
    backend: Optional[Tuple[Dict[str, Any], int]] = None


#: The call the running task is serving; the proxy records its backend here.
current_call: ContextVar[Optional[InFlightCall]] = ContextVar("mcp_current_call", default=None)


def _key(request: Request, request_id: Any) -> Tuple[str, str]:
    credential = request.headers.get("authorization")
    if not credential:
        host = request.client.host if request.client else ""
        credential = f"{host}|{request.headers.get('user-agent', '')}"
    # repr keeps the id 7 and the id "7" apart.
    return hashlib.sha256(credential.encode()).hexdigest(), repr(request_id)


class CallRegistry:
    """The cancellable calls in progress in this process."""

    def __init__(self) -> None:
        self._calls: Dict[Tuple[str, str], List[InFlightCall]] = {}

    async def run(
        self, request: Request, request_id: Any, serve: Callable[[], Awaitable[Any]]
    ) -> Tuple[InFlightCall, Any]:
        """Serve a request as a task that ``find`` can reach.

        Returns the call and the result, which is None if the client cancelled.
        """
        key = _key(request, request_id)
        call = InFlightCall()
        token = current_call.set(call)
        try:
            call.task = asyncio.ensure_future(serve())  # the task inherits `call`
        finally:
            current_call.reset(token)
        self._calls.setdefault(key, []).append(call)
        try:
            return call, await call.task
        except asyncio.CancelledError:
            if not call.cancelled_by_client:
                raise
            return call, None
        finally:
            calls = self._calls[key]
            calls.remove(call)
            if not calls:
                del self._calls[key]

    def find(self, request: Request, request_id: Any) -> Optional[InFlightCall]:
        """The caller's one call with this id, or None if absent or ambiguous."""
        if isinstance(request_id, bool) or not isinstance(request_id, (str, int)):
            return None
        calls = self._calls.get(_key(request, request_id), [])
        return calls[0] if len(calls) == 1 else None

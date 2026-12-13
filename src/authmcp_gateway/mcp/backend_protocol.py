"""MCP 2026-07-28 on the backend side of the gateway.

Which revision a backend speaks is found by asking it ``server/discover``; a
modern one is then sent self-describing requests with no handshake and no
session. Its questions to the user (``input_required``) travel to the client
and the answers travel back.

Used only while the 2026-07-28 switch is on (see ``modern.py``).
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import time
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Tuple

import httpx

from authmcp_gateway import __version__

from ._protocol import MODERN_PROTOCOL_VERSIONS, VERSION_HEADER_SINCE
from .param_headers import encode

LEGACY = "legacy"
MODERN = MODERN_PROTOCOL_VERSIONS[-1]

_META = "io.modelcontextprotocol/"
_HEADER_MISMATCH = -32020
_MISSING_CAPABILITY = -32021
_UNSUPPORTED_VERSION = -32022

#: Methods a backend may answer with ``input_required``.
INPUT_METHODS = frozenset({"tools/call", "prompts/get", "resources/read"})
#: Questions the gateway can carry to a client. Extensions are not among them.
_CARRIED_CAPABILITIES = ("elicitation", "sampling", "roots")
_STATE_TTL_SECONDS = 3600
# Lives as long as the process: after a restart an unanswered question has to
# be asked again.
_STATE_KEY = os.urandom(32)


@dataclass
class ClientContext:
    """What the current modern client said it can do, and what it answered."""

    capabilities: Dict[str, Any] = field(default_factory=dict)
    input_responses: Any = None
    #: The backend's own requestState, unsealed.
    request_state: Optional[str] = None
    idempotency_key: Optional[str] = None


#: Set while a modern client's request is served; None for older clients.
client_context: ContextVar[Optional[ClientContext]] = ContextVar("mcp_client_context", default=None)


class BackendEras:
    """What each backend was found to speak, until its URL changes."""

    def __init__(self) -> None:
        self._known: Dict[int, Tuple[str, str, Dict[str, Any]]] = {}
        # Kept apart from the era: a failed health check must not drop the
        # revision a live session was opened with.
        self._versions: Dict[int, Tuple[str, str]] = {}

    def version(self, server: Dict[str, Any]) -> Optional[str]:
        """The revision agreed on in this backend's last ``initialize``."""
        entry = self._versions.get(server["id"])
        return entry[1] if entry and entry[0] == server["url"] else None

    def set_version(self, server: Dict[str, Any], version: Optional[str]) -> None:
        if version is None:
            self._versions.pop(server["id"], None)
        else:
            self._versions[server["id"]] = (server["url"], version)

    def version_headers(self, server: Dict[str, Any]) -> Dict[str, str]:
        version = self.version(server)
        if version is None or version < VERSION_HEADER_SINCE:
            return {}
        return {"MCP-Protocol-Version": version}

    def get(self, server: Dict[str, Any]) -> Optional[str]:
        entry = self._known.get(server["id"])
        return entry[1] if entry and entry[0] == server["url"] else None

    def capabilities(self, server: Dict[str, Any]) -> Dict[str, Any]:
        entry = self._known.get(server["id"])
        return entry[2] if entry else {}

    def set(
        self, server: Dict[str, Any], era: str, capabilities: Optional[Dict[str, Any]] = None
    ) -> None:
        self._known[server["id"]] = (server["url"], era, capabilities or {})

    def forget(self, server_id: Optional[int] = None) -> None:
        if server_id is None:
            self._known.clear()
        else:
            self._known.pop(server_id, None)


def modern_request(
    headers: Dict[str, str],
    method: str,
    params: Dict[str, Any],
    capabilities: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, str], Dict[str, Any]]:
    """The headers and params of a 2026-07-28 request."""
    headers = {**headers, "MCP-Protocol-Version": MODERN, "Mcp-Method": method}
    name = params.get("uri") if method == "resources/read" else None
    if method in ("tools/call", "prompts/get"):
        name = params.get("name")
    if isinstance(name, str):
        headers["Mcp-Name"] = encode(name)
    meta = {
        _META + "protocolVersion": MODERN,
        _META + "clientInfo": {"name": "authmcp-gateway", "version": __version__},
        _META + "clientCapabilities": capabilities or {},
    }
    return headers, {**params, "_meta": meta}


async def probe(
    client: httpx.AsyncClient,
    server: Dict[str, Any],
    headers: Dict[str, str],
    timeout: float,
    eras: BackendEras,
) -> str:
    """Ask a backend which revision it speaks and remember the answer.

    A probe that got no usable answer (unreachable, unauthorised, failing)
    says nothing: the backend is treated as old this time and asked again.
    """
    known = eras.get(server)
    if known is not None:
        return known
    send_headers, params = modern_request(headers, "server/discover", {})
    try:
        response = await client.post(
            server["url"],
            json={"jsonrpc": "2.0", "id": 0, "method": "server/discover", "params": params},
            headers=send_headers,
            timeout=timeout,
        )
    except httpx.HTTPError:
        return LEGACY
    if response.status_code in (401, 403, 408, 429) or response.status_code >= 500:
        return LEGACY

    body = read_body(response)
    result = body.get("result")
    if isinstance(result, dict) and MODERN in (result.get("supportedVersions") or []):
        capabilities = result.get("capabilities")
        eras.set(server, MODERN, capabilities if isinstance(capabilities, dict) else {})
        return MODERN
    error = body.get("error")
    code = error.get("code") if isinstance(error, dict) else None
    speaks_modern = code in (_HEADER_MISMATCH, _MISSING_CAPABILITY)
    if code == _UNSUPPORTED_VERSION:
        details = body["error"].get("data") or {}
        speaks_modern = MODERN in (details.get("supported") or [])
    era = MODERN if speaks_modern else LEGACY
    eras.set(server, era)
    return era


def read_body(response: httpx.Response) -> Dict[str, Any]:
    """The JSON-RPC message in a response of any status; {} if there is none."""
    text = response.text
    if "text/event-stream" in response.headers.get("content-type", ""):
        found: Dict[str, Any] = {}
        for line in text.splitlines():
            if line.startswith("data:"):
                try:
                    message = json.loads(line[5:])
                except json.JSONDecodeError:
                    continue
                if isinstance(message, dict) and ("result" in message or "error" in message):
                    found = message
        return found
    try:
        message = json.loads(text)
    except json.JSONDecodeError:
        return {}
    return message if isinstance(message, dict) else {}


def carried_capabilities(method: str) -> Dict[str, Any]:
    """What to declare to a backend on behalf of the current client."""
    context = client_context.get()
    if context is None or method not in INPUT_METHODS:
        return {}
    return {
        name: context.capabilities[name]
        for name in _CARRIED_CAPABILITIES
        if name in context.capabilities
    }


def wants_input(data: Dict[str, Any]) -> bool:
    result = data.get("result")
    return isinstance(result, dict) and result.get("resultType") == "input_required"


def for_old_client(data: Dict[str, Any]) -> Dict[str, Any]:
    """Give a modern backend's answer the shape older clients know."""
    result = data.get("result")
    if isinstance(result, dict):
        for key in ("resultType", "ttlMs", "cacheScope"):
            result.pop(key, None)
        meta = result.get("_meta")
        if isinstance(meta, dict):
            meta.pop(_META + "serverInfo", None)
            if not meta:
                del result["_meta"]
    return data


# --------------------------------------------------------------------------
# requestState
#
# The backend sees one caller, the gateway, for all its users, so it cannot
# tell whose question is being answered. The gateway therefore seals the state
# to the user and the request it was issued for.
# --------------------------------------------------------------------------


class InvalidRequestState(ValueError):
    """The requestState was not issued for this user and request."""


def seal_state(
    backend_state: Optional[str],
    idempotency_key: Optional[str],
    user_id: Optional[int],
    scope: str,
) -> str:
    """The requestState given to the client for this user and request."""
    payload = {
        "u": user_id,
        "s": scope,
        "e": int(time.time()) + _STATE_TTL_SECONDS,
        "st": backend_state,
        "k": idempotency_key,
    }
    body = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    return f"{body}.{_sign(body)}"


def open_state(
    state: Any, user_id: Optional[int], scope: str
) -> Tuple[Optional[str], Optional[str]]:
    """(backend requestState, idempotency key) sealed in ``state``."""
    if not isinstance(state, str) or "." not in state:
        raise InvalidRequestState("Invalid requestState")
    body, signature = state.rsplit(".", 1)
    if not hmac.compare_digest(signature.encode("utf-8"), _sign(body).encode("ascii")):
        raise InvalidRequestState("Invalid requestState")
    try:
        payload = json.loads(base64.urlsafe_b64decode(body))
    except (binascii.Error, ValueError) as exc:
        raise InvalidRequestState("Invalid requestState") from exc
    if payload["u"] != user_id or payload["s"] != scope or payload["e"] < time.time():
        raise InvalidRequestState("Invalid or expired requestState")
    return payload["st"], payload["k"]


def _sign(body: str) -> str:
    return hmac.new(_STATE_KEY, body.encode("utf-8"), hashlib.sha256).hexdigest()

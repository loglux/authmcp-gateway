"""Pure ASGI tests for McpAuthMiddleware + ContentTypeFixMiddleware.

These tests don't spin up Starlette or uvicorn — they invoke the
middleware's ``__call__(scope, receive, send)`` directly and inspect
which messages reach the wrapped inner app vs which 401/403 short-circuit
before the inner app is called.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List
from urllib.parse import urlsplit

import jwt as pyjwt
import pytest

from authmcp_gateway import middleware as mw
from authmcp_gateway.auth.user_store import create_user
from authmcp_gateway.config import JWTConfig
from authmcp_gateway.mcp.store import init_mcp_database

# ---------------------------------------------------------------------------
# ASGI test harness
# ---------------------------------------------------------------------------


class _RecordingApp:
    """Inner ASGI app that records whether it was called and lets tests
    drive a stub response back through `send`."""

    def __init__(self, status: int = 200, body: bytes = b'{"ok": true}'):
        self.called = False
        self.status = status
        self.body = body

    async def __call__(self, scope, receive, send):
        self.called = True
        await send(
            {
                "type": "http.response.start",
                "status": self.status,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": self.body, "more_body": False})


def _make_scope(
    *,
    path: str = "/mcp",
    method: str = "POST",
    headers: dict | None = None,
    client_host: str = "127.0.0.1",
) -> dict:
    raw_headers = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    return {
        "type": "http",
        "method": method,
        "path": path,
        "headers": raw_headers,
        "client": (client_host, 12345),
    }


async def _drive(middleware, scope, body: bytes = b"") -> List[Dict[str, Any]]:
    """Run the middleware against a scope+body and return all messages it
    sent back through `send`."""
    sent_messages: List[Dict[str, Any]] = []
    body_consumed = False

    async def receive():
        nonlocal body_consumed
        if body_consumed:
            return {"type": "http.disconnect"}
        body_consumed = True
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message):
        sent_messages.append(message)

    await middleware(scope, receive, send)
    return sent_messages


def _status_of(messages: List[Dict[str, Any]]) -> int | None:
    for msg in messages:
        if msg.get("type") == "http.response.start":
            return msg.get("status")
    return None


def _body_of(messages: List[Dict[str, Any]]) -> bytes:
    return b"".join(m.get("body", b"") for m in messages if m.get("type") == "http.response.body")


def _header(messages: List[Dict[str, Any]], name: str) -> str | None:
    """Return the value of a response header (case-insensitive), or None."""
    name_lower = name.lower().encode()
    for msg in messages:
        if msg.get("type") == "http.response.start":
            for k, v in msg.get("headers", []):
                if k.lower() == name_lower:
                    return v.decode("utf-8", errors="ignore")
    return None


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def jwt_cfg() -> JWTConfig:
    return JWTConfig(
        algorithm="HS256",
        secret_key="test-secret-key-at-least-32-characters-long-for-hmac",
        access_token_expire_minutes=30,
        enforce_single_session=False,
    )


@pytest.fixture
def auth_middleware(initialized_db, jwt_cfg):
    """Build McpAuthMiddleware around a recording inner app, with the
    middleware globals reset to a known state."""
    # The application always has both sets of tables
    init_mcp_database(initialized_db)
    # Tokens in these tests carry sub=1: the user they act for must exist
    create_user(initialized_db, "alice", "alice@example.com", "unused-password-hash")
    inner = _RecordingApp()
    mw.set_middleware_config(
        static_bearer_tokens=set(),
        trusted_ips=set(),
        allowed_origins=set(),
        auth_required=True,
        streamable_path="/mcp",
    )
    middleware = mw.McpAuthMiddleware(
        app=inner,
        jwt_config=jwt_cfg,
        auth_db_path=initialized_db,
        mcp_public_url="https://mcp.example.com",
        oauth_scopes="openid profile email",
    )
    return middleware, inner


def _make_jwt(
    jwt_cfg: JWTConfig,
    *,
    sub: str = "1",
    typ: str = "access",
    jti: str = "test-jti",
    extra: dict | None = None,
) -> str:
    from datetime import datetime, timedelta, timezone

    payload = {
        "sub": sub,
        "username": "alice",
        "type": typ,
        "iat": datetime.now(timezone.utc),
        "exp": datetime.now(timezone.utc) + timedelta(hours=1),
        "jti": jti,
        "aud": "https://mcp.example.com",
    }
    if extra:
        payload.update(extra)
    if payload["aud"] is None:
        del payload["aud"]
    return pyjwt.encode(payload, jwt_cfg.secret_key, algorithm="HS256")


# ---------------------------------------------------------------------------
# McpAuthMiddleware
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_websocket_scope_passes_through(auth_middleware):
    middleware, inner = auth_middleware
    scope = {"type": "websocket"}

    async def receive():
        return {"type": "websocket.connect"}

    async def send(_msg):
        pass

    await middleware(scope, receive, send)
    assert inner.called is True


@pytest.mark.asyncio
async def test_well_known_path_bypasses_auth(auth_middleware):
    """`/.well-known/...` is the OAuth discovery endpoint — must not require auth."""
    middleware, inner = auth_middleware
    messages = await _drive(
        middleware, _make_scope(path="/.well-known/oauth-authorization-server", method="GET")
    )
    assert inner.called is True
    assert _status_of(messages) == 200


@pytest.mark.asyncio
async def test_health_path_bypasses_auth(auth_middleware):
    middleware, inner = auth_middleware
    messages = await _drive(middleware, _make_scope(path="/health", method="GET"))
    assert inner.called is True
    assert _status_of(messages) == 200


@pytest.mark.asyncio
async def test_admin_path_bypasses_mcp_auth(auth_middleware):
    """Admin paths have their own AdminAuthMiddleware — McpAuthMiddleware must skip them."""
    middleware, inner = auth_middleware
    messages = await _drive(middleware, _make_scope(path="/admin/users", method="GET"))
    assert inner.called is True
    assert _status_of(messages) == 200


@pytest.mark.asyncio
async def test_disallowed_origin_returns_403(auth_middleware):
    middleware, inner = auth_middleware
    mw.set_middleware_config(
        static_bearer_tokens=set(),
        trusted_ips=set(),
        allowed_origins={"https://allowed.example.com"},
        auth_required=True,
        streamable_path="/mcp",
    )
    messages = await _drive(
        middleware,
        _make_scope(headers={"origin": "https://attacker.example.com"}),
    )
    assert _status_of(messages) == 403
    assert inner.called is False


# Without ALLOWED_ORIGINS, MCP paths still validate Origin (DNS rebinding):
# only the public URL's own origin and loopback pages get through. 401 below
# means "the origin was accepted and authentication ran next".


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/mcp", "/mcp/whatsapp", "/mcp/messages", "/mcp-internal"])
@pytest.mark.parametrize(
    "origin",
    ["https://attacker.example.com", "http://192.168.1.50:9105", "null", "garbage"],
)
async def test_unset_allowlist_rejects_foreign_origin_on_mcp_paths(auth_middleware, path, origin):
    middleware, inner = auth_middleware
    messages = await _drive(middleware, _make_scope(path=path, headers={"origin": origin}))
    assert _status_of(messages) == 403
    assert b"ALLOWED_ORIGINS" in _body_of(messages)  # tells the operator the fix
    assert inner.called is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "origin",
    [
        "PUBLIC",
        "http://localhost:6274",
        "http://127.0.0.1:9105",
        "http://[::1]:8000",
        "https://localhost",
    ],
)
async def test_unset_allowlist_accepts_own_and_loopback_origins(auth_middleware, origin):
    middleware, _ = auth_middleware
    if origin == "PUBLIC":
        parts = urlsplit(middleware.mcp_public_url)
        origin = f"{parts.scheme}://{parts.netloc}"
    messages = await _drive(middleware, _make_scope(headers={"origin": origin}))
    assert _status_of(messages) == 401


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path",
    ["/admin/api/login", "/login", "/.well-known/oauth-authorization-server", "/oauth/token"],
)
async def test_unset_allowlist_leaves_non_mcp_paths_alone(auth_middleware, path):
    """The default protects the MCP endpoint only, so nobody loses the admin
    panel or the login form when opening it by a LAN address."""
    middleware, _ = auth_middleware
    messages = await _drive(
        middleware, _make_scope(path=path, headers={"origin": "http://192.168.1.50:9105"})
    )
    assert _status_of(messages) != 403


@pytest.mark.asyncio
async def test_unset_allowlist_leaves_requests_without_origin_alone(auth_middleware):
    middleware, _ = auth_middleware
    messages = await _drive(middleware, _make_scope())
    assert _status_of(messages) == 401


@pytest.mark.asyncio
async def test_unset_allowlist_protects_mcp_when_auth_is_disabled(auth_middleware):
    middleware, inner = auth_middleware
    mw.set_middleware_config(
        static_bearer_tokens=set(),
        trusted_ips=set(),
        allowed_origins=set(),
        auth_required=False,
        streamable_path="/mcp",
    )
    messages = await _drive(
        middleware, _make_scope(headers={"origin": "https://attacker.example.com"})
    )
    assert _status_of(messages) == 403
    assert inner.called is False


@pytest.mark.asyncio
async def test_auth_required_false_passes_through(auth_middleware):
    """Global toggle: auth_required=False bypasses every other gate."""
    middleware, inner = auth_middleware
    mw.set_middleware_config(
        static_bearer_tokens=set(),
        trusted_ips=set(),
        allowed_origins=set(),
        auth_required=False,
        streamable_path="/mcp",
    )
    messages = await _drive(
        middleware,
        _make_scope(path="/mcp"),
        body=json.dumps({"jsonrpc": "2.0", "method": "tools/call", "id": 1}).encode(),
    )
    assert inner.called is True
    assert _status_of(messages) == 200


@pytest.mark.asyncio
async def test_mcp_endpoint_without_token_returns_401(auth_middleware):
    """`/mcp` (gateway endpoint) requires a bearer token — no token → 401."""
    middleware, inner = auth_middleware
    messages = await _drive(
        middleware,
        _make_scope(path="/mcp"),
        body=json.dumps({"jsonrpc": "2.0", "method": "tools/list", "id": 1}).encode(),
    )
    assert _status_of(messages) == 401
    assert inner.called is False
    assert _header(messages, "WWW-Authenticate") is not None
    assert (
        'resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"'
        in (_header(messages, "WWW-Authenticate") or "")
    )


@pytest.mark.asyncio
async def test_mcp_endpoint_with_valid_jwt_passes_through(auth_middleware, jwt_cfg):
    """A valid access JWT lets the request through to the inner app."""
    middleware, inner = auth_middleware
    token = _make_jwt(jwt_cfg)
    messages = await _drive(
        middleware,
        _make_scope(
            path="/mcp",
            headers={"authorization": f"Bearer {token}"},
        ),
        body=json.dumps({"jsonrpc": "2.0", "method": "ping", "id": 1}).encode(),
    )
    assert inner.called is True
    assert _status_of(messages) == 200


@pytest.mark.asyncio
async def test_static_bearer_token_accepted(auth_middleware):
    """Configured static bearer tokens bypass JWT verification."""
    middleware, inner = auth_middleware
    mw.set_middleware_config(
        static_bearer_tokens={"static-secret"},
        trusted_ips=set(),
        allowed_origins=set(),
        auth_required=True,
        streamable_path="/mcp",
    )
    messages = await _drive(
        middleware,
        _make_scope(
            path="/mcp",
            headers={"authorization": "Bearer static-secret"},
        ),
        body=json.dumps({"jsonrpc": "2.0", "method": "ping", "id": 1}).encode(),
    )
    assert inner.called is True
    assert _status_of(messages) == 200


@pytest.mark.asyncio
async def test_blacklisted_jwt_returns_401(auth_middleware, jwt_cfg, initialized_db):
    """A JTI that's been blacklisted (e.g. via /auth/logout) returns 401."""
    from datetime import datetime, timedelta, timezone

    from authmcp_gateway.auth.user_store import blacklist_token

    jti = "blacklisted-jti"
    token = _make_jwt(jwt_cfg, jti=jti)
    blacklist_token(initialized_db, jti, datetime.now(timezone.utc) + timedelta(hours=2))

    middleware, inner = auth_middleware
    messages = await _drive(
        middleware,
        _make_scope(
            path="/mcp",
            headers={"authorization": f"Bearer {token}"},
        ),
        body=json.dumps({"jsonrpc": "2.0", "method": "ping", "id": 1}).encode(),
    )
    assert _status_of(messages) == 401
    assert inner.called is False


@pytest.mark.asyncio
async def test_invalid_jwt_at_gateway_returns_401(auth_middleware):
    """Garbage in the Authorization header ⇒ 401 at /mcp gateway."""
    middleware, inner = auth_middleware
    messages = await _drive(
        middleware,
        _make_scope(path="/mcp", headers={"authorization": "Bearer not.a.jwt"}),
        body=json.dumps({"jsonrpc": "2.0", "method": "ping", "id": 1}).encode(),
    )
    assert _status_of(messages) == 401
    assert inner.called is False


@pytest.mark.asyncio
async def test_server_specific_tools_call_without_token_returns_401(auth_middleware):
    """`tools/call` on `/mcp/<server>` requires a token."""
    middleware, inner = auth_middleware
    messages = await _drive(
        middleware,
        _make_scope(path="/mcp/github", method="POST"),
        body=json.dumps(
            {
                "jsonrpc": "2.0",
                "method": "tools/call",
                "params": {"name": "do_thing", "arguments": {}},
                "id": 1,
            }
        ).encode(),
    )
    assert _status_of(messages) == 401
    assert inner.called is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path",
    [
        "/mcp/.well-known/oauth-protected-resource",
        "/mcp/github/.well-known/oauth-protected-resource",
        "/mcp/github/.well-known/oauth-authorization-server",
    ],
)
async def test_discovery_documents_under_mcp_stay_open(auth_middleware, path):
    """A client reads them to find out where to sign in."""
    middleware, inner = auth_middleware
    messages = await _drive(middleware, _make_scope(path=path, method="GET"))
    assert inner.called is True
    assert _status_of(messages) == 200


async def _handshake(middleware, method="initialize", **scope):
    return await _drive(
        middleware,
        _make_scope(path="/mcp/github", **scope),
        body=json.dumps({"jsonrpc": "2.0", "method": method, "id": 1}).encode(),
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["initialize", "notifications/initialized"])
async def test_server_specific_handshake_without_token_returns_401(auth_middleware, method):
    """Same as `/mcp`: a client decides from the first answer whether to sign in."""
    middleware, inner = auth_middleware
    messages = await _handshake(middleware, method)
    assert _status_of(messages) == 401
    assert inner.called is False
    headers = dict(messages[0]["headers"])
    assert b"resource_metadata" in headers[b"www-authenticate"]


@pytest.mark.asyncio
async def test_server_specific_handshake_with_token_passes(auth_middleware, jwt_cfg):
    middleware, inner = auth_middleware
    token = _make_jwt(jwt_cfg)
    messages = await _handshake(middleware, headers={"Authorization": f"Bearer {token}"})
    assert inner.called is True
    assert _status_of(messages) == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("trusted", [True, False], ids=["trusted-ip", "auth-off"])
async def test_server_specific_handshake_where_no_token_is_needed(auth_middleware, trusted):
    middleware, inner = auth_middleware
    mw.set_middleware_config(
        static_bearer_tokens=set(),
        trusted_ips={"10.0.0.1"} if trusted else set(),
        allowed_origins=set(),
        auth_required=trusted,
        streamable_path="/mcp",
    )
    messages = await _handshake(middleware, client_host="10.0.0.1")
    assert inner.called is True
    assert _status_of(messages) == 200


@pytest.mark.asyncio
async def test_trusted_ip_bypasses_token_for_tools_call(auth_middleware):
    """An IP in trusted_ips can skip auth on per-server endpoints (e.g. localhost service mesh)."""
    middleware, inner = auth_middleware
    mw.set_middleware_config(
        static_bearer_tokens=set(),
        trusted_ips={"10.0.0.1"},
        allowed_origins=set(),
        auth_required=True,
        streamable_path="/mcp",
    )
    messages = await _drive(
        middleware,
        _make_scope(path="/mcp/github", client_host="10.0.0.1"),
        body=json.dumps(
            {
                "jsonrpc": "2.0",
                "method": "tools/call",
                "params": {"name": "x", "arguments": {}},
                "id": 1,
            }
        ).encode(),
    )
    assert inner.called is True
    assert _status_of(messages) == 200


# ---------------------------------------------------------------------------
# tools/list response interception (securitySchemes injection)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_tools_list_response_gets_security_schemes_injected(jwt_cfg, initialized_db):
    """The middleware buffers the tools/list response and adds an oauth2
    securitySchemes entry to every tool. Authenticated request, so the
    middleware lets it through and only the response transformation is
    under test."""
    inner_body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"tools": [{"name": "get_repo"}, {"name": "list_issues"}]},
        }
    ).encode()
    inner = _RecordingApp(body=inner_body)

    mw.set_middleware_config(
        static_bearer_tokens={"static-secret"},
        trusted_ips=set(),
        allowed_origins=set(),
        auth_required=True,
        streamable_path="/mcp",
    )
    middleware = mw.McpAuthMiddleware(
        app=inner,
        jwt_config=jwt_cfg,
        auth_db_path=initialized_db,
        mcp_public_url="https://mcp.example.com",
        oauth_scopes="openid profile email",
    )

    messages = await _drive(
        middleware,
        _make_scope(
            path="/mcp",
            headers={
                "authorization": "Bearer static-secret",
                "content-type": "application/json",
            },
        ),
        body=json.dumps({"jsonrpc": "2.0", "method": "tools/list", "id": 1}).encode(),
    )
    assert inner.called is True
    assert _status_of(messages) == 200

    out = json.loads(_body_of(messages))
    tools = out["result"]["tools"]
    assert all("securitySchemes" in t for t in tools)
    assert tools[0]["securitySchemes"][0]["type"] == "oauth2"
    assert "openid" in tools[0]["securitySchemes"][0]["scopes"]


# ---------------------------------------------------------------------------
# ContentTypeFixMiddleware
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_content_type_fix_rewrites_octet_stream():
    """POST /mcp with application/octet-stream is rewritten to application/json."""
    inner = _RecordingApp()
    middleware = mw.ContentTypeFixMiddleware(inner)
    mw.set_middleware_config(
        static_bearer_tokens=set(),
        trusted_ips=set(),
        allowed_origins=set(),
        auth_required=True,
        streamable_path="/mcp",
    )

    captured_scope: dict = {}

    class _Capture:
        def __init__(self, app):
            self.app = app

        async def __call__(self, scope, receive, send):
            captured_scope.update(scope)
            await self.app(scope, receive, send)

    middleware.app = _Capture(inner)

    await _drive(
        middleware,
        _make_scope(
            path="/mcp",
            method="POST",
            headers={"content-type": "application/octet-stream; charset=utf-8"},
        ),
    )
    assert inner.called is True
    rewritten = next(
        (v for k, v in captured_scope["headers"] if k.lower() == b"content-type"), None
    )
    assert rewritten == b"application/json"


@pytest.mark.asyncio
async def test_content_type_fix_passes_through_non_mcp_path():
    inner = _RecordingApp()
    middleware = mw.ContentTypeFixMiddleware(inner)

    await _drive(
        middleware,
        _make_scope(
            path="/auth/login",
            method="POST",
            headers={"content-type": "application/octet-stream"},
        ),
    )
    assert inner.called is True


@pytest.mark.asyncio
async def test_content_type_fix_passes_through_websocket_scope():
    inner = _RecordingApp()
    middleware = mw.ContentTypeFixMiddleware(inner)

    async def receive():
        return {"type": "websocket.connect"}

    async def send(_msg):
        pass

    await middleware({"type": "websocket"}, receive, send)
    assert inner.called is True


# ---------------------------------------------------------------------------
# Protocol-observation log line (MCP-PROTO)
# ---------------------------------------------------------------------------


def _proto_records(caplog):
    return [r.getMessage() for r in caplog.records if r.getMessage().startswith("MCP-PROTO ")]


@pytest.mark.asyncio
async def test_proto_log_records_version_header_and_meta_keys(auth_middleware, caplog):
    """Every MCP request logs which protocol signals the client sent, even
    when the request is then rejected with 401, so real client behaviour can
    be measured before any protocol migration."""
    middleware, _ = auth_middleware
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "x", "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}},
    }
    with caplog.at_level("INFO", logger="authmcp_gateway.middleware"):
        await _drive(
            middleware,
            _make_scope(
                path="/mcp",
                headers={"MCP-Protocol-Version": "2026-07-28", "User-Agent": "probe/1.0"},
            ),
            body=json.dumps(body).encode(),
        )

    lines = _proto_records(caplog)
    assert len(lines) == 1
    line = lines[0]
    assert "method=tools/call" in line
    assert "proto_header='2026-07-28'" in line
    assert "io.modelcontextprotocol/protocolVersion" in line
    assert "probe/1.0" in line


@pytest.mark.asyncio
async def test_proto_log_records_initialize_declared_version(auth_middleware, caplog):
    """For legacy clients the only version signal is params.protocolVersion
    on initialize; it must be captured."""
    middleware, _ = auth_middleware
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "clientInfo": {"name": "c"}},
    }
    with caplog.at_level("INFO", logger="authmcp_gateway.middleware"):
        await _drive(middleware, _make_scope(path="/mcp"), body=json.dumps(body).encode())

    line = _proto_records(caplog)[0]
    assert "method=initialize" in line
    assert "init_version='2025-06-18'" in line
    assert "proto_header=None" in line


@pytest.mark.asyncio
@pytest.mark.parametrize("modern", [False, True], ids=["initialize", "modern-meta"])
async def test_proto_log_records_what_the_client_can_do(auth_middleware, caplog, modern):
    """Which clients can be asked questions has to be measured before the
    gateway relays them: old ones say so on initialize, modern ones in _meta."""
    middleware, _ = auth_middleware
    info = {"name": "probe", "version": "3.1"}
    capabilities = {"elicitation": {"form": {}, "url": {}}, "sampling": {}}
    if modern:
        method = "tools/call"
        params = {
            "_meta": {
                "io.modelcontextprotocol/clientInfo": info,
                "io.modelcontextprotocol/clientCapabilities": capabilities,
            }
        }
    else:
        method = "initialize"
        params = {"clientInfo": info, "capabilities": capabilities}
    body = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    with caplog.at_level("INFO", logger="authmcp_gateway.middleware"):
        await _drive(middleware, _make_scope(path="/mcp"), body=json.dumps(body).encode())

    line = _proto_records(caplog)[0]
    assert "client='probe/3.1'" in line
    assert "capabilities=['elicitation.form', 'elicitation.url', 'sampling']" in line


@pytest.mark.asyncio
async def test_proto_log_survives_odd_capabilities(auth_middleware, caplog):
    middleware, _ = auth_middleware
    params = {"clientInfo": "me", "capabilities": {"x\nFAKE": 5, "y" * 500: {}}}
    body = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": params}
    with caplog.at_level("INFO", logger="authmcp_gateway.middleware"):
        await _drive(middleware, _make_scope(path="/mcp"), body=json.dumps(body).encode())

    line = _proto_records(caplog)[0]
    assert "\n" not in line
    assert "client=None" in line
    assert len(line) < 500


@pytest.mark.asyncio
async def test_proto_log_never_contains_credentials(auth_middleware, caplog):
    middleware, _ = auth_middleware
    secret = "super-secret-bearer-value"
    with caplog.at_level("INFO", logger="authmcp_gateway.middleware"):
        await _drive(
            middleware,
            _make_scope(path="/mcp", headers={"Authorization": f"Bearer {secret}"}),
            body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode(),
        )

    assert _proto_records(caplog)
    assert secret not in caplog.text.replace("token_len", "")
    assert all(secret not in line for line in _proto_records(caplog))


@pytest.mark.asyncio
async def test_proto_log_tolerates_unparseable_body(auth_middleware, caplog):
    middleware, _ = auth_middleware
    with caplog.at_level("INFO", logger="authmcp_gateway.middleware"):
        messages = await _drive(middleware, _make_scope(path="/mcp"), body=b"not json")

    assert _status_of(messages) == 401
    assert len(_proto_records(caplog)) == 1


@pytest.mark.asyncio
async def test_proto_log_not_emitted_for_non_mcp_paths(auth_middleware, caplog):
    middleware, _ = auth_middleware
    with caplog.at_level("INFO", logger="authmcp_gateway.middleware"):
        await _drive(middleware, _make_scope(path="/health"))

    assert _proto_records(caplog) == []


# ---------------------------------------------------------------------------
# Token audience (RFC 8707 / MCP authorization: token must be for this server)
# ---------------------------------------------------------------------------


async def _call_with_token(middleware, token):
    return await _drive(
        middleware,
        _make_scope(path="/mcp", headers={"Authorization": f"Bearer {token}"}),
        body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode(),
    )


@pytest.mark.asyncio
async def test_token_for_this_server_audience_is_accepted(auth_middleware, jwt_cfg):
    middleware, inner = auth_middleware
    token = _make_jwt(jwt_cfg, extra={"aud": "https://mcp.example.com"})
    messages = await _call_with_token(middleware, token)
    assert _status_of(messages) == 200
    assert inner.called is True


@pytest.mark.asyncio
async def test_token_issued_for_another_audience_is_rejected(auth_middleware, jwt_cfg):
    middleware, inner = auth_middleware
    token = _make_jwt(jwt_cfg, extra={"aud": "https://other-service.example.org"})
    messages = await _call_with_token(middleware, token)
    assert _status_of(messages) == 401
    assert inner.called is False


@pytest.mark.asyncio
@pytest.mark.parametrize("path", ["/mcp", "/mcp/some-server"])
async def test_token_without_audience_is_rejected(auth_middleware, jwt_cfg, path):
    """A server MUST accept only tokens issued for it (MCP authorization)."""
    middleware, inner = auth_middleware
    token = _make_jwt(jwt_cfg, extra={"aud": None})
    messages = await _drive(
        middleware,
        _make_scope(path=path, headers={"Authorization": f"Bearer {token}"}),
        body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode(),
    )
    assert _status_of(messages) == 401
    assert inner.called is False


# ---------------------------------------------------------------------------
# Bodies that are valid JSON but not a request object
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "body", [b'[{"jsonrpc":"2.0","id":1,"method":"ping"}]', b"42", b'"x"', b"null"]
)
async def test_non_object_json_body_does_not_crash_the_middleware(auth_middleware, jwt_cfg, body):
    """A batch array used to raise AttributeError (payload.get on a list) and
    reach the client as a bare 500 before the handler could answer."""
    middleware, inner = auth_middleware

    gateway = await _drive(middleware, _make_scope(path="/mcp"), body=body)
    assert _status_of(gateway) == 401
    assert inner.called is False

    token = _make_jwt(jwt_cfg)
    per_server = await _drive(
        middleware,
        _make_scope(path="/mcp/rag", headers={"Authorization": f"Bearer {token}"}),
        body=body,
    )
    assert _status_of(per_server) == 200
    assert inner.called is True

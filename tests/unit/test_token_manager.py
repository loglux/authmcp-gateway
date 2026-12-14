import logging

import pytest

from authmcp_gateway.mcp import token_manager as tm
from authmcp_gateway.mcp.crypto import encrypt_token, initialize_crypto


@pytest.fixture(autouse=True)
def _crypto():
    initialize_crypto("token-manager-test-secret-key-32-chars-min")


@pytest.mark.asyncio
async def test_refresh_logs_invalid_expires_at(caplog, monkeypatch):
    manager = tm.TokenManager(db_path=":memory:")

    server = {
        "id": 1,
        "name": "TestServer",
        "url": "http://example.com/mcp",
        "refresh_token_hash": "hash",
        "refresh_token_encrypted": encrypt_token("refresh-token"),
        "token_expires_at": "bad-date",
        "refresh_endpoint": "/oauth/token",
    }

    monkeypatch.setattr(tm, "get_mcp_server", lambda db_path, server_id: server)
    monkeypatch.setattr(tm, "update_mcp_server_token", lambda *args, **kwargs: None)
    monkeypatch.setattr(tm, "log_token_audit", lambda *args, **kwargs: None)

    async def _fake_call_token_endpoint(self, token_url, refresh_token, server):
        return "access-token", None, 60

    monkeypatch.setattr(tm.TokenManager, "_call_token_endpoint", _fake_call_token_endpoint)

    caplog.set_level(logging.DEBUG)
    success, error = await manager.refresh_server_token(1, triggered_by="test")

    assert success is True
    assert error is None
    assert "Invalid token_expires_at format" in caplog.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "url, expected",
    [
        ("https://mcp.example.com/mcp", "https://mcp.example.com/oauth/token"),
        ("https://mcp.example.com/mcp/", "https://mcp.example.com/oauth/token"),
        ("https://example.com", "https://example.com/oauth/token"),
        ("https://example.app/", "https://example.app/oauth/token"),
        ("http://host:8001/api/mcp", "http://host:8001/api/oauth/token"),
        ("http://host:8001/bmcp", "http://host:8001/bmcp/oauth/token"),
    ],
)
async def test_refresh_token_goes_only_to_the_servers_own_host(monkeypatch, url, expected):
    """The refresh token is a secret: only the `/mcp` suffix is cut from the URL."""
    manager = tm.TokenManager(db_path=":memory:")
    server = {
        "id": 1,
        "name": "TestServer",
        "url": url,
        "refresh_token_hash": "hash",
        "refresh_token_encrypted": encrypt_token("refresh-token"),
    }
    sent_to = []

    monkeypatch.setattr(tm, "get_mcp_server", lambda db_path, server_id: server)
    monkeypatch.setattr(tm, "update_mcp_server_token", lambda *args, **kwargs: None)
    monkeypatch.setattr(tm, "log_token_audit", lambda *args, **kwargs: None)

    async def _fake_call_token_endpoint(self, token_url, refresh_token, server):
        sent_to.append(token_url)
        return "access-token", None, 60

    monkeypatch.setattr(tm.TokenManager, "_call_token_endpoint", _fake_call_token_endpoint)
    await manager.refresh_server_token(1, triggered_by="test")

    assert sent_to == [expected]

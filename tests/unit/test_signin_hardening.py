"""OAuth 2.1 / MCP authorization requirements for the sign-in endpoints."""

from urllib.parse import parse_qs, urlparse

import pytest
from test_authorize_endpoint import _create_test_client

from authmcp_gateway.auth import authorize_endpoint as ae
from authmcp_gateway.auth.cimd import is_redirect_uri_in_metadata
from authmcp_gateway.auth.client_store import is_redirect_uri_allowed
from authmcp_gateway.auth.password import hash_password
from authmcp_gateway.auth.user_store import create_user

CLIENT_ID = "https://client.example/oauth/client.json"


def _params(redirect_uri: str) -> dict:
    return {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": redirect_uri,
        "state": "xyz",
        "scope": "openid",
        "code_challenge": "a" * 43,
        "code_challenge_method": "S256",
    }


def _register(monkeypatch, redirect_uri: str) -> None:
    monkeypatch.setattr(
        ae,
        "fetch_client_metadata",
        lambda url: {"client_id": url, "client_name": "T", "redirect_uris": [redirect_uri]},
    )


def test_the_consent_page_names_where_the_user_will_be_sent(db_path, monkeypatch):
    _register(monkeypatch, "https://elsewhere.example/cb")
    with _create_test_client(db_path) as client:
        page = client.get("/authorize", params=_params("https://elsewhere.example/cb")).text

    assert "https://elsewhere.example" in page.split("<form", 1)[0]


def test_the_consent_page_warns_about_an_address_on_this_computer(db_path, monkeypatch):
    _register(monkeypatch, "http://localhost:5173/cb")
    with _create_test_client(db_path) as client:
        page = client.get("/authorize", params=_params("http://localhost:5173/cb")).text

    assert "on your own computer" in page


@pytest.mark.parametrize("path", ["/authorize", "/login", "/admin/login"])
def test_pages_cannot_be_framed(db_path, monkeypatch, path):
    _register(monkeypatch, "https://client.example/cb")
    with _create_test_client(db_path) as client:
        create_user(db_path, "root", "root@example.com", hash_password("x"), is_superuser=True)
        response = client.get(path, params=_params("https://client.example/cb"))

    assert response.headers["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in response.headers["content-security-policy"]


@pytest.mark.parametrize("path", ["/oauth/token", "/auth/login", "/auth/refresh"])
def test_token_responses_are_not_stored(db_path, path):
    with _create_test_client(db_path) as client:
        response = client.post(path, json={})

    assert response.headers["cache-control"] == "no-store"


def test_a_query_in_the_redirect_uri_is_kept(db_path, monkeypatch):
    uri = "https://client.example/cb?tenant=1"
    _register(monkeypatch, uri)
    with _create_test_client(db_path) as client:
        create_user(db_path, "erin", "erin@example.com", hash_password("Password123!"))
        response = client.post(
            "/authorize",
            params=_params(uri),
            data={"username": "erin", "password": "Password123!"},
            follow_redirects=False,
        )

    query = parse_qs(urlparse(response.headers["location"]).query)
    assert query["tenant"] == ["1"]
    assert "code" in query


@pytest.mark.parametrize(
    "registered, asked, allowed",
    [
        ("http://localhost/callback", "http://localhost:54321/callback", True),
        ("http://127.0.0.1/callback", "http://127.0.0.1:8/callback", True),
        ("http://localhost:1000/callback", "http://localhost:2000/callback", True),
        ("http://localhost/callback", "http://localhost:54321/other", False),
        ("http://localhost/callback", "http://127.0.0.1:5/callback", False),
        ("http://localhost/callback", "http://user@localhost:5/callback", False),
        ("http://localhost/callback", "http://localhost.evil.example:5/callback", False),
        ("https://app.example/cb", "https://app.example:8443/cb", False),
        ("https://localhost/cb", "https://localhost:8443/cb", False),
    ],
)
def test_only_a_loopback_http_redirect_may_use_any_port(registered, asked, allowed):
    assert is_redirect_uri_in_metadata({"redirect_uris": [registered]}, asked) is allowed
    assert is_redirect_uri_allowed({"redirect_uris": [registered]}, asked) is allowed

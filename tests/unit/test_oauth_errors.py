"""Error answers of the OAuth endpoints, in the shapes OAuth 2.1, RFC 6750 and
RFC 7591 define, so a client can act on them."""

import base64

import pytest
from test_authorize_endpoint import _create_test_client

from authmcp_gateway.auth.client_store import create_oauth_client
from authmcp_gateway.auth.password import hash_password
from authmcp_gateway.auth.user_store import create_user, update_user_status

MCP_PING = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}


@pytest.mark.parametrize(
    "form",
    [
        {"grant_type": "password", "username": "nobody", "password": "x"},
        {"grant_type": "password", "username": "erin", "password": "wrong"},
        {"grant_type": "password", "username": "off", "password": "Password123!"},
        {"grant_type": "refresh_token", "refresh_token": "not-a-token"},
    ],
    ids=["unknown-user", "wrong-password", "disabled-user", "bad-refresh-token"],
)
def test_a_bad_grant_is_400_invalid_grant(db_path, form):
    with _create_test_client(db_path) as client:
        create_user(db_path, "erin", "erin@example.com", hash_password("Password123!"))
        off = create_user(db_path, "off", "off@example.com", hash_password("Password123!"))
        update_user_status(db_path, off, False)
        response = client.post("/oauth/token", data=form)

    assert response.status_code == 400
    assert response.json()["error"] == "invalid_grant"


def test_failed_basic_client_authentication_names_the_scheme(db_path):
    with _create_test_client(db_path) as client:
        registered = create_oauth_client(
            db_path,
            {
                "redirect_uris": ["https://app.example/cb"],
                "token_endpoint_auth_method": "client_secret_basic",
            },
            "http://localhost:8000/oauth/register",
        )
        credentials = base64.b64encode(f"{registered['client_id']}:wrong".encode()).decode()
        response = client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": registered["client_id"],
                "code": "c",
                "redirect_uri": "https://app.example/cb",
                "code_verifier": "v" * 43,
            },
            headers={"Authorization": f"Basic {credentials}"},
        )

    assert response.status_code == 401
    assert response.json()["error"] == "invalid_client"
    assert response.headers["www-authenticate"].startswith("Basic")


def test_a_refused_registration_uses_the_rfc_7591_fields(db_path):
    with _create_test_client(db_path) as client:
        response = client.post("/oauth/register", json={"redirect_uris": ["https://a.example/c"]})

    body = response.json()
    assert body["error"] == "access_denied"
    assert body["error_description"] == body["detail"]


def test_a_rejected_token_is_reported_as_invalid(db_path):
    with _create_test_client(db_path) as client:
        without = client.post("/mcp", json=MCP_PING)
        bad = client.post("/mcp", json=MCP_PING, headers={"Authorization": "Bearer junk"})

    assert "invalid_token" not in without.headers["www-authenticate"]
    assert 'error="invalid_token"' in bad.headers["www-authenticate"]


def test_the_challenge_asks_for_the_configured_scopes(db_path):
    with _create_test_client(db_path) as client:
        app_config = client.app.state.config
        advertised = client.get("/.well-known/oauth-protected-resource").json()
        challenge = client.post("/mcp", json=MCP_PING).headers["www-authenticate"]

    assert "offline_access" in app_config.auth.allowed_scopes
    assert f'scope="{" ".join(advertised["scopes_supported"])}"' in challenge

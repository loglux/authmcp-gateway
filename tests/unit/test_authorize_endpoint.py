"""Tests for /authorize endpoint PKCE enforcement (OAuth 2.1 + RFC 7636)."""

import json
from pathlib import Path

from starlette.testclient import TestClient

from authmcp_gateway.app import create_app
from authmcp_gateway.config import AppConfig, AuthConfig, JWTConfig, RateLimitConfig


def _create_test_client(db_path: str) -> TestClient:
    settings_path = Path(db_path).parent / "auth_settings.json"
    settings_path.write_text(
        json.dumps(
            {
                "system": {
                    "allow_registration": False,
                    "allow_dcr": False,
                    "auth_required": True,
                }
            }
        )
    )
    config = AppConfig(
        jwt=JWTConfig(
            algorithm="HS256",
            secret_key="test-secret-key-at-least-32-characters-long-for-hmac",
        ),
        auth=AuthConfig(sqlite_path=db_path, allow_registration=False, allow_dcr=False),
        rate_limit=RateLimitConfig(enabled=False),
        mcp_public_url="http://localhost:8000",
        auth_required=True,
    )
    app = create_app(config)
    return TestClient(app)


def _base_params() -> dict:
    return {
        "response_type": "code",
        "client_id": "https://example.com/app",
        "redirect_uri": "https://example.com/cb",
        "state": "xyz",
        "scope": "openid",
    }


def _patch_cimd_pass(monkeypatch):
    """Stub CIMD fetch so happy-path tests don't hit the network.

    The stub returns metadata that lists the request's redirect_uri.
    """
    from authmcp_gateway.auth import authorize_endpoint as ae

    def _stub(url):
        return {
            "client_id": url,
            "client_name": "Test",
            "redirect_uris": ["https://example.com/cb"],
        }

    monkeypatch.setattr(ae, "fetch_client_metadata", _stub)


def _error_from_redirect(client, params) -> dict:
    """OAuth 2.1 4.1.2.1: once client and redirect_uri are good, errors go back
    to the client."""
    from urllib.parse import parse_qs, urlparse

    response = client.get("/authorize", params=params, follow_redirects=False)
    assert response.status_code == 302
    location = response.headers["location"]
    assert location.startswith(params["redirect_uri"] + "?")
    query = {k: v[0] for k, v in parse_qs(urlparse(location).query).items()}
    assert query["state"] == params["state"]
    assert query["iss"] == "http://localhost:8000"
    assert "code" not in query
    return query


def test_authorize_rejects_missing_code_challenge(db_path, monkeypatch):
    """OAuth 2.1: /authorize must reject requests without code_challenge."""
    _patch_cimd_pass(monkeypatch)
    with _create_test_client(db_path) as client:
        error = _error_from_redirect(client, _base_params())
    assert error["error"] == "invalid_request"
    assert "code_challenge" in error["error_description"]


def test_authorize_rejects_plain_method(db_path, monkeypatch):
    """RFC 7636 §4.2: /authorize must reject code_challenge_method=plain."""
    _patch_cimd_pass(monkeypatch)
    with _create_test_client(db_path) as client:
        params = _base_params()
        params["code_challenge"] = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        params["code_challenge_method"] = "plain"
        error = _error_from_redirect(client, params)
    assert error["error"] == "invalid_request"
    assert "S256" in error["error_description"]


def test_authorize_reports_an_unsupported_response_type(db_path, monkeypatch):
    _patch_cimd_pass(monkeypatch)
    with _create_test_client(db_path) as client:
        params = _base_params()
        params["response_type"] = "token"
        error = _error_from_redirect(client, params)
    assert error["error"] == "unsupported_response_type"


def test_authorize_accepts_s256_challenge(db_path, monkeypatch):
    """Happy path: /authorize with valid S256 challenge proceeds to login form."""
    _patch_cimd_pass(monkeypatch)
    with _create_test_client(db_path) as client:
        params = _base_params()
        params["code_challenge"] = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        params["code_challenge_method"] = "S256"
        response = client.get("/authorize", params=params)
        # Either renders login form (200) or redirects to login (302)
        assert response.status_code in (200, 302)


# --- Scope allowlist (S6 / OAuth 2.1 §3.3) ---


def _params_with_pkce() -> dict:
    p = _base_params()
    p["code_challenge"] = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    p["code_challenge_method"] = "S256"
    return p


def test_authorize_rejects_unknown_scope(db_path, monkeypatch):
    """OAuth 2.1: /authorize must reject scopes not in the server allowlist."""
    _patch_cimd_pass(monkeypatch)
    with _create_test_client(db_path) as client:
        params = _params_with_pkce()
        params["scope"] = "admin:everything"
        error = _error_from_redirect(client, params)
    assert error["error"] == "invalid_scope"


def test_authorize_rejects_partially_unknown_scope(db_path, monkeypatch):
    """A request mixing valid and unknown scopes must be rejected entirely."""
    _patch_cimd_pass(monkeypatch)
    with _create_test_client(db_path) as client:
        params = _params_with_pkce()
        params["scope"] = "openid admin:everything"
        error = _error_from_redirect(client, params)
    assert error["error"] == "invalid_scope"


def test_authorize_accepts_subset_of_default_scopes(db_path, monkeypatch):
    """Single allowlisted scope passes validation."""
    _patch_cimd_pass(monkeypatch)
    with _create_test_client(db_path) as client:
        params = _params_with_pkce()
        params["scope"] = "openid"
        response = client.get("/authorize", params=params)
        assert response.status_code in (200, 302)


def test_authorize_accepts_all_default_scopes(db_path, monkeypatch):
    """All advertised default scopes pass validation."""
    _patch_cimd_pass(monkeypatch)
    with _create_test_client(db_path) as client:
        params = _params_with_pkce()
        params["scope"] = "openid profile email offline_access"
        response = client.get("/authorize", params=params)
        assert response.status_code in (200, 302)


# --- URL-based client_id via CIMD (S7 / MCP authorization spec) ---


def test_authorize_url_client_id_without_path_rejected(db_path):
    """A URL client_id without a path component is not a valid CIMD identifier."""
    with _create_test_client(db_path) as client:
        params = _params_with_pkce()
        params["client_id"] = "https://example.com"
        params["redirect_uri"] = "https://example.com/cb"
        response = client.get("/authorize", params=params)
        assert response.status_code == 400


def test_authorize_url_client_id_with_valid_cimd_accepts(db_path, monkeypatch):
    """When CIMD fetch returns valid metadata listing the redirect_uri, accept."""
    from authmcp_gateway.auth import authorize_endpoint as ae

    valid_metadata = {
        "client_id": "https://example.com/oauth/client.json",
        "client_name": "Test",
        "redirect_uris": ["https://example.com/oauth/cb"],
    }
    monkeypatch.setattr(ae, "fetch_client_metadata", lambda url: valid_metadata)

    with _create_test_client(db_path) as client:
        params = _params_with_pkce()
        params["client_id"] = "https://example.com/oauth/client.json"
        params["redirect_uri"] = "https://example.com/oauth/cb"
        response = client.get("/authorize", params=params)
        assert response.status_code in (200, 302)


def test_authorize_url_client_id_redirect_uri_not_in_metadata_rejected(db_path, monkeypatch):
    """If redirect_uri is not in CIMD metadata.redirect_uris, reject."""
    from authmcp_gateway.auth import authorize_endpoint as ae

    valid_metadata = {
        "client_id": "https://example.com/oauth/client.json",
        "client_name": "Test",
        "redirect_uris": ["https://example.com/oauth/cb"],
    }
    monkeypatch.setattr(ae, "fetch_client_metadata", lambda url: valid_metadata)

    with _create_test_client(db_path) as client:
        params = _params_with_pkce()
        params["client_id"] = "https://example.com/oauth/client.json"
        params["redirect_uri"] = "https://example.com/EVIL"
        response = client.get("/authorize", params=params)
        assert response.status_code == 400


def test_authorize_url_client_id_failed_cimd_fetch_rejected(db_path, monkeypatch):
    """If CIMD fetch fails (CIMDError), authorize must reject — no fallback to looser checks."""
    from authmcp_gateway.auth import authorize_endpoint as ae
    from authmcp_gateway.auth.cimd import CIMDError

    def _raise(_url):
        raise CIMDError("metadata document is not valid JSON")

    monkeypatch.setattr(ae, "fetch_client_metadata", _raise)

    with _create_test_client(db_path) as client:
        params = _params_with_pkce()
        params["client_id"] = "https://example.com/oauth/client.json"
        params["redirect_uri"] = "https://example.com/oauth/cb"
        response = client.get("/authorize", params=params)
        assert response.status_code == 400


# --- Redirect URI policy and RFC 9207 iss ---


def _cimd_stub(monkeypatch, redirect_uri):
    from authmcp_gateway.auth import authorize_endpoint as ae

    monkeypatch.setattr(
        ae,
        "fetch_client_metadata",
        lambda url: {"client_id": url, "client_name": "T", "redirect_uris": [redirect_uri]},
    )


def test_authorize_cimd_rejects_insecure_http_redirect_uri(db_path, monkeypatch):
    """A metadata document may not register http:// on a non-loopback host."""
    _cimd_stub(monkeypatch, "http://evil.example.com/cb")
    with _create_test_client(db_path) as client:
        params = _params_with_pkce()
        params["client_id"] = "https://example.com/oauth/client.json"
        params["redirect_uri"] = "http://evil.example.com/cb"
        response = client.get("/authorize", params=params)
        assert response.status_code == 400
        assert "redirect_uri" in response.text


def test_authorize_cimd_accepts_loopback_http_redirect_uri(db_path, monkeypatch):
    _cimd_stub(monkeypatch, "http://localhost:5173/cb")
    with _create_test_client(db_path) as client:
        params = _params_with_pkce()
        params["client_id"] = "https://example.com/oauth/client.json"
        params["redirect_uri"] = "http://localhost:5173/cb"
        response = client.get("/authorize", params=params)
        assert response.status_code in (200, 302)


def test_authorize_success_redirect_carries_iss_matching_metadata_issuer(db_path, monkeypatch):
    """RFC 9207: the authorization response names its issuer so a client can
    detect a mix-up between authorization servers."""
    from urllib.parse import parse_qs, urlparse

    from authmcp_gateway.auth.password import hash_password
    from authmcp_gateway.auth.user_store import create_user

    _cimd_stub(monkeypatch, "https://example.com/oauth/cb")
    with _create_test_client(db_path) as client:
        create_user(
            db_path=db_path,
            username="erin",
            email="erin@example.com",
            password_hash=hash_password("Password123!"),
            is_superuser=False,
        )
        params = _params_with_pkce()
        params["client_id"] = "https://example.com/oauth/client.json"
        params["redirect_uri"] = "https://example.com/oauth/cb"
        response = client.post(
            "/authorize",
            params=params,
            data={"username": "erin", "password": "Password123!"},
            follow_redirects=False,
        )
        assert response.status_code == 302
        query = parse_qs(urlparse(response.headers["location"]).query)
        assert query["iss"] == ["http://localhost:8000"]
        assert query["state"] == ["xyz"]
        assert "code" in query
        issuer = client.get("/.well-known/oauth-authorization-server").json()["issuer"]
        assert query["iss"] == [issuer]


# --- RFC 8707 resource indicator carried through the login form ---


def _login_and_get_code(client, db_path, monkeypatch, resource):
    from urllib.parse import parse_qs, urlparse

    from authmcp_gateway.auth.password import hash_password
    from authmcp_gateway.auth.user_store import create_user

    _cimd_stub(monkeypatch, "https://example.com/oauth/cb")
    create_user(
        db_path=db_path,
        username="frank",
        email="frank@example.com",
        password_hash=hash_password("Password123!"),
        is_superuser=False,
    )
    params = _params_with_pkce()
    params["client_id"] = "https://example.com/oauth/client.json"
    params["redirect_uri"] = "https://example.com/oauth/cb"
    if resource:
        params["resource"] = resource
    response = client.post(
        "/authorize",
        params=params,
        data={"username": "frank", "password": "Password123!"},
        follow_redirects=False,
    )
    assert response.status_code == 302
    return parse_qs(urlparse(response.headers["location"]).query)["code"][0]


def _stored_resource(db_path, code):
    from authmcp_gateway.db import get_db

    with get_db(db_path, row_factory=None) as conn:
        row = conn.execute("SELECT resource FROM authorization_codes WHERE code = ?", (code,))
        return row.fetchone()[0]


def test_login_form_keeps_resource_in_post_action(db_path, monkeypatch):
    """The login form used to drop `resource` from its action URL, so it never
    reached the POST that issues the code."""
    _cimd_stub(monkeypatch, "https://example.com/oauth/cb")
    with _create_test_client(db_path) as client:
        params = _params_with_pkce()
        params["client_id"] = "https://example.com/oauth/client.json"
        params["redirect_uri"] = "https://example.com/oauth/cb"
        params["resource"] = "http://localhost:8000/mcp"
        response = client.get("/authorize", params=params)
        assert response.status_code == 200
        assert "resource=http%3A%2F%2Flocalhost%3A8000%2Fmcp" in response.text


def test_code_stores_canonical_audience_for_our_resource(db_path, monkeypatch):
    with _create_test_client(db_path) as client:
        code = _login_and_get_code(client, db_path, monkeypatch, "http://localhost:8000/mcp")
        assert _stored_resource(db_path, code) == "http://localhost:8000/mcp"


def test_code_without_resource_stores_none(db_path, monkeypatch):
    with _create_test_client(db_path) as client:
        code = _login_and_get_code(client, db_path, monkeypatch, None)
        assert _stored_resource(db_path, code) is None


def test_foreign_resource_is_ignored_not_rejected(db_path, monkeypatch):
    """Permissive stage: an unrecognised `resource` must not break login."""
    with _create_test_client(db_path) as client:
        code = _login_and_get_code(client, db_path, monkeypatch, "https://elsewhere.example/mcp")
        assert _stored_resource(db_path, code) is None

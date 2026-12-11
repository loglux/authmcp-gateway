"""Redirect URI policy (MCP authorization spec, OAuth 2.1 §1.5, RFC 8252)."""

import pytest

from authmcp_gateway.auth.redirect_uri import redirect_uri_problem


@pytest.mark.parametrize(
    "uri",
    [
        "https://app.example.com/callback",
        "https://app.example.com:8443/cb?x=1",
        "http://localhost:3000/callback",
        "http://127.0.0.1:8080/cb",
        "http://[::1]:9000/cb",
        "cursor://anysphere.cursor-retrieval/oauth/callback",
        "com.example.app:/oauth2redirect",
    ],
)
def test_acceptable_redirect_uris(uri):
    assert redirect_uri_problem(uri) is None


@pytest.mark.parametrize(
    "uri",
    [
        "http://evil.example.com/cb",
        "http://192.168.1.10:3000/cb",
        "http://localhost.evil.example.com/cb",
        "javascript:alert(1)",
        "data:text/html,<script>1</script>",
        "file:///etc/passwd",
        "https://app.example.com/cb#frag",
        "https:///nohost",
        "",
        "   ",
        "no-scheme/path",
    ],
)
def test_rejected_redirect_uris(uri):
    assert redirect_uri_problem(uri) is not None

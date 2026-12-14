"""RFC 8707 resource indicators: which `resource` values name this gateway."""

import pytest

from authmcp_gateway.auth.resource_indicator import audience_is_ours, resolve_resource_audience

PUBLIC = "https://mcp.example.com"


@pytest.mark.parametrize(
    "resource, audience",
    [
        (PUBLIC, PUBLIC),
        (PUBLIC + "/", PUBLIC),
        (PUBLIC + "/mcp", PUBLIC + "/mcp"),
        (PUBLIC + "/mcp/", PUBLIC + "/mcp"),
        ("https://MCP.EXAMPLE.COM/mcp/rag", PUBLIC + "/mcp/rag"),
        (PUBLIC + "/mcp/my%20server", PUBLIC + "/mcp/my%20server"),
        # Not an address of its own: the gateway as a whole
        (PUBLIC + "/elsewhere", PUBLIC),
        (PUBLIC + "/mcp/rag/more", PUBLIC),
    ],
)
def test_each_mcp_address_has_its_own_audience(resource, audience):
    assert resolve_resource_audience(resource, PUBLIC) == audience


def test_trailing_slash_on_configured_public_url_is_ignored():
    assert resolve_resource_audience(PUBLIC + "/mcp", PUBLIC + "/") == PUBLIC + "/mcp"


@pytest.mark.parametrize(
    "resource",
    [
        "",
        None,
        "https://evil.example.com/mcp",
        "https://mcp.example.com.evil.com/mcp",
        "http://mcp.example.com/mcp",
        "https://mcp.example.com:8443/mcp",
        "https://mcp.example.com/mcp#frag",
        "not a url",
        "/mcp",
    ],
)
def test_foreign_or_malformed_resource_resolves_to_none(resource):
    assert resolve_resource_audience(resource, PUBLIC) is None


def test_default_port_is_equivalent_to_no_port():
    assert resolve_resource_audience("https://mcp.example.com:443/mcp", PUBLIC) == PUBLIC + "/mcp"


@pytest.mark.parametrize(
    "aud,expected",
    [
        ("https://mcp.example.com", True),
        ("https://mcp.example.com/", True),
        (["other", "https://mcp.example.com"], True),
        ("https://evil.example.com", False),
        ([], False),
        (["https://evil.example.com"], False),
        (None, False),
        (123, False),
    ],
)
def test_audience_is_ours(aud, expected):
    assert audience_is_ours(aud, PUBLIC) is expected


@pytest.mark.parametrize(
    "aud, path, expected",
    [
        (PUBLIC, "/mcp", True),  # the whole gateway covers every address
        (PUBLIC, "/mcp/rag", True),
        (PUBLIC + "/mcp", "/mcp", True),
        (PUBLIC + "/mcp", "/mcp/rag", False),
        (PUBLIC + "/mcp/rag", "/mcp/rag", True),
        (PUBLIC + "/mcp/rag", "/mcp/rag/", True),
        (PUBLIC + "/mcp/rag", "/mcp/whatsapp", False),
        (PUBLIC + "/mcp/rag", "/mcp", False),
        (PUBLIC + "/mcp/my%20server", "/mcp/my server", True),
    ],
)
def test_a_token_for_one_address_is_no_good_at_another(aud, path, expected):
    assert audience_is_ours(aud, PUBLIC, path) is expected

"""RFC 8707 resource indicators: which `resource` values name this gateway."""

import pytest

from authmcp_gateway.auth.resource_indicator import audience_is_ours, resolve_resource_audience

PUBLIC = "https://mcp.example.com"


@pytest.mark.parametrize(
    "resource",
    [
        "https://mcp.example.com",
        "https://mcp.example.com/",
        "https://mcp.example.com/mcp",
        "https://MCP.EXAMPLE.COM/mcp/rag",
    ],
)
def test_resource_within_our_origin_resolves_to_canonical_audience(resource):
    assert resolve_resource_audience(resource, PUBLIC) == PUBLIC


def test_trailing_slash_on_configured_public_url_is_ignored():
    assert resolve_resource_audience("https://mcp.example.com/mcp", PUBLIC + "/") == PUBLIC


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
    assert resolve_resource_audience("https://mcp.example.com:443/mcp", PUBLIC) == PUBLIC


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

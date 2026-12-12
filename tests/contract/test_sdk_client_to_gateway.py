"""The SDK's client talking to the gateway, which talks to the SDK's server.

Every test runs against a backend with sessions and one without, and the
client connects both the legacy way (`initialize`) and the way a 2026-07-28
client does (`mode="auto"`: probe `server/discover`, fall back on any error
the client does not recognise as a modern server). The second is what
claude.ai does today, so these tests pin the fallback.
"""

import contextlib

import pytest

pytest.importorskip("mcp", reason="MCP Python SDK (dev dependency) not installed")
from mcp.client import Client  # noqa: E402
from mcp.client.streamable_http import streamable_http_client  # noqa: E402
from mcp.shared.exceptions import MCPError  # noqa: E402

from .conftest import GATEWAY_URL, running, sdk_http_client

MODES = ["legacy", "auto"]


@contextlib.asynccontextmanager
async def connected(gateway_app, sdk_backend_app, mode, *, token="default"):
    kwargs = {} if token == "default" else {"token": token}
    async with running(sdk_backend_app), sdk_http_client(gateway_app, **kwargs) as http:
        transport = streamable_http_client(f"{GATEWAY_URL}/mcp", http_client=http)
        async with Client(transport, mode=mode) as client:
            yield client


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", MODES)
async def test_lists_and_calls_tools(gateway_app, sdk_backend_app, mode):
    async with connected(gateway_app, sdk_backend_app, mode) as client:
        tools = await client.list_tools()
        assert sorted(t.name for t in tools.tools) == ["add", "echo"]

        result = await client.call_tool("echo", {"text": "hi"})
        assert "echo:hi" in str(result.content)


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", MODES)
async def test_tool_metadata_survives_the_gateway(gateway_app, sdk_backend_app, mode):
    """title and outputSchema used to be dropped by tools/list (fixed in 1.2.76)."""
    async with connected(gateway_app, sdk_backend_app, mode) as client:
        tools = {t.name: t for t in (await client.list_tools()).tools}

        assert tools["add"].title == "Add numbers"
        assert tools["add"].output_schema is not None

        result = await client.call_tool("add", {"a": 2, "b": 3})
        assert result.structured_content == {"result": 5}


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", MODES)
async def test_resources_templates_and_reads(gateway_app, sdk_backend_app, mode):
    async with connected(gateway_app, sdk_backend_app, mode) as client:
        resources = await client.list_resources()
        assert [str(r.uri) for r in resources.resources] == ["config://app"]

        templates = await client.list_resource_templates()
        assert [t.uri_template for t in templates.resource_templates] == ["notes://{note_id}"]

        listed = await client.read_resource("config://app")
        assert listed.contents[0].text == "debug=false"

        # Not in resources/list: only reachable through the template (fixed in 1.2.80).
        built = await client.read_resource("notes://42")
        assert built.contents[0].text == "note body 42"


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", MODES)
async def test_prompts(gateway_app, sdk_backend_app, mode):
    async with connected(gateway_app, sdk_backend_app, mode) as client:
        prompts = await client.list_prompts()
        assert [p.name for p in prompts.prompts] == ["greet"]

        prompt = await client.get_prompt("greet", {"name": "Ada"})
        assert "Ada" in str(prompt.messages)


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", MODES)
async def test_missing_resource_is_reported_as_resource_not_found(
    gateway_app, sdk_backend_app, mode
):
    async with connected(gateway_app, sdk_backend_app, mode) as client:
        with pytest.raises(MCPError) as caught:
            await client.read_resource("nothing://here")
        assert caught.value.code == -32002


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", MODES)
async def test_unknown_tool_is_invalid_params(gateway_app, sdk_backend_app, mode):
    async with connected(gateway_app, sdk_backend_app, mode) as client:
        with pytest.raises(MCPError) as caught:
            await client.call_tool("no_such_tool", {})
        assert caught.value.code == -32602


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", MODES)
async def test_client_without_a_token_cannot_connect(gateway_app, sdk_backend_app, mode):
    with pytest.raises(BaseException):  # noqa: B017  (401 surfaces as an exception group)
        async with connected(gateway_app, sdk_backend_app, mode, token=None) as client:
            await client.list_tools()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", MODES)
async def test_negotiated_version_is_the_one_the_client_offered(gateway_app, sdk_backend_app, mode):
    """The SDK offers the newest handshake-era revision; the gateway answers
    with that same revision, and every later request (which now carries it in
    MCP-Protocol-Version) is accepted."""
    from mcp_types.version import HANDSHAKE_PROTOCOL_VERSIONS

    async with connected(gateway_app, sdk_backend_app, mode) as client:
        negotiated = client.protocol_version
        assert negotiated in HANDSHAKE_PROTOCOL_VERSIONS
        assert negotiated == "2025-11-25"

        tools = await client.list_tools()
        assert len(tools.tools) == 2

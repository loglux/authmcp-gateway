"""Shared MCP protocol constants.

Centralises the protocol revision string sent on ``initialize`` across
``mcp/proxy.py``, ``mcp/health.py``, ``mcp/handler.py``, and
``security/mcp_auditor.py`` so that moving to a newer MCP spec revision
only requires editing one place.

    from authmcp_gateway.mcp._protocol import MCP_PROTOCOL_VERSION
"""

#: Streamable HTTP revision this gateway negotiates with backends.
#: See https://modelcontextprotocol.io/specification/2025-03-26/basic/transports#session-management
MCP_PROTOCOL_VERSION = "2025-03-26"

#: Revisions the gateway answers `initialize` with, newest last. A client
#: that offers one of these gets it back; any other offer gets
#: MCP_PROTOCOL_VERSION, which is what every client was answered with before
#: negotiation existed.
SERVED_PROTOCOL_VERSIONS = ("2025-03-26", "2025-06-18", "2025-11-25")

#: Revisions that use the `initialize` handshake. This is the set the gateway
#: serves today; they differ in features it only passes through.
LEGACY_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")

#: Every revision a client may legitimately name in `MCP-Protocol-Version`.
#: 2026-07-28 is known but not served: its requests are answered like any
#: unknown method so a 2026-07-28 client falls back to `initialize`.
KNOWN_PROTOCOL_VERSIONS = LEGACY_PROTOCOL_VERSIONS + ("2026-07-28",)

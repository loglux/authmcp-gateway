"""Shared MCP protocol constants.

Centralises the protocol revision string sent on ``initialize`` across
``mcp/proxy.py``, ``mcp/health.py``, ``mcp/handler.py``, and
``security/mcp_auditor.py`` so that moving to a newer MCP spec revision
only requires editing one place.

    from authmcp_gateway.mcp._protocol import MCP_PROTOCOL_VERSION
"""

#: Handshake revision this gateway offers to backends: the newest one, so a
#: backend answers with the newest it supports.
MCP_PROTOCOL_VERSION = "2025-11-25"

#: From this revision on, requests after `initialize` name the agreed one in the
#: `MCP-Protocol-Version` header. A request without it means the revision below.
VERSION_HEADER_SINCE = "2025-06-18"
ASSUMED_PROTOCOL_VERSION = "2025-03-26"

#: Revisions the gateway answers `initialize` with, newest last. A client
#: that offers one of these gets it back; any other offer gets the newest one
#: (the spec: answer with the latest revision the server supports, and let the
#: client decide whether it can use it). This list is also what a rejected
#: MCP-Protocol-Version header advertises as retryable.
SERVED_PROTOCOL_VERSIONS = ("2025-03-26", "2025-06-18", "2025-11-25")

#: The revision answered to an offer the gateway does not serve.
LATEST_SERVED_PROTOCOL_VERSION = SERVED_PROTOCOL_VERSIONS[-1]

#: Revisions that use the `initialize` handshake. This is the set the gateway
#: serves today; they differ in features it only passes through.
LEGACY_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")

#: Every revision a client may legitimately name in `MCP-Protocol-Version`.
#: 2026-07-28 is known but not served: its requests are answered like any
#: unknown method so a 2026-07-28 client falls back to `initialize`.
KNOWN_PROTOCOL_VERSIONS = LEGACY_PROTOCOL_VERSIONS + ("2026-07-28",)

#: Stateless revisions (no `initialize`) served by `mcp/modern.py` when that is
#: switched on.
MODERN_PROTOCOL_VERSIONS = ("2026-07-28",)

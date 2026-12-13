"""RFC 8707 resource indicators and access-token audience for this gateway.

The MCP authorization spec requires a client to send ``resource`` naming the
MCP server it wants a token for, and the server to accept only tokens issued
for it. The gateway is one resource server at ``mcp_public_url`` however many
backends sit behind it, so every resource under that origin (``/mcp``,
``/mcp/{server}``) maps to the same audience: the public URL itself.
"""

from typing import Any, Optional, Tuple
from urllib.parse import quote, urlparse

_DEFAULT_PORTS = {"http": 80, "https": 443}


def address_path(path: str) -> str:
    """``path`` of a resource as it stands in a URL, without a trailing slash.

    Protected resource metadata is kept per address (RFC 9728): its
    ``resource`` must be identical to the URL the client uses. The path comes
    from the request, so it is percent-encoded before it goes into a header.
    """
    return quote(path.rstrip("/"), safe="/:@!$&'()*+,;=-._~")


def _origin(url: str) -> Optional[Tuple[str, str, int]]:
    try:
        parsed = urlparse(url.strip())
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        if scheme not in _DEFAULT_PORTS or not host:
            return None
        return scheme, host, parsed.port or _DEFAULT_PORTS[scheme]
    except ValueError:
        return None


def _canonical(url: str) -> str:
    return url.strip().rstrip("/")


def resolve_resource_audience(resource: Any, public_url: str) -> Optional[str]:
    """Return the audience to bind to a token, or None.

    None means the requested resource does not name this gateway (absent,
    malformed, a different origin, or it carries a fragment). Callers treat
    that as "no audience binding" rather than an error, so an unusual
    ``resource`` value from a client can never break login.
    """
    if not isinstance(resource, str) or not resource.strip():
        return None
    if urlparse(resource.strip()).fragment:
        return None
    requested = _origin(resource)
    ours = _origin(public_url)
    if requested is None or requested != ours:
        return None
    return _canonical(public_url)


def audience_is_ours(aud: Any, public_url: str) -> bool:
    """True if a token's ``aud`` claim (string or list) names this gateway."""
    values = aud if isinstance(aud, list) else [aud]
    ours = _canonical(public_url)
    return any(isinstance(v, str) and _canonical(v) == ours for v in values)

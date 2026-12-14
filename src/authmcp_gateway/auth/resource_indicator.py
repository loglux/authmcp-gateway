"""RFC 8707 resource indicators and access-token audience for this gateway.

The MCP authorization spec requires a client to send ``resource`` naming the
MCP server it wants a token for, and the server to accept only tokens issued
for it. Each MCP address (``/mcp``, ``/mcp/{server}``) is a resource of its
own. The public URL itself stands for the whole gateway: a token for it is
good at every address.
"""

from typing import Any, Optional, Tuple
from urllib.parse import quote, unquote, urlparse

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


def _mcp_path(path: str) -> Optional[str]:
    """``/mcp`` or ``/mcp/{server}`` as it stands in a URL; None for other paths."""
    path = path.rstrip("/")
    if path == "/mcp" or (path.startswith("/mcp/") and path.count("/") == 2):
        return address_path(path)
    return None


def resolve_resource_audience(resource: Any, public_url: str) -> Optional[str]:
    """Return the audience to bind to a token, or None.

    A resource naming an MCP address binds the token to that address; anything
    else on this gateway's origin binds it to the gateway as a whole.

    None means the requested resource does not name this gateway (absent,
    malformed, a different origin, or it carries a fragment). Callers treat
    that as "no narrower binding" rather than an error, so an unusual
    ``resource`` value from a client can never break login.
    """
    if not isinstance(resource, str) or not resource.strip():
        return None
    parsed = urlparse(resource.strip())
    if parsed.fragment:
        return None
    requested = _origin(resource)
    ours = _origin(public_url)
    if requested is None or requested != ours:
        return None
    public = _canonical(public_url)
    base = urlparse(public).path
    path = unquote(parsed.path)
    if base and path.startswith(base + "/"):
        path = path[len(base) :]
    return public + (_mcp_path(path) or "")


def audience_is_ours(aud: Any, public_url: str, path: str = "") -> bool:
    """True if a token's ``aud`` claim (string or list) is good at ``path``.

    The gateway's own audience is good everywhere; an address's audience only at
    that address.
    """
    values = aud if isinstance(aud, list) else [aud]
    public = _canonical(public_url)
    allowed = {public}
    own = _mcp_path(path)
    if own:
        allowed.add(public + own)
    return any(isinstance(v, str) and _canonical(v) in allowed for v in values)

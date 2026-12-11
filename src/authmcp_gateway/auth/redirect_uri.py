"""Redirect URI policy for OAuth clients.

MCP authorization spec / OAuth 2.1 §1.5: a redirect URI must be an HTTPS URL
or an ``http`` URL on a loopback host. RFC 8252 §7.1 additionally allows
private-use URI schemes for native apps (``cursor://…``), so those pass.
"""

from typing import Optional
from urllib.parse import urlparse

LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

# Schemes a browser must never be redirected to with an authorization code.
FORBIDDEN_SCHEMES = frozenset({"javascript", "data", "file", "vbscript", "about", "blob"})


def redirect_uri_problem(uri: object) -> Optional[str]:
    """Return a human-readable reason the URI is unacceptable, or None."""
    if not isinstance(uri, str) or not uri.strip():
        return "redirect_uri must be a non-empty string"

    parsed = urlparse(uri.strip())
    scheme = parsed.scheme.lower()
    if not scheme:
        return f"redirect_uri missing scheme: {uri}"
    if parsed.fragment:
        return f"redirect_uri must not contain fragment: {uri}"
    if scheme in FORBIDDEN_SCHEMES:
        return f"redirect_uri scheme '{scheme}' is not allowed: {uri}"
    if scheme in ("http", "https") and not parsed.hostname:
        return f"redirect_uri must include host: {uri}"
    if scheme == "http" and parsed.hostname not in LOOPBACK_HOSTS:
        return f"redirect_uri must use https (http is only allowed for localhost): {uri}"
    return None

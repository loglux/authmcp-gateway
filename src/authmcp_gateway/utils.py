"""Utility functions for AuthMCP Gateway."""

from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
    ip_network,
)
from typing import Iterable, List, Optional, Set, Tuple, TypeVar

from starlette.requests import Request

_Service = TypeVar("_Service")


def required(service: Optional[_Service], name: str) -> _Service:
    """A service created at start-up, or an error saying that it was not."""
    if service is None:
        raise RuntimeError(f"{name} not initialized")
    return service


def _parse_scopes(scopes_value: str) -> List[str]:
    """Parse OAuth scopes from string (space or comma-separated).

    Args:
        scopes_value: Space or comma-separated scope string

    Returns:
        List of individual scope strings

    Example:
        >>> _parse_scopes("openid profile email")
        ['openid', 'profile', 'email']
        >>> _parse_scopes("openid,profile,email")
        ['openid', 'profile', 'email']
    """
    scopes_value = scopes_value.strip()
    if not scopes_value:
        return []
    parts = [part.strip() for part in scopes_value.replace(",", " ").split()]
    return [part for part in parts if part]


def validate_scopes(
    requested_scope: Optional[str], allowed: Iterable[str]
) -> Tuple[bool, Set[str]]:
    """Check that every requested scope token is present in *allowed*.

    Args:
        requested_scope: Raw scope string from the OAuth request, or None.
        allowed: Iterable of permitted scope tokens (typically AuthConfig.allowed_scopes).

    Returns:
        ``(True, empty_set)`` when every requested token is in *allowed* (or the
        request has no scope at all). Otherwise ``(False, unknown_scope_tokens)``.
    """
    allowed_set = set(allowed)
    if not requested_scope:
        return True, set()
    requested = set(_parse_scopes(requested_scope))
    unknown = requested - allowed_set
    if unknown:
        return False, unknown
    return True, set()


# Reverse proxies named by the operator (TRUSTED_PROXIES); empty means "any
# proxy on this host or the local network".
_trusted_proxies: Tuple[IPv4Network | IPv6Network, ...] = ()

# This host and the local network (RFC 1918 and RFC 4193). Spelled out because
# ipaddress' is_private also covers documentation and other special ranges.
_LOCAL_NETWORKS = tuple(
    ip_network(item)
    for item in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::1/128",
        "fc00::/7",
    )
)


def configure_trusted_proxies(addresses: Iterable[str]) -> None:
    """Set the reverse proxies whose forwarding headers are believed.

    Args:
        addresses: IP addresses or CIDR ranges; empty restores the default

    Raises:
        ValueError: If an entry is neither, so that a typo does not pass silently
    """
    global _trusted_proxies
    _trusted_proxies = tuple(ip_network(item.strip(), strict=False) for item in addresses)


def _address(value: str) -> Optional[IPv4Address | IPv6Address]:
    try:
        address = ip_address(value.strip())
    except ValueError:
        return None
    # a dual-stack socket reports an IPv4 caller as ::ffff:a.b.c.d
    return getattr(address, "ipv4_mapped", None) or address


def _within(value: str, networks: Iterable[IPv4Network | IPv6Network]) -> bool:
    address = _address(value)
    return address is not None and any(address in network for network in networks)


def _is_proxy(peer: str) -> bool:
    """Whether the other end of the connection may say who the client is."""
    return _within(peer, _trusted_proxies or _LOCAL_NETWORKS)


def get_request_ip(request: Optional[Request]) -> Optional[str]:
    """The address of the client that sent a request.

    Forwarding headers are written by whoever sends the request, so they count
    only when the connection comes from a reverse proxy. A proxy appends the
    address it saw to X-Forwarded-For: the last entry that is not one of the named
    proxies is the client, and everything before it is the client's own claim.

    Args:
        request: The request, if there is one

    Returns:
        The client address, or None when it is unknown
    """
    if request is None or not request.client:
        return None
    peer = request.client.host
    if not _is_proxy(peer):
        return peer

    forwarded = request.headers.get("x-forwarded-for")
    if not forwarded:
        forwarded = request.headers.get("x-real-ip") or ""
    for entry in reversed(forwarded.split(",")):
        if _address(entry) is None:
            break
        if not _within(entry, _trusted_proxies):
            return entry.strip()
    return peer

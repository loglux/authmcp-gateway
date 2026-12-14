"""Utility functions for AuthMCP Gateway."""

from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
    ip_network,
)
from typing import Iterable, List, Optional, Set, Tuple

from starlette.requests import Request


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
        return ip_address(value.strip())
    except ValueError:
        return None


def _is_named_proxy(value: str) -> bool:
    address = _address(value)
    return address is not None and any(address in network for network in _trusted_proxies)


def _is_proxy(peer: str) -> bool:
    """Whether the other end of the connection may say who the client is."""
    if _trusted_proxies:
        return _is_named_proxy(peer)
    address = _address(peer)
    return address is not None and (address.is_loopback or address.is_private)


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
        if not _is_named_proxy(entry):
            return entry.strip()
    return peer

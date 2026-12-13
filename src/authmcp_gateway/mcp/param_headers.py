"""``x-mcp-header``: tool arguments that 2026-07-28 repeats in HTTP headers.

A tool marks properties of its ``inputSchema``; whoever calls it over HTTP
sends each marked value as ``Mcp-Param-{name}``, and whoever reads the body
checks that the two agree. The gateway does both: it calls backends and is
called by clients.
"""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any, Dict, List, Mapping, Optional, Tuple

_ANNOTATION = "x-mcp-header"
_PREFIX = "Mcp-Param-"
_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_PRIMITIVES = ("string", "integer", "boolean")

Annotation = Tuple[Tuple[str, ...], str]


def header_annotations(schema: Any) -> Optional[List[Annotation]]:
    """(path to the argument, header name) pairs; None if the tool is unusable."""
    found: List[Annotation] = []
    stray = False

    def walk(node: Any, path: Tuple[str, ...], reachable: bool) -> None:
        nonlocal stray
        if isinstance(node, list):
            for item in node:
                walk(item, path, False)
            return
        if not isinstance(node, dict):
            return
        if _ANNOTATION in node:
            name = node[_ANNOTATION]
            if (
                reachable
                and path
                and isinstance(name, str)
                and _TOKEN.match(name)
                and node.get("type") in _PRIMITIVES
            ):
                found.append((path, name))
            else:
                stray = True
        for key, child in node.items():
            if key == "properties" and isinstance(child, dict):
                for prop, sub in child.items():
                    walk(sub, path + (prop,), reachable)
            elif key != _ANNOTATION:
                walk(child, path, False)

    walk(schema, (), True)
    names = [name.lower() for _, name in found]
    if stray or len(names) != len(set(names)):
        return None
    return found


def _argument(arguments: Any, path: Tuple[str, ...]) -> Optional[str]:
    """The header text of one argument; None when there is nothing to send."""
    for key in path:
        if not isinstance(arguments, dict):
            return None
        arguments = arguments.get(key)
    if isinstance(arguments, bool):
        return "true" if arguments else "false"
    if isinstance(arguments, (str, int)):
        return str(arguments)
    return None


def encode(value: str) -> str:
    """A body value as a header, base64-wrapped when it is not plain ASCII."""
    plain = all(32 <= ord(char) < 127 for char in value) and value == value.strip()
    if plain and not (value.startswith("=?base64?") and value.endswith("?=")):
        return value
    return f"=?base64?{base64.b64encode(value.encode('utf-8')).decode('ascii')}?="


def decode(value: str) -> Optional[str]:
    """The inverse of :func:`encode`; None for a value that is not valid."""
    if value.startswith("=?base64?") and value.endswith("?="):
        try:
            return base64.b64decode(value[9:-2], validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            return None
    if any(not (32 <= ord(char) < 127 or char == "\t") for char in value):
        return None
    return value


def headers_for(tool: Optional[Dict[str, Any]], arguments: Any) -> Dict[str, str]:
    """The ``Mcp-Param-*`` headers of a call to ``tool``."""
    headers = {}
    for path, name in header_annotations((tool or {}).get("inputSchema")) or []:
        value = _argument(arguments, path)
        if value is not None:
            headers[_PREFIX + name] = encode(value)
    return headers


def mismatch(
    tool: Optional[Dict[str, Any]], arguments: Any, headers: Mapping[str, str]
) -> Optional[str]:
    """The first annotated header that disagrees with the body, if any."""
    for path, name in header_annotations((tool or {}).get("inputSchema")) or []:
        value = _argument(arguments, path)
        if value is None:
            continue
        sent = headers.get(_PREFIX.lower() + name.lower())
        if sent is None or decode(sent) != value:
            return _PREFIX + name
    return None

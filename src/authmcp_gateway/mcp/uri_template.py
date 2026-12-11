"""Match a concrete URI against an RFC 6570 URI template.

resources/templates/list advertises templates such as ``notes://{id}``; a
client may then ``resources/read`` any URI built from one, so the gateway has
to recognise which backend a URI belongs to. Only the operators MCP servers
use in practice are handled (simple, ``+``, ``#``, ``/``, ``.``, ``;``,
``?``, ``&``); this is routing, not expansion, and a backend validates the
URI itself.
"""

import re
from typing import Any

_MAX_TEMPLATE_LENGTH = 1000
_MAX_URI_LENGTH = 4096
_MAX_EXPRESSIONS = 50
_EXPRESSION = re.compile(r"\{([^{}]*)\}")


def _expression_pattern(expression: str) -> str:
    operator = expression[:1]
    if operator in ("+", "#"):
        return r".+"
    if operator in ("?", "&"):
        return r"(?:[?&][^#]*)?"
    if operator == "/":
        return r"(?:/[^/?#]+)*"
    if operator == ".":
        return r"(?:\.[^./?#]+)*"
    if operator == ";":
        return r"(?:;[^/?#]*)*"
    return r"[^/?#]+"


def uri_template_matches(template: Any, uri: Any) -> bool:
    """True if ``uri`` could have been produced from ``template``."""
    if not isinstance(template, str) or not isinstance(uri, str):
        return False
    if len(template) > _MAX_TEMPLATE_LENGTH or len(uri) > _MAX_URI_LENGTH:
        return False
    if len(_EXPRESSION.findall(template)) > _MAX_EXPRESSIONS:
        return False

    pattern = ""
    position = 0
    for match in _EXPRESSION.finditer(template):
        pattern += re.escape(template[position : match.start()])
        pattern += _expression_pattern(match.group(1))
        position = match.end()
    pattern += re.escape(template[position:])

    return re.fullmatch(pattern, uri, re.DOTALL) is not None

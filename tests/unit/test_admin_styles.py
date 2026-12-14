"""A look is defined once, in static/input.css, and templates only refer to it."""

import collections
import re
from pathlib import Path

PACKAGE = Path(__file__).parents[2] / "src" / "authmcp_gateway"
TEMPLATES = sorted((PACKAGE / "templates" / "admin").glob("*.html"))
TEMPLATES += [
    PACKAGE / "templates" / "user_portal.html",
    PACKAGE / "templates" / "user_login.html",
    PACKAGE / "admin" / "login.py",
    PACKAGE / "setup_wizard.py",
]
CSS = (PACKAGE / "static" / "input.css").read_text()

# Utilities that only place things; repeating a layout is not copying a look.
LAYOUT = re.compile(
    r"((sm|md|lg):)?(grid.*|flex.*|col-.*|gap-.*|space-.*|items-.*|justify-.*|-?m[trblxy]?-.*|w-.*|h-.*)"
)
COMPONENT = re.compile(
    r"(auth|icon|form|header|btn|card|stat|field|badge|modal|alert|segment|empty|hero|code|info|data|table|page)-[a-z-]+"
)


def class_lists(path):
    """Yield (tag, classes) for every literal class attribute of a template."""
    for match in re.finditer(r'<(\w+)\b[^<]*?(?<![:\w-])class="([^"]*)"', path.read_text()):
        yield match.group(1), match.group(2).split()


def test_no_look_is_written_twice():
    seen = collections.defaultdict(list)
    for path in TEMPLATES:
        for _, classes in class_lists(path):
            if (
                len([c for c in classes if not (LAYOUT.fullmatch(c) or COMPONENT.fullmatch(c))])
                >= 4
            ):
                seen[" ".join(sorted(classes))].append(path.name)
    copies = {key: files for key, files in seen.items() if len(files) > 1}
    assert not copies, f"define these once in static/input.css: {copies}"


def test_controls_use_the_shared_components():
    offenders = []
    for path in TEMPLATES:
        for tag, classes in class_lists(path):
            styled_by_hand = (
                tag in ("input", "select", "textarea")
                and any(c.startswith("focus:ring") for c in classes)
                and "rounded-lg" in classes
            )
            button = tag == "button" and any(
                c.startswith(("from-", "hover:from-")) for c in classes
            )
            header = tag == "th" and "uppercase" in classes
            if styled_by_hand or button or header:
                offenders.append(f"{path.name}: <{tag}> {' '.join(classes)}")
    assert not offenders, "\n".join(offenders)


def test_dialogs_come_from_the_modal_macro():
    own = [
        path.name
        for path in TEMPLATES
        if path.name != "_components.html" and 'role="dialog"' in path.read_text()
    ]
    assert own == []


def test_every_component_a_template_names_exists():
    missing = set()
    for path in TEMPLATES:
        for match in re.finditer(r'class="([^"]*)"', path.read_text()):
            for name in match.group(1).split():
                if COMPONENT.fullmatch(name) and not re.search(rf"\.{name}\b", CSS):
                    missing.add(f"{path.name}: {name}")
    assert not missing, sorted(missing)

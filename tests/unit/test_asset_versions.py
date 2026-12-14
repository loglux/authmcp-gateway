"""A page must not be drawn with the stylesheet a browser cached before an upgrade."""

import inspect
import re

from authmcp_gateway import static
from authmcp_gateway.admin import login, routes
from authmcp_gateway.static import version_assets


def test_the_address_of_an_asset_follows_its_content(tmp_path, monkeypatch):
    monkeypatch.setattr(static, "STATIC_DIR", tmp_path)
    css = tmp_path / "tailwind.css"
    page = '<link href="/static/tailwind.css">'

    css.write_text("a {}")
    first = version_assets(page)
    css.write_text("a { color: red }")

    assert re.fullmatch(r'<link href="/static/tailwind\.css\?v=[0-9a-f]{12}">', first)
    assert version_assets(page) != first


def test_a_missing_asset_keeps_its_plain_address(tmp_path, monkeypatch):
    monkeypatch.setattr(static, "STATIC_DIR", tmp_path)

    assert version_assets('src="/static/x.js"') == 'src="/static/x.js"'


def test_every_page_is_sent_with_versioned_assets(tmp_path, monkeypatch):
    # the stylesheet is a build artifact, so a fresh checkout does not have it
    monkeypatch.setattr(static, "STATIC_DIR", tmp_path)
    (tmp_path / "tailwind.css").write_text("a {}")
    (tmp_path / "lucide.min.js").write_text("void 0")

    html = routes.render_template("user_login.html").body.decode()

    assert "/static/tailwind.css?v=" in html
    assert "/static/lucide.min.js?v=" in html
    # the two pages built outside the templates go through the same function
    from authmcp_gateway import setup_wizard

    for page in (login.admin_login_page, setup_wizard.setup_page):
        assert "version_assets(" in inspect.getsource(page)

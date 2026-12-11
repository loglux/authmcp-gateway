"""RFC 6570-style URI template matching used to route resources/read."""

import pytest

from authmcp_gateway.mcp.uri_template import uri_template_matches


@pytest.mark.parametrize(
    "template,uri",
    [
        ("file:///{name}", "file:///report.txt"),
        ("users://{id}/profile", "users://42/profile"),
        ("git://{owner}/{repo}", "git://loglux/authmcp-gateway"),
        ("file:///{+path}", "file:///a/b/c.txt"),
        ("docs://{+path}{?format}", "docs://guide/intro?format=md"),
        ("docs://{+path}{?format}", "docs://guide/intro"),
        ("db://{table}{/row}", "db://users"),
        ("db://{table}{/row}", "db://users/7"),
        ("kb://{a,b}", "kb://x,y"),
    ],
)
def test_uri_matches_its_template(template, uri):
    assert uri_template_matches(template, uri) is True


@pytest.mark.parametrize(
    "template,uri",
    [
        ("file:///{name}", "file:///dir/report.txt"),
        ("file:///{name}", "http://other/report.txt"),
        ("users://{id}/profile", "users://42/settings"),
        ("git://{owner}/{repo}", "git://only-one"),
        ("file:///{name}", "file:///"),
        ("literal://exact", "literal://other"),
    ],
)
def test_uri_does_not_match_other_templates(template, uri):
    assert uri_template_matches(template, uri) is False


def test_regex_metacharacters_in_template_are_literal():
    assert uri_template_matches("x://a.b/{id}", "x://a.b/1") is True
    assert uri_template_matches("x://a.b/{id}", "x://aXb/1") is False


def test_oversized_inputs_never_match():
    assert uri_template_matches("x://{+a}", "x://" + "a" * 10000) is False
    assert uri_template_matches("x://" + "{a}" * 600, "x://1") is False


def test_non_string_inputs_never_match():
    assert uri_template_matches(None, "x://1") is False
    assert uri_template_matches("x://{a}", None) is False

"""The client's address is what a proxy vouches for, not what the client claims."""

from pathlib import Path

import pytest
from starlette.requests import Request

from authmcp_gateway.utils import configure_trusted_proxies, get_request_ip

INTERNET = "203.0.113.5"  # an attacker or an ordinary visitor
ROUTER = "192.168.10.1"  # a reverse proxy on the local network


@pytest.fixture(autouse=True)
def no_configured_proxies():
    configure_trusted_proxies(())
    yield
    configure_trusted_proxies(())


def _request(peer: str, **headers: str) -> Request:
    raw = [(k.replace("_", "-").encode(), v.encode()) for k, v in headers.items()]
    return Request({"type": "http", "headers": raw, "client": (peer, 1234)})


@pytest.mark.parametrize("header", ["x_forwarded_for", "x_real_ip"])
def test_a_direct_caller_cannot_name_its_own_address(header):
    assert get_request_ip(_request(INTERNET, **{header: "1.2.3.4"})) == INTERNET


def test_behind_a_proxy_the_entry_the_proxy_added_counts():
    # the client sent "1.2.3.4", the proxy appended the address it saw
    request = _request(ROUTER, x_forwarded_for=f"1.2.3.4, {INTERNET}")

    assert get_request_ip(request) == INTERNET


def test_x_real_ip_of_a_proxy_is_used_without_x_forwarded_for():
    assert get_request_ip(_request(ROUTER, x_real_ip=INTERNET)) == INTERNET


@pytest.mark.parametrize("value", ["", "unknown", "not an address"])
def test_an_unusable_header_leaves_the_proxy_address(value):
    assert get_request_ip(_request(ROUTER, x_forwarded_for=value)) == ROUTER


def test_named_proxies_replace_the_local_network_and_are_skipped_in_a_chain():
    configure_trusted_proxies(("192.168.10.1", "198.51.100.0/24"))
    chain = f"1.2.3.4, {INTERNET}, 198.51.100.7"

    assert get_request_ip(_request(ROUTER, x_forwarded_for=chain)) == INTERNET
    # another machine on the local network is no longer believed
    assert get_request_ip(_request("192.168.10.50", x_forwarded_for=chain)) == "192.168.10.50"


def test_a_misspelt_proxy_stops_the_start():
    with pytest.raises(ValueError):
        configure_trusted_proxies(("192.168.10.l",))


def test_the_nginx_example_passes_what_the_gateway_reads():
    example = (
        Path(__file__).parents[2] / "src/authmcp_gateway/templates/admin/_nginx_example.html"
    ).read_text()

    assert "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;" in example
    assert "proxy_set_header X-Real-IP $remote_addr;" in example


@pytest.mark.parametrize(
    "peer", ["127.0.0.1", "::1", "10.1.2.3", "172.22.0.1", "::ffff:192.168.10.1"]
)
def test_a_proxy_on_this_host_or_the_local_network_is_believed(peer):
    assert get_request_ip(_request(peer, x_forwarded_for=INTERNET)) == INTERNET

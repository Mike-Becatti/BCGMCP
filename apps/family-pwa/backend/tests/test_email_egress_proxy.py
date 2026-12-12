import socket

import pytest

from family_pwa.email_egress_proxy import (
    ALLOWED_HOST,
    ALLOWED_PORT,
    parse_connect_request,
    public_addresses,
)


def test_only_agentmail_https_connect_is_accepted():
    assert parse_connect_request(
        b"CONNECT api.agentmail.to:443 HTTP/1.1\r\nHost: api.agentmail.to:443\r\n\r\n"
    ) == (ALLOWED_HOST, ALLOWED_PORT)

    for request in (
        b"GET https://api.agentmail.to/ HTTP/1.1\r\n\r\n",
        b"CONNECT app:8080 HTTP/1.1\r\n\r\n",
        b"CONNECT api.agentmail.to:80 HTTP/1.1\r\n\r\n",
        b"CONNECT 100.64.0.1:443 HTTP/1.1\r\n\r\n",
        b"CONNECT api.agentmail.to.evil.example:443 HTTP/1.1\r\n\r\n",
    ):
        with pytest.raises((PermissionError, ValueError)):
            parse_connect_request(request)


@pytest.mark.parametrize(
    "address",
    (
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.0.1",
        "100.64.0.1",
        "169.254.1.1",
        "::1",
        "fc00::1",
    ),
)
def test_non_public_dns_answers_fail_closed(monkeypatch, address):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    socket_address = (address, ALLOWED_PORT, 0, 0) if family == socket.AF_INET6 else (
        address,
        ALLOWED_PORT,
    )
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            (family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", socket_address)
        ],
    )

    with pytest.raises(PermissionError, match="non-public"):
        public_addresses(ALLOWED_HOST, ALLOWED_PORT)


def test_allowlisted_public_dns_answer_is_returned(monkeypatch):
    # Use a known public resolver address only as a synthetic parser value; no
    # connection is attempted.
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: [
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("1.1.1.1", ALLOWED_PORT),
            )
        ],
    )
    addresses = public_addresses(ALLOWED_HOST, ALLOWED_PORT)
    assert addresses[0][3] == ("1.1.1.1", ALLOWED_PORT)


def test_host_and_port_cannot_be_overridden(monkeypatch):
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("resolver must not run")
        ),
    )
    with pytest.raises(PermissionError):
        public_addresses("app", 8080)

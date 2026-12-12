from __future__ import annotations

import argparse
import ipaddress
import os
import select
import socket
import socketserver
from typing import Iterable


ALLOWED_HOST = "api.agentmail.to"
ALLOWED_PORT = 443
MAX_HEADER_BYTES = 16 * 1024
SOCKET_TIMEOUT_SECONDS = 15.0


class _ProxyRequestHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        upstream: socket.socket | None = None
        established = False
        try:
            self.request.settimeout(SOCKET_TIMEOUT_SECONDS)
            request = _read_headers(self.request)
            host, port = parse_connect_request(request)
            upstream = connect_allowed_upstream(host, port)
            self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            established = True
            _relay(self.request, upstream)
        except PermissionError:
            if not established:
                _respond(self.request, 403, "Forbidden")
        except ValueError:
            if not established:
                _respond(self.request, 400, "Bad Request")
        except (OSError, TimeoutError):
            if not established:
                _respond(self.request, 502, "Bad Gateway")
        finally:
            if upstream is not None:
                upstream.close()


class _ThreadingProxyServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def handle_error(self, request, client_address) -> None:
        del request, client_address


def parse_connect_request(value: bytes) -> tuple[str, int]:
    try:
        first_line = value.split(b"\r\n", 1)[0].decode("ascii")
        method, target, protocol = first_line.split(" ")
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError("Invalid proxy request.") from exc
    if method != "CONNECT" or protocol not in {"HTTP/1.0", "HTTP/1.1"}:
        raise PermissionError("Only HTTPS CONNECT is permitted.")
    host, separator, port_text = target.rpartition(":")
    if not separator or not host or not port_text.isascii() or not port_text.isdecimal():
        raise ValueError("Invalid CONNECT target.")
    port = int(port_text)
    normalized_host = host.rstrip(".").casefold()
    if normalized_host != ALLOWED_HOST or port != ALLOWED_PORT:
        raise PermissionError("CONNECT target is not allowlisted.")
    return normalized_host, port


def public_addresses(host: str, port: int) -> tuple[tuple[int, int, int, tuple], ...]:
    if host != ALLOWED_HOST or port != ALLOWED_PORT:
        raise PermissionError("Upstream is not allowlisted.")
    addresses: list[tuple[int, int, int, tuple]] = []
    for family, kind, protocol, _, address in socket.getaddrinfo(
        host,
        port,
        type=socket.SOCK_STREAM,
    ):
        candidate = ipaddress.ip_address(address[0].split("%", 1)[0])
        if not candidate.is_global:
            raise PermissionError("Allowlisted upstream resolved to a non-public address.")
        item = (family, kind, protocol, address)
        if item not in addresses:
            addresses.append(item)
    if not addresses:
        raise OSError("Allowlisted upstream did not resolve.")
    return tuple(addresses)


def connect_allowed_upstream(host: str, port: int) -> socket.socket:
    last_error: OSError | None = None
    for family, kind, protocol, address in public_addresses(host, port):
        candidate = socket.socket(family, kind, protocol)
        candidate.settimeout(SOCKET_TIMEOUT_SECONDS)
        try:
            candidate.connect(address)
            return candidate
        except OSError as exc:
            last_error = exc
            candidate.close()
    raise last_error or OSError("Allowlisted upstream is unavailable.")


def _read_headers(connection: socket.socket) -> bytes:
    value = bytearray()
    while b"\r\n\r\n" not in value:
        chunk = connection.recv(4096)
        if not chunk:
            raise ValueError("Proxy request ended before its headers.")
        value.extend(chunk)
        if len(value) > MAX_HEADER_BYTES:
            raise ValueError("Proxy request headers are too large.")
    header_end = value.index(b"\r\n\r\n") + 4
    if header_end != len(value):
        raise ValueError("CONNECT request contained an unexpected body.")
    return bytes(value)


def _relay(client: socket.socket, upstream: socket.socket) -> None:
    peers = (client, upstream)
    while True:
        readable, _, _ = select.select(peers, (), (), SOCKET_TIMEOUT_SECONDS)
        if not readable:
            raise TimeoutError("Proxy tunnel was idle.")
        for source in readable:
            payload = source.recv(64 * 1024)
            if not payload:
                return
            destination = upstream if source is client else client
            destination.sendall(payload)


def _respond(connection: socket.socket, status: int, reason: str) -> None:
    try:
        connection.sendall(
            f"HTTP/1.1 {status} {reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".encode(
                "ascii"
            )
        )
    except OSError:
        pass


def _health(host: str, port: int) -> None:
    with socket.create_connection((host, port), timeout=3) as connection:
        connection.sendall(b"GET /health HTTP/1.1\r\nHost: local\r\n\r\n")
        response = connection.recv(64)
    if not response.startswith(b"HTTP/1.1 403"):
        raise SystemExit("Email egress proxy health check failed.")


def _listen_address() -> tuple[str, int]:
    host = os.getenv("HOME_PWA_EMAIL_PROXY_HOST", "0.0.0.0").strip()
    try:
        port = int(os.getenv("HOME_PWA_EMAIL_PROXY_PORT", "3128"))
    except ValueError as exc:
        raise SystemExit("HOME_PWA_EMAIL_PROXY_PORT must be an integer.") from exc
    if not host or not 1 <= port <= 65535:
        raise SystemExit("Email egress proxy listen address is invalid.")
    return host, port


def main(arguments: Iterable[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Allow only AgentMail HTTPS CONNECT traffic from the email worker."
    )
    parser.add_argument("--health", action="store_true")
    parsed = parser.parse_args(arguments)
    host, port = _listen_address()
    if parsed.health:
        _health("127.0.0.1" if host in {"0.0.0.0", "::"} else host, port)
        return
    with _ThreadingProxyServer((host, port), _ProxyRequestHandler) as server:
        server.serve_forever(poll_interval=0.5)


if __name__ == "__main__":
    main()

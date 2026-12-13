from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
from email.header import decode_header
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import re
from pathlib import Path
import socket
from types import SimpleNamespace
from typing import Iterable
from urllib.parse import urlsplit

from home_mcp_server.security.factory_config import load_factory_config
from home_mcp_server.security.ingress import create_ingress_proxy_signer


ASSERTION_HEADER = "x-bcgmcp-ingress-assertion"
TAILSCALE_HEADERS = frozenset(
    {
        "tailscale-user-login",
        "tailscale-user-name",
        "tailscale-user-profile-pic",
        "tailscale-app-capabilities",
    }
)
FIXED_HOP_HEADERS = frozenset(
    {
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
MAX_REQUEST_BYTES = 2 * 1024 * 1024
MAX_RESPONSE_BYTES = 32 * 1024 * 1024


def _upstream_timeout(path: str) -> float:
    # Direct task handlers have at most one bounded MCP RPC. Prepared chat
    # confirmation also has no model continuation. Legacy confirmation may
    # include a model wait; this is not a promise to cover that entire turn.
    if path in {'/api/tasks', '/api/task-proposals'} or path.startswith(('/api/tasks/', '/api/task-proposals/', '/api/source-reads/')) or re.fullmatch(r'/api/actions/[^/]+/confirm', path):
        return 40.0
    return 20.0


@dataclass(frozen=True)
class ProxyConfig:
    listen_host: str
    listen_port: int
    upstream_host: str
    upstream_port: int
    trusted_sidecar_host: str
    subject_by_login: dict[str, str]
    signer: object

    @classmethod
    def load(cls) -> "ProxyConfig":
        policy_value = os.getenv("HOME_MCP_SECURITY_POLICY_FILE", "").strip()
        if not policy_value:
            raise SystemExit("Ingress proxy requires the canonical policy file.")
        policy_path = Path(policy_value)
        if not policy_path.is_absolute() or not policy_path.is_file():
            raise SystemExit("Ingress proxy canonical policy file is unavailable.")
        policy = load_factory_config(policy_path)
        mapping = {
            member.tailscale_login: member.tailscale_subject
            for member in policy.members
            if member.active
        }
        if not mapping:
            raise SystemExit("Ingress proxy requires active Tailscale identities.")
        return cls(
            _environment_text("HOME_PWA_INGRESS_LISTEN_HOST", "0.0.0.0"),
            _environment_port("HOME_PWA_INGRESS_LISTEN_PORT", 8081),
            _environment_text("HOME_PWA_INGRESS_UPSTREAM_HOST", "app"),
            _environment_port("HOME_PWA_INGRESS_UPSTREAM_PORT", 8080),
            _environment_text("HOME_PWA_INGRESS_SIDECAR_HOST", "tailscale"),
            mapping,
            create_ingress_proxy_signer(SimpleNamespace(environment="production")),
        )

    def trusted_sidecar_addresses(self) -> frozenset[str]:
        return _resolved_addresses(self.trusted_sidecar_host, 443)


class IngressProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "home-family-ingress"
    sys_version = ""

    def do_GET(self) -> None:
        self._proxy()

    def do_HEAD(self) -> None:
        self._proxy()

    def do_POST(self) -> None:
        self._proxy()

    def do_PUT(self) -> None:
        self._proxy()

    def do_PATCH(self) -> None:
        self._proxy()

    def do_DELETE(self) -> None:
        self._proxy()

    def do_OPTIONS(self) -> None:
        self._proxy()

    def _proxy(self) -> None:
        upstream: http.client.HTTPConnection | None = None
        try:
            config: ProxyConfig = self.server.proxy_config  # type: ignore[attr-defined]
            if self.client_address[0] not in config.trusted_sidecar_addresses():
                self._empty_response(403)
                return
            binding = _request_binding(self)
            login = _single_identity_header(self, "Tailscale-User-Login").casefold()
            name = _single_identity_header(self, "Tailscale-User-Name")
            subject = config.subject_by_login.get(login)
            if subject is None:
                self._empty_response(403)
                return
            header_name, envelope = config.signer.sign_request(
                method=self.command,
                path=binding.path,
                raw_query=binding.raw_query,
                host=binding.host,
                tailscale_subject=subject,
                tailscale_login=login,
                tailscale_name=name,
                now=datetime.now(timezone.utc),
            )
            body = _request_body(self)
            upstream = http.client.HTTPConnection(
                config.upstream_host,
                config.upstream_port,
                timeout=_upstream_timeout(binding.path),
            )
            upstream.putrequest(
                self.command,
                binding.target,
                skip_host=True,
                skip_accept_encoding=True,
            )
            excluded = _excluded_request_headers(self)
            for key, value in self.headers.items():
                if key.casefold() not in excluded:
                    upstream.putheader(key, value)
            upstream.putheader("Host", binding.host)
            upstream.putheader(header_name, envelope)
            upstream.putheader("Content-Length", str(len(body)))
            upstream.endheaders(body)
            response = upstream.getresponse()
            payload = response.read(MAX_RESPONSE_BYTES + 1)
            if len(payload) > MAX_RESPONSE_BYTES:
                raise OSError("Upstream response exceeded the proxy limit.")
            self.send_response_only(response.status, response.reason)
            excluded_response = _excluded_response_headers(response.getheaders())
            for key, value in response.getheaders():
                if key.casefold() not in excluded_response:
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)
        except PermissionError:
            self._empty_response(403)
        except (ValueError, UnicodeError):
            self._empty_response(400)
        except (OSError, http.client.HTTPException):
            self._empty_response(502)
        finally:
            self.close_connection = True
            if upstream is not None:
                upstream.close()

    def _empty_response(self, status: int) -> None:
        try:
            self.send_response_only(status)
            self.send_header("Content-Length", "0")
            self.send_header("Connection", "close")
            self.end_headers()
        except OSError:
            pass

    def log_message(self, format: str, *args: object) -> None:
        del format, args


class IngressProxyServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, config: ProxyConfig) -> None:
        self.proxy_config = config
        super().__init__((config.listen_host, config.listen_port), IngressProxyHandler)

    def handle_error(self, request, client_address) -> None:
        del request, client_address


@dataclass(frozen=True)
class RequestBinding:
    target: str
    path: str
    raw_query: bytes
    host: str


def _request_binding(handler: BaseHTTPRequestHandler) -> RequestBinding:
    selected = urlsplit(handler.path)
    if selected.scheme or selected.netloc or selected.fragment:
        raise ValueError("Absolute or fragmented request targets are forbidden.")
    path = selected.path or "/"
    try:
        raw_query = selected.query.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("Raw query must be ASCII encoded.") from exc
    hosts = handler.headers.get_all("Host", failobj=[])
    if len(hosts) != 1 or not hosts[0].strip():
        raise ValueError("Exactly one Host header is required.")
    target = path + (("?" + selected.query) if selected.query else "")
    return RequestBinding(target, path, raw_query, hosts[0].strip())


def _single_identity_header(handler: BaseHTTPRequestHandler, name: str) -> str:
    values = handler.headers.get_all(name, failobj=[])
    if len(values) != 1:
        raise PermissionError("Trusted Tailscale identity is missing.")
    if name.casefold() == "tailscale-user-name":
        return _decode_rfc2047(values[0])
    value = values[0].strip()
    if "=?" in value or not value.isascii() or any(ord(char) < 33 for char in value):
        raise PermissionError("Trusted Tailscale login encoding is invalid.")
    return value


def _decode_rfc2047(value: str) -> str:
    parts = decode_header(value)
    decoded: list[str] = []
    for part, charset in parts:
        if isinstance(part, bytes):
            selected = (charset or "ascii").casefold()
            if selected not in {"ascii", "utf-8", "utf8"}:
                raise ValueError("Unsupported Tailscale identity encoding.")
            decoded.append(part.decode("utf-8" if selected in {"utf-8", "utf8"} else "ascii"))
        else:
            decoded.append(part)
    return "".join(decoded).strip()


def _request_body(handler: BaseHTTPRequestHandler) -> bytes:
    if handler.headers.get("Transfer-Encoding") is not None:
        raise ValueError("Chunked ingress requests are forbidden.")
    values = handler.headers.get_all("Content-Length", failobj=[])
    if not values:
        return b""
    if len(values) != 1 or not values[0].isascii() or not values[0].isdecimal():
        raise ValueError("Content length is invalid.")
    length = int(values[0])
    if not 0 <= length <= MAX_REQUEST_BYTES:
        raise ValueError("Request body is too large.")
    body = handler.rfile.read(length)
    if len(body) != length:
        raise ValueError("Request body ended early.")
    return body


def _excluded_request_headers(handler: BaseHTTPRequestHandler) -> frozenset[str]:
    selected = set(FIXED_HOP_HEADERS)
    selected.update(TAILSCALE_HEADERS)
    selected.update(
        {
            ASSERTION_HEADER,
            "content-length",
            "forwarded",
            "host",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-port",
            "x-forwarded-proto",
            "x-real-ip",
        }
    )
    for value in handler.headers.get_all("Connection", failobj=[]):
        selected.update(item.strip().casefold() for item in value.split(",") if item.strip())
    return frozenset(selected)


def _excluded_response_headers(headers: list[tuple[str, str]]) -> frozenset[str]:
    selected = set(FIXED_HOP_HEADERS)
    selected.add("content-length")
    for key, value in headers:
        if key.casefold() == "connection":
            selected.update(item.strip().casefold() for item in value.split(",") if item.strip())
    return frozenset(selected)


def _resolved_addresses(host: str, port: int) -> frozenset[str]:
    try:
        values = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise OSError("Required private service name is unavailable.") from exc
    addresses = frozenset(value[4][0].split("%", 1)[0] for value in values)
    if not addresses:
        raise OSError("Required private service name is unavailable.")
    return addresses


def _environment_text(name: str, default: str) -> str:
    value = os.getenv(name, default).strip()
    if not value or len(value) > 253:
        raise SystemExit(f"{name} is invalid.")
    return value


def _environment_port(name: str, default: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError as exc:
        raise SystemExit(f"{name} is invalid.") from exc
    if not 1 <= value <= 65535:
        raise SystemExit(f"{name} is invalid.")
    return value


def main(arguments: Iterable[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Trusted Tailscale ingress signer proxy.")
    parser.add_argument("--health", action="store_true")
    parsed = parser.parse_args(arguments)
    config = ProxyConfig.load()
    _resolved_addresses(config.upstream_host, config.upstream_port)
    if parsed.health:
        os.kill(1, 0)
        return
    with IngressProxyServer(config) as server:
        server.serve_forever(poll_interval=0.5)


if __name__ == "__main__":
    main()

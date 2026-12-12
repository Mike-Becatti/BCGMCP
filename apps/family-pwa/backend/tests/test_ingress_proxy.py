from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import http.client
import threading
import pytest

from family_pwa.ingress_proxy import (
    IngressProxyServer,
    ProxyConfig,
    _decode_rfc2047,
    _upstream_timeout,
)


def test_task_routes_allow_bounded_rpc_retirement_without_changing_model_or_auth_budget():
    from family_pwa.mcp import REQUEST_TIMEOUT_SECONDS, RETIREMENT_TIMEOUT_SECONDS
    for path in ('/api/tasks', '/api/tasks/catalog', '/api/tasks/options', '/api/task-proposals', '/api/task-proposals/public-id/confirm', '/api/task-proposals/public-id/status', '/api/actions/public-id/confirm'):
        assert REQUEST_TIMEOUT_SECONDS + RETIREMENT_TIMEOUT_SECONDS < _upstream_timeout(path) == 40
    for path in ('/', '/health', '/api/chat', '/api/auth/request-code', '/api/auth/verify-code', '/api/tasks-forged', '/api/actions/public-id/reject'):
        assert _upstream_timeout(path) == 20


class FakeSigner:
    def __init__(self):
        self.requests = []

    def sign_request(self, **values):
        self.requests.append(values)
        return "X-BCGMCP-Ingress-Assertion", f"fresh-{len(self.requests)}"


class UpstreamHandler(BaseHTTPRequestHandler):
    requests = []

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        type(self).requests.append((self.path, dict(self.headers), self.rfile.read(length)))
        payload = b"proxied"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        del args


def _serve(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread


def test_proxy_strips_untrusted_headers_maps_subject_and_signs_each_request():
    upstream = ThreadingHTTPServer(("127.0.0.1", 0), UpstreamHandler)
    UpstreamHandler.requests = []
    upstream_thread = _serve(upstream)
    signer = FakeSigner()
    config = ProxyConfig(
        "127.0.0.1",
        0,
        "127.0.0.1",
        upstream.server_port,
        "127.0.0.1",
        {"member@tailnet.example": "user:stable-subject"},
        signer,
    )
    proxy = IngressProxyServer(config)
    proxy_thread = _serve(proxy)
    try:
        for expected in ("fresh-1", "fresh-2"):
            connection = http.client.HTTPConnection(
                "127.0.0.1", proxy.server_port, timeout=5
            )
            connection.putrequest("POST", "/api/chat?order=1%202", skip_host=True)
            connection.putheader("Host", "family.synthetic.ts.net")
            connection.putheader("Tailscale-User-Login", "MEMBER@TAILNET.EXAMPLE")
            connection.putheader("Tailscale-User-Name", "Member Name")
            connection.putheader("Tailscale-User-Profile-Pic", "https://invalid/")
            connection.putheader("X-BCGMCP-Ingress-Assertion", "forged")
            connection.putheader("X-Forwarded-For", "203.0.113.99")
            connection.putheader("Content-Length", "2")
            connection.endheaders(b"{}")
            response = connection.getresponse()
            assert response.status == 200
            assert response.read() == b"proxied"
            connection.close()
            _, headers, body = UpstreamHandler.requests[-1]
            normalized = {key.casefold(): value for key, value in headers.items()}
            assert normalized["x-bcgmcp-ingress-assertion"] == expected
            assert normalized["host"] == "family.synthetic.ts.net"
            assert "tailscale-user-login" not in normalized
            assert "tailscale-user-name" not in normalized
            assert "tailscale-user-profile-pic" not in normalized
            assert "x-forwarded-for" not in normalized
            assert body == b"{}"

        assert [item["tailscale_subject"] for item in signer.requests] == [
            "user:stable-subject",
            "user:stable-subject",
        ]
        assert signer.requests[0]["raw_query"] == b"order=1%202"
        assert signer.requests[0]["host"] == "family.synthetic.ts.net"
        assert signer.requests[0]["path"] == "/api/chat"
    finally:
        proxy.shutdown()
        upstream.shutdown()
        proxy.server_close()
        upstream.server_close()
        proxy_thread.join(timeout=2)
        upstream_thread.join(timeout=2)


def test_direct_non_sidecar_source_is_rejected_before_signing():
    signer = FakeSigner()
    config = ProxyConfig(
        "127.0.0.1",
        0,
        "127.0.0.1",
        9,
        "192.0.2.10",
        {"member@tailnet.example": "user:stable-subject"},
        signer,
    )
    proxy = IngressProxyServer(config)
    thread = _serve(proxy)
    try:
        connection = http.client.HTTPConnection(
            "127.0.0.1", proxy.server_port, timeout=5
        )
        connection.request(
            "GET",
            "/",
            headers={
                "Tailscale-User-Login": "member@tailnet.example",
                "Tailscale-User-Name": "Member",
            },
        )
        response = connection.getresponse()
        assert response.status == 403
        assert response.read() == b""
        assert signer.requests == []
    finally:
        proxy.shutdown()
        proxy.server_close()
        thread.join(timeout=2)


def test_rfc2047_tailscale_name_is_decoded_before_identity_normalization():
    assert _decode_rfc2047("=?utf-8?q?Mik=C3=A9?=") == "Miké"


@pytest.mark.parametrize("login", [
    "=?utf-8?q?member=40tailnet.example?=",
    "=?ascii?b?bWVtYmVyQHRhaWxuZXQuZXhhbXBsZQ==?=",
])
def test_encoded_word_login_is_rejected_before_signing(login):
    signer = FakeSigner()
    proxy = IngressProxyServer(ProxyConfig(
        "127.0.0.1", 0, "127.0.0.1", 9, "127.0.0.1",
        {"member@tailnet.example": "user:stable-subject"}, signer,
    ))
    thread = _serve(proxy)
    try:
        connection = http.client.HTTPConnection("127.0.0.1", proxy.server_port, timeout=5)
        connection.request("GET", "/", headers={
            "Tailscale-User-Login": login,
            "Tailscale-User-Name": "=?utf-8?q?Mik=C3=A9?=",
        })
        response = connection.getresponse()
        assert response.status == 403
        assert response.read() == b""
        assert signer.requests == []
        connection.close()
    finally:
        proxy.shutdown()
        proxy.server_close()
        thread.join(timeout=2)

import io
import os
from pathlib import Path
import threading
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from home_mcp_server.integrations.ynab.client import API_URL, Settings, UpstreamError, YnabReadClient
from home_mcp_server.server import create_clients, _dispatch

SCOPE = str(Path(__file__).resolve().parents[2] / "fixtures/ynab-scope.json")


class ClientSecurityTests(unittest.TestCase):
    def setUp(self):
        self.environment = patch.dict(os.environ, {"HOME_MCP_YNAB_SCOPE_FILE": SCOPE}, clear=True)
        self.environment.start()
        self.addCleanup(self.environment.stop)

    def test_fixed_https_get_route_and_bearer_header_only(self):
        client = YnabReadClient(Settings("synthetic-private-token"))
        with patch.object(client._opener, "open") as opened:
            opened.return_value.__enter__.return_value.read.return_value = b'{"data":{"category_groups":[]}}'
            client.list_categories("default")
            request = opened.call_args.args[0]
            self.assertEqual(request.full_url, API_URL + "/plans/plan-1/categories")
            self.assertEqual(request.get_method(), "GET")
            self.assertIsNone(request.data)
            self.assertEqual(request.get_header("Authorization"), "Bearer synthetic-private-token")
            self.assertNotIn("synthetic-private-token", request.full_url)
            self.assertNotIn("synthetic-private-token", repr(client._settings))

    def test_arbitrary_paths_and_other_plan_are_blocked_before_network(self):
        client = YnabReadClient(Settings("synthetic-private-token"))
        with patch.object(client._opener, "open") as opened:
            for path in ("/plans", "/user", "/plans/other-plan/categories", "/plans/plan-1/transactions", "/plans/plan-1/categories?x=1"):
                with self.assertRaises(ValueError):
                    client._get(path)
            with self.assertRaises(ValueError):
                client.list_categories("other-plan")
            opened.assert_not_called()

    def test_production_token_cannot_be_sent_to_synthetic_endpoint(self):
        for settings in (Settings("private-token", "http://127.0.0.1:1234"),
                         Settings("private-token", "http://127.0.0.1:1234", synthetic=True),
                         Settings("synthetic-ynab-only", "http://example.com", synthetic=True)):
            with self.assertRaises(ValueError):
                settings.validate()

    def test_http_error_body_and_network_error_do_not_leak_secrets(self):
        client = YnabReadClient(Settings("synthetic-private-token"))
        error = HTTPError(API_URL, 401, "synthetic-private-token", {}, io.BytesIO(b"synthetic-private-token"))
        with patch.object(client._opener, "open", side_effect=error):
            with self.assertRaises(UpstreamError) as captured:
                client.list_categories("default")
        self.assertNotIn("synthetic-private-token", str(captured.exception))
        with patch.object(client._opener, "open", side_effect=URLError("synthetic-private-token")):
            with self.assertRaises(UpstreamError) as captured:
                client.list_categories("default")
        self.assertNotIn("synthetic-private-token", str(captured.exception))

    def test_redirect_is_not_followed(self):
        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append(self.path)
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/forbidden")
                self.end_headers()

            def log_message(self, *args):
                pass

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            client = YnabReadClient(Settings("synthetic-ynab-only", f"http://127.0.0.1:{httpd.server_port}", synthetic=True))
            with self.assertRaises(UpstreamError):
                client.list_categories("default")
            self.assertEqual(seen, ["/plans/plan-1/categories"])
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=2)

    def test_family_never_loads_pat_scope_or_constructs_ynab_client(self):
        with patch.dict(os.environ, {"HOME_MCP_PROFILE": "family", "YNAB_PAT": "must-not-read"}):
            with patch("home_mcp_server.integrations.ynab.client.Settings.from_env", side_effect=AssertionError("PAT loader called")), \
                 patch("home_mcp_server.integrations.ynab.client.YnabReadClient", side_effect=AssertionError("YNAB client constructed")), \
                 patch("home_mcp_server.integrations.ynab.scope.locked_plan_id", side_effect=AssertionError("YNAB scope read")):
                clients = create_clients()
                self.assertIsNone(clients.ynab)
                result = _dispatch({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, clients)
                self.assertEqual(result["result"]["tools"], [])
                result = _dispatch({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                    "name": "ynab_list_plans", "arguments": {}}}, clients)
                self.assertTrue(result["result"]["isError"])

    def test_invalid_profile_fails_closed(self):
        with patch.dict(os.environ, {"HOME_MCP_PROFILE": "familly"}):
            with self.assertRaises(ValueError):
                create_clients()

    def test_owner_requires_pat_and_valid_scope(self):
        with patch.dict(os.environ, {
            "HOME_MCP_PROFILE": "owner",
            "HOME_MCP_SKIP_LOCAL_ENV_FILE": "1",
        }):
            with self.assertRaisesRegex(ValueError, "YNAB_PAT"):
                create_clients()

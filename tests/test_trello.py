from __future__ import annotations

import json
from io import BytesIO
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import unittest
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from home_mcp_server.trello import TrelloReadClient, TrelloSettings, call_trello_tool


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def read(self):
        return json.dumps(self.payload).encode("utf-8")


class TrelloReadClientTests(unittest.TestCase):
    def setUp(self):
        self.settings = TrelloSettings(
            api_key="syntheticKey",
            token="syntheticToken",
            board_short_link="SyntheticBoard",
            timeout_seconds=2,
            access="read-write",
        )
        self.client = TrelloReadClient(self.settings)

    def test_snapshot_uses_fixed_get_routes_and_authorization_header(self):
        payloads = [
            {"id": "board-1", "name": "Home"},
            [{"id": "list-1", "name": "PersonAlpha"}],
            [{"id": "member-1", "fullName": "PersonAlpha"}],
        ]
        requests = []

        def fake_urlopen(request, timeout):
            requests.append((request, timeout))
            return FakeResponse(payloads[len(requests) - 1])

        with patch("home_mcp_server.trello.urlopen", side_effect=fake_urlopen):
            result = self.client.board_snapshot()

        self.assertEqual(result["board"]["name"], "Home")
        self.assertEqual(result["columns"][0]["name"], "PersonAlpha")
        self.assertEqual(len(requests), 3)
        for request, timeout in requests:
            self.assertEqual(request.method, "GET")
            self.assertEqual(timeout, 2)
            self.assertTrue(request.full_url.startswith("https://api.trello.com/1/boards/SyntheticBoard"))
            self.assertNotIn("syntheticKey", request.full_url)
            self.assertNotIn("syntheticToken", request.full_url)
            self.assertIn("oauth_consumer_key=\"syntheticKey\"", request.get_header("Authorization"))
            self.assertIn("oauth_token=\"syntheticToken\"", request.get_header("Authorization"))

    def test_card_tool_is_read_only_and_argument_free(self):
        cards = [{"id": "card-1", "name": "Daily checklist", "checklists": []}]
        with patch("home_mcp_server.trello.urlopen", return_value=FakeResponse(cards)):
            result = call_trello_tool(self.client, "trello_list_home_cards", {})
        self.assertFalse(result["isError"])
        self.assertEqual(result["structuredContent"]["cards"][0]["name"], "Daily checklist")

        rejected = call_trello_tool(
            self.client,
            "trello_list_home_cards",
            {"board": "some-other-board"},
        )
        self.assertTrue(rejected["isError"])

    def test_invalid_configuration_is_rejected(self):
        with self.assertRaises(ValueError):
            TrelloSettings("key\r\nInjected", "token", "SyntheticBoard").validate()
        with self.assertRaises(ValueError):
            TrelloSettings("key", "token", "../other-board").validate()

    def test_create_card_verifies_list_board_before_posting(self):
        payloads = [
            {"id": "list12345678", "idBoard": "board12345678"},
            {"id": "board12345678"},
            {"id": "card12345678", "name": "Daily checklist"},
        ]
        requests = []

        def fake_urlopen(request, timeout):
            requests.append(request)
            return FakeResponse(payloads[len(requests) - 1])

        with patch("home_mcp_server.trello.urlopen", side_effect=fake_urlopen):
            result = self.client.create_card("list12345678", "Daily checklist")

        self.assertEqual(result["card"]["id"], "card12345678")
        self.assertEqual([request.method for request in requests], ["GET", "GET", "POST"])
        body = json.loads(requests[-1].data.decode("utf-8"))
        self.assertEqual(body["idList"], "list12345678")
        self.assertNotIn("syntheticToken", requests[-1].full_url)

    def test_create_card_rejects_list_from_another_board_without_posting(self):
        payloads = [
            {"id": "list12345678", "idBoard": "otherboard123"},
            {"id": "board12345678"},
        ]
        requests = []

        def fake_urlopen(request, timeout):
            requests.append(request)
            return FakeResponse(payloads[len(requests) - 1])

        with patch("home_mcp_server.trello.urlopen", side_effect=fake_urlopen):
            with self.assertRaisesRegex(Exception, "not on the configured Home board"):
                self.client.create_card("list12345678", "Should not be created")
        self.assertEqual([request.method for request in requests], ["GET", "GET"])

    def test_read_only_configuration_rejects_writes_before_network(self):
        client = TrelloReadClient(
            TrelloSettings("syntheticKey", "syntheticToken", "SyntheticBoard", 2, "read-only")
        )
        with patch("home_mcp_server.trello.urlopen") as mocked:
            result = call_trello_tool(
                client,
                "trello_create_home_card",
                {"list_id": "list12345678", "name": "Denied"},
            )
        self.assertTrue(result["isError"])
        mocked.assert_not_called()

    def test_set_check_item_rejects_item_not_on_card_before_put(self):
        payloads = [
            {"id": "card12345678", "idBoard": "board12345678"},
            {"id": "board12345678"},
            {"id": "otheritem123"},
        ]
        requests = []

        def fake_urlopen(request, timeout):
            requests.append(request)
            return FakeResponse(payloads[len(requests) - 1])

        with patch("home_mcp_server.trello.urlopen", side_effect=fake_urlopen):
            result = call_trello_tool(
                self.client,
                "trello_set_home_check_item",
                {
                    "card_id": "card12345678",
                    "check_item_id": "checkitem123",
                    "checked": True,
                },
            )

        self.assertTrue(result["isError"])
        self.assertEqual(result["content"][0]["text"], "trello.scope_mismatch reason=check_item_card")
        self.assertEqual([request.method for request in requests], ["GET", "GET", "GET"])

    def test_set_check_item_verifies_item_before_put(self):
        payloads = [
            {"id": "card12345678", "idBoard": "board12345678"},
            {"id": "board12345678"},
            {"id": "checkitem123"},
            {"id": "checkitem123", "state": "complete"},
        ]
        requests = []

        def fake_urlopen(request, timeout):
            requests.append(request)
            return FakeResponse(payloads[len(requests) - 1])

        with patch("home_mcp_server.trello.urlopen", side_effect=fake_urlopen):
            result = call_trello_tool(
                self.client,
                "trello_set_home_check_item",
                {
                    "card_id": "card12345678",
                    "check_item_id": "checkitem123",
                    "checked": True,
                },
            )

        self.assertFalse(result["isError"])
        self.assertEqual([request.method for request in requests], ["GET", "GET", "GET", "PUT"])

    def test_http_and_url_errors_are_redacted(self):
        raw_body = b'<html>token=syntheticToken&name=Private Person</html>'
        http_error = HTTPError(
            "https://api.trello.com/private?token=syntheticToken",
            401,
            "private upstream message",
            None,
            BytesIO(raw_body),
        )
        with patch("home_mcp_server.trello.urlopen", side_effect=http_error):
            result = call_trello_tool(self.client, "trello_get_home_board_snapshot", {})

        message = result["content"][0]["text"]
        self.assertEqual(message, "trello.upstream_http_error status=401")
        for secret in ("syntheticToken", "Private Person", "<html>", "private upstream"):
            self.assertNotIn(secret, message)

        with patch(
            "home_mcp_server.trello.urlopen",
            side_effect=URLError("https://private.invalid/?token=syntheticToken Private Person"),
        ):
            result = call_trello_tool(self.client, "trello_get_home_board_snapshot", {})
        self.assertEqual(result["content"][0]["text"], "trello.upstream_unavailable")

    def test_target_fact_paths_validate_ids_before_network(self):
        with patch("home_mcp_server.trello.urlopen") as network:
            for read in (self.client.read_card_facts, self.client.read_list_facts,
                         self.client.read_checklist_facts, self.client.read_label_facts):
                with self.subTest(read=read.__name__):
                    with self.assertRaises(ValueError):
                        read("../outside")
        network.assert_not_called()

    def test_directory_inventory_uses_locked_board_and_only_ids(self):
        payloads = [
            {"id": "board12345678", "closed": False},
            [{"id": "label123456"}], [{"id": "member123456"}],
        ]
        requests = []
        def fake_urlopen(request, timeout):
            requests.append(request)
            return FakeResponse(payloads[len(requests) - 1])
        with patch("home_mcp_server.trello.urlopen", side_effect=fake_urlopen):
            inventory = self.client.read_directory_facts()
        self.assertEqual(inventory, {"board_id": "board12345678", "label_ids": ["label123456"], "member_ids": ["member123456"]})
        self.assertTrue(all(request.method == "GET" for request in requests))
        self.assertIn("/boards/board12345678/labels", requests[1].full_url)
        self.assertIn("/boards/board12345678/members", requests[2].full_url)

    def test_redirect_is_not_followed_and_credentials_stay_at_initial_endpoint(self):
        requests = []
        class RedirectHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                self.send_response(302)
                self.send_header("Location", "/forbidden?token=synthetic-secret")
                self.end_headers()
            def log_message(self, format, *args):
                pass
        server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with patch("home_mcp_server.trello.TRELLO_API_URL", f"http://127.0.0.1:{server.server_port}"):
                result = call_trello_tool(self.client, "trello_get_home_board_snapshot", {})
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        self.assertEqual(requests, ["/boards/SyntheticBoard?fields=id%2Cname%2Curl%2Cclosed%2Cdesc"])
        self.assertEqual(result["content"][0]["text"], "trello.upstream_http_error status=302")

    def test_timeout_reason_is_redacted(self):
        with patch("home_mcp_server.trello.urlopen", side_effect=TimeoutError("synthetic secret private URL")):
            result = call_trello_tool(self.client, "trello_get_home_board_snapshot", {})
        self.assertEqual(result["content"][0]["text"], "trello.upstream_unavailable")


if __name__ == "__main__":
    unittest.main()

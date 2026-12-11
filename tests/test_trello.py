from __future__ import annotations

import json
import unittest
from unittest.mock import patch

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
            board_short_link="lw7IDvXF",
            timeout_seconds=2,
            access="read-write",
        )
        self.client = TrelloReadClient(self.settings)

    def test_snapshot_uses_fixed_get_routes_and_authorization_header(self):
        payloads = [
            {"id": "board-1", "name": "Home"},
            [{"id": "list-1", "name": "Mike"}],
            [{"id": "member-1", "fullName": "Mike"}],
        ]
        requests = []

        def fake_urlopen(request, timeout):
            requests.append((request, timeout))
            return FakeResponse(payloads[len(requests) - 1])

        with patch("home_mcp_server.trello.urlopen", side_effect=fake_urlopen):
            result = self.client.board_snapshot()

        self.assertEqual(result["board"]["name"], "Home")
        self.assertEqual(result["columns"][0]["name"], "Mike")
        self.assertEqual(len(requests), 3)
        for request, timeout in requests:
            self.assertEqual(request.method, "GET")
            self.assertEqual(timeout, 2)
            self.assertTrue(request.full_url.startswith("https://api.trello.com/1/boards/lw7IDvXF"))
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
            TrelloSettings("key\r\nInjected", "token", "lw7IDvXF").validate()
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
            TrelloSettings("syntheticKey", "syntheticToken", "lw7IDvXF", 2, "read-only")
        )
        with patch("home_mcp_server.trello.urlopen") as mocked:
            result = call_trello_tool(
                client,
                "trello_create_home_card",
                {"list_id": "list12345678", "name": "Denied"},
            )
        self.assertTrue(result["isError"])
        mocked.assert_not_called()


if __name__ == "__main__":
    unittest.main()

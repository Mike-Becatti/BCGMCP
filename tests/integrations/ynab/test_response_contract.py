"""Offline response-boundary checks: mocked transport and a synthetic plan lock."""
from http.client import BadStatusLine, HTTPException, IncompleteRead
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import runpy
import sys
import traceback
import unittest
from unittest.mock import MagicMock, patch

from home_mcp_server.integrations.ynab.client import Settings, UpstreamError, YnabReadClient


class ResponseContractTests(unittest.TestCase):
    def setUp(self):
        self.lock = patch("home_mcp_server.integrations.ynab.client.locked_plan_id", return_value="plan-1")
        self.lock.start()
        self.addCleanup(self.lock.stop)
        self.client = YnabReadClient(Settings("synthetic-private-token"))
        self.opened = patch.object(self.client._opener, "open")
        self.transport = self.opened.start()
        self.addCleanup(self.opened.stop)

    def assert_safe_failure(self, expected_message):
        with self.assertRaises(UpstreamError) as caught:
            self.client._get("/plans/plan-1/categories")
        self.assertEqual(str(caught.exception), expected_message)
        self.assertNotIn("synthetic-private-token", str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)
        self.assertTrue(caught.exception.__suppress_context__)
        self.assertNotIn("synthetic-private-token", "".join(traceback.format_exception(caught.exception)))
        self.transport.assert_called_once()

    def test_http_protocol_failures_are_redacted_without_retry(self):
        for stage in ("open", "read"):
            for error_type in (BadStatusLine, IncompleteRead, HTTPException):
                with self.subTest(stage=stage, error=error_type.__name__):
                    self.transport.reset_mock(return_value=True, side_effect=True)
                    error = (IncompleteRead(b"synthetic-private-token", 100)
                             if error_type is IncompleteRead else error_type("synthetic-private-token"))
                    if stage == "open":
                        self.transport.side_effect = error
                    else:
                        self.transport.return_value.__enter__.return_value.read.side_effect = error
                    self.assert_safe_failure("YNAB API is unavailable; request details suppressed.")

    def test_nonfinite_json_constants_are_rejected_at_any_depth(self):
        for constant in ("NaN", "Infinity", "-Infinity", "1e999", "-1e999"):
            for payload in (constant, '{"data":{"month":{"categories":[{"balance":' + constant + '}]}}}'):
                with self.subTest(payload=payload):
                    self.transport.reset_mock(return_value=True, side_effect=True)
                    self.transport.return_value.__enter__.return_value.read.return_value = payload.encode("utf-8")
                    self.assert_safe_failure("YNAB API returned invalid JSON.")

    def test_signed_integer_amounts_are_preserved_exactly(self):
        payload = {"label": "NaN and Infinity are permitted as text", "finite": [1.25, -1.25, 0.0],
                   "data": {"month": {"categories": [
            {"balance": -12500}, {"balance": 0}, {"balance": 12500}, {"balance": 9007199254740993},
        ]}}}
        self.transport.return_value.__enter__.return_value.read.return_value = json.dumps(payload).encode("utf-8")
        result = self.client._get("/plans/plan-1/months/current")
        self.assertEqual(result, payload)
        self.assertTrue(all(type(item["balance"]) is int for item in result["data"]["month"]["categories"]))
        request = self.transport.call_args.args[0]
        self.assertEqual(request.get_method(), "GET")
        self.assertIsNone(request.data)
        self.transport.assert_called_once()

    def test_owner_module_entry_point_reports_errors_and_keeps_serving(self):
        requests = [
            {"id": 1, "method": "initialize"},
            {"id": 2, "method": "tools/list"},
            {"id": 3, "method": "tools/call", "params": {"name": "ynab_list_categories", "arguments": {}}},
            {"id": 4, "method": "tools/call", "params": {"name": "ynab_get_month_summary", "arguments": {"month": "current"}}},
            {"id": 5, "method": "tools/call", "params": {"name": "ynab_get_month_summary", "arguments": {"month": "current"}}},
            {"id": 6, "method": "tools/call", "params": {"name": "ynab_create_transaction", "arguments": {}}},
            {"id": 7, "method": "tools/call", "params": {"name": "ynab_list_categories", "arguments": {"plan_id": "other-plan"}}},
            {"id": 8, "method": "ping"},
        ]
        wire = io.StringIO("".join(json.dumps({"jsonrpc": "2.0", **item}) + "\n" for item in requests))
        output = io.StringIO()
        invalid = MagicMock()
        invalid.__enter__.return_value.read.return_value = b'{"data":{"month":{"categories":[{"balance":NaN}]}}}'
        valid = MagicMock()
        valid.__enter__.return_value.read.return_value = b'{"data":{"month":{"month":"2026-12-01","categories":[{"balance":-12500}]}}}'
        self.transport.side_effect = [BadStatusLine("synthetic-private-token"), invalid, valid]

        # Normal owner startup with public fake settings, no real identity/config.
        with patch.dict(os.environ, {"HOME_MCP_PROFILE": "owner"}, clear=True), \
             patch("home_mcp_server.integrations.ynab.client.Settings.from_env", return_value=Settings("synthetic-private-token")), \
             patch("home_mcp_server.integrations.ynab.client.YnabReadClient", return_value=self.client), \
             patch("home_mcp_server.integrations.ynab.scope.locked_plan_id", return_value="plan-1"), \
             patch.object(Path, "open", side_effect=AssertionError("Unexpected configuration file read")), \
             patch("socket.create_connection", side_effect=AssertionError("Unexpected network request")), \
             patch.object(sys, "stdin", wire), redirect_stdout(output):
            runpy.run_module("home_mcp_server", run_name="__main__")

        replies = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(len(replies), 8)
        tools = replies[1]["result"]["tools"]
        self.assertEqual({tool["name"] for tool in tools}, {
            "ynab_list_plans", "ynab_list_categories", "ynab_get_month_summary",
        })
        self.assertTrue(all(tool["annotations"]["readOnlyHint"] for tool in tools))
        self.assertEqual(replies[2]["result"]["content"][0]["text"], "YNAB API is unavailable; request details suppressed.")
        self.assertEqual(replies[3]["result"]["content"][0]["text"], "YNAB API returned invalid JSON.")
        for index in (2, 3, 5, 6):
            self.assertTrue(replies[index]["result"]["isError"])
        category = replies[4]["result"]["structuredContent"]["categories"][0]
        self.assertEqual(category["available_milliunits"], -12500)
        self.assertEqual(category["available_units"], "-12.500")
        self.assertEqual(replies[-1]["result"], {})
        self.assertNotIn("synthetic-private-token", output.getvalue())
        self.assertEqual(self.transport.call_count, 3)
        for call in self.transport.call_args_list:
            self.assertEqual(call.args[0].get_method(), "GET")

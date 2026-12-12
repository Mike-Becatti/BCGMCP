import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from home_mcp_server.integrations.tasks.marker_evidence import capture
from home_mcp_server.trello import TrelloSettings
from tests.test_trello import FakeResponse


class MarkerEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.settings = TrelloSettings("syntheticKey", "syntheticToken", "SyntheticBoard", access="read-only")

    def test_capture_is_get_only_and_keeps_private_inventory_out_of_summary(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            specification, output = root / "spec.json", root / "plan.json"
            specification.write_text(json.dumps({"specs": [
                {"key": "assignment.person-alpha", "exact_name": "Home MCP / PersonAlpha", "role": "assignment"}
            ]}), encoding="utf-8")
            responses = [
                FakeResponse({"id": "board12345678", "closed": False}),
                FakeResponse([{"id": "label1234567", "idBoard": "board12345678", "name": "Private synthetic inventory name", "color": "red"}]),
                FakeResponse([{"id": "member123456"}]),
            ]
            with patch("home_mcp_server.integrations.tasks.marker_evidence._ignored"), \
                 patch("home_mcp_server.integrations.tasks.marker_evidence._safe_operation") as guard, \
                 patch("home_mcp_server.integrations.tasks.marker_evidence.TrelloSettings.optional_from_env", return_value=self.settings), \
                 patch("home_mcp_server.trello.urlopen", side_effect=responses) as network:
                summary = capture(root, specification, output, "board12345678")
            self.assertEqual(summary["provider_writes"], 0)
            self.assertEqual(summary["get_requests"], 3)
            self.assertTrue(all(call.args[0].method == "GET" for call in network.call_args_list))
            serialized_summary = json.dumps(summary)
            for forbidden in ("Private synthetic inventory name", "Home MCP / PersonAlpha", "member123456", "label1234567"):
                self.assertNotIn(forbidden, serialized_summary)
            evidence = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(evidence["inventory"]["labels"][0]["name"], "Private synthetic inventory name")
            self.assertEqual(evidence["status"], "proposed_not_executed")
            self.assertEqual([call.args[1] for call in guard.call_args_list], [
                "assert-file", "assert-directory", "guard", "protect-file", "assert-file",
            ])

    def test_wrong_board_stops_before_label_member_gets_and_before_output(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            specification, output = root / "spec.json", root / "plan.json"
            specification.write_text('{"specs": []}', encoding="utf-8")
            with patch("home_mcp_server.integrations.tasks.marker_evidence._ignored"), \
                 patch("home_mcp_server.integrations.tasks.marker_evidence._safe_operation"), \
                 patch("home_mcp_server.integrations.tasks.marker_evidence.TrelloSettings.optional_from_env", return_value=self.settings), \
                 patch("home_mcp_server.trello.urlopen", return_value=FakeResponse({"id": "otherboard01", "closed": False})) as network:
                with self.assertRaisesRegex(ValueError, "identity mismatch"):
                    capture(root, specification, output, "board12345678")
            network.assert_called_once()
            self.assertFalse(output.exists())

    def test_existing_evidence_is_not_overwritten_or_read(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "plan.json"
            output.write_text("existing private evidence", encoding="utf-8")
            with patch("home_mcp_server.trello.urlopen") as network:
                with self.assertRaisesRegex(ValueError, "existing evidence refused"):
                    capture(root, root / "nonexistent-spec.json", output, "board12345678")
            network.assert_not_called()
            self.assertEqual(output.read_text(encoding="utf-8"), "existing private evidence")


if __name__ == "__main__":
    unittest.main()

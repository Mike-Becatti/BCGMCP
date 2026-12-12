import json
import os
from pathlib import Path
import subprocess
import sys
import unittest


ROOT = Path(__file__).resolve().parents[3]


class FamilyImportBoundaryTests(unittest.TestCase):
    def test_direct_python_family_startup_fails_before_ynab_without_security_factory(self):
        environment = {key: value for key, value in os.environ.items()
                       if not key.startswith(("HOME_MCP_", "YNAB_"))}
        environment.update({"HOME_MCP_PROFILE": "family", "YNAB_PAT": "synthetic-must-not-read",
                            "HOME_MCP_YNAB_SCOPE_FILE": "must-not-read-ynab-scope.json"})
        requests = [
            {"id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"method": "notifications/initialized"},
            {"id": 2, "method": "tools/list"},
            *({"id": index + 3, "method": "tools/call", "params": {"name": name, "arguments": {}}}
              for index, name in enumerate(("ynab_list_plans", "ynab_get_month_summary", "ynab_create_transaction", "ynab_forged"))),
            {"id": 7, "method": "ping"},
        ]
        wire = "".join(json.dumps({"jsonrpc": "2.0", **request}) + "\n" for request in requests)
        completed = subprocess.run(
            [sys.executable, "-B", "-m", "tests.integrations.ynab.family_import_probe"],
            cwd=ROOT, env=environment, input=wire, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(completed.stdout, "")
        self.assertIn("HOME_MCP_SECURITY_FACTORY is required", completed.stderr)
        self.assertNotIn("synthetic-must-not-read", completed.stderr)

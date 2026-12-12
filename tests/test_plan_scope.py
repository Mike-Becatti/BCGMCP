import os
from pathlib import Path
import unittest
from unittest.mock import patch
from home_mcp_server.plan_scope import locked_plan_id, plan_summary, resolve_plan_id

SCOPE = str(Path(__file__).parent / "fixtures/ynab-scope.json")


class PlanScopeTests(unittest.TestCase):
    def test_missing_policy_denies_access(self):
        with patch.dict(os.environ, {"HOME_MCP_YNAB_SCOPE_FILE": "missing-synthetic-scope.json"}):
            with self.assertRaises(ValueError):
                locked_plan_id()

    def test_plan_summary_drops_nested_financial_data_and_rejects_other_plan(self):
        with patch.dict(os.environ, {"HOME_MCP_YNAB_SCOPE_FILE": SCOPE}):
            self.assertEqual(plan_summary({"id": "plan-1", "name": "Synthetic", "transactions": [1]}),
                             {"id": "plan-1", "name": "Synthetic"})
            with self.assertRaises(ValueError):
                plan_summary({"id": "other-plan"})

    def test_aliases_resolve_to_concrete_lock(self):
        with patch.dict(os.environ, {"HOME_MCP_YNAB_SCOPE_FILE": SCOPE}):
            for requested in (None, "last-used", "default", "plan-1"):
                self.assertEqual(resolve_plan_id(requested), "plan-1")
            with self.assertRaises(ValueError):
                resolve_plan_id("other-plan")

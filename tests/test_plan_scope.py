import os
from pathlib import Path
import unittest
from unittest.mock import patch
from home_mcp_server.plan_scope import locked_plan_id, plan_summary
from home_mcp_server.local_gateway import read_only_handler

SCOPE = str(Path(__file__).parent / "fixtures/ynab-scope.json")


class PlanScopeTests(unittest.TestCase):
    def test_missing_policy_denies_access(self):
        with patch.dict(os.environ, {"HOME_MCP_YNAB_SCOPE_FILE": "missing-synthetic-scope.json"}):
            with self.assertRaises(ValueError):
                locked_plan_id()

    def test_plan_summary_rejects_other_plan_and_removes_nested_financial_data(self):
        with patch.dict(os.environ, {"HOME_MCP_YNAB_SCOPE_FILE": SCOPE}):
            self.assertEqual(plan_summary({"id": "plan-1", "name": "Synthetic", "transactions": [1], "accounts": [2]}),
                             {"id": "plan-1", "name": "Synthetic"})
            with self.assertRaises(ValueError):
                plan_summary({"id": "other-plan"})

    def test_gateway_rejects_other_plan_and_nonallowlisted_routes_before_forwarding(self):
        class Base:
            def do_GET(self):
                self.forwarded.append(self.path)

            def _send_json(self, status, body):
                self.status = status

        with patch.dict(os.environ, {"HOME_MCP_YNAB_SCOPE_FILE": SCOPE}):
            for path in ("/ynab/plans/other-plan", "/ynab/plans/other-plan/categories",
                         "/ynab/user", "/categories", "/ynab/plans/plan-1/categories?x=1"):
                handler = read_only_handler(Base)()
                handler.forwarded = []
                handler.path = path
                handler.do_GET()
                self.assertEqual(handler.status, 403)
                self.assertEqual(handler.forwarded, [])
            handler.path = "/ynab/plans/default/categories"
            handler.do_GET()
            self.assertEqual(handler.forwarded, ["/ynab/plans/plan-1/categories"])

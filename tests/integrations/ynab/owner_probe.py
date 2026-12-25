"""Owner-only dashboard with an isolated SDK, synthetic data and no network."""
from datetime import timedelta
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from home_mcp_server.finance.contract import DASHBOARD, EXPLAIN, PREVIEW
from home_mcp_server.finance.owner_view import OwnerReads, render
from home_mcp_server.integrations.ynab import finance_owner as pilot
from home_mcp_server.integrations.ynab.client import UpstreamError
from home_mcp_server.integrations.ynab.finance_sync import load_config
from tests.integrations.ynab.test_finance_reads import (
    CANARY, NOW, PAY, SCOPE, START, account, page, schedule, transaction,
)
from tests.integrations.ynab.test_finance_sync import Response, settings


class OwnerPilotTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.path = self.folder / pilot.SETTINGS
        env = patch.dict(os.environ, dict(HOME_MCP_PROFILE="owner", HOME_MCP_FINANCE_SYNC="read-only",
                                         HOME_MCP_YNAB_SCOPE_FILE=SCOPE, HOME_MCP_SKIP_LOCAL_ENV_FILE="1",
                                         YNAB_PAT="owner-test-credential"), clear=True)
        env.start()
        self.addCleanup(env.stop)
        for target in ("socket.getaddrinfo", "socket.socket.connect"):
            guard = patch(target, side_effect=AssertionError("no external access"))
            guard.start()
            self.addCleanup(guard.stop)
        acl = patch.object(pilot, "_windows_acl")
        acl.start()
        self.addCleanup(acl.stop)
        mock = patch("home_mcp_server.integrations.ynab.finance_reads.build_opener")
        self.wire = mock.start().return_value.open
        self.addCleanup(mock.stop)
        self.now = NOW
        self.pay = [dict(PAY, id=f"deposit-{n}", date=(START - timedelta(days=n*14)).isoformat())
                    for n in range(3)]
        deposits = {r["id"]: dict(account=r["account_id"], amount=r["amount"], date=r["date"], confirmed=True)
                    for r in self.pay}
        self.raw = dict(mode=pilot.PILOT, household="10000000-0000-4000-8000-000000000001",
                        plan="plan-1", since=self.pay[-1]["date"], accounts=["checking"],
                        expense_categories=["optional"], payroll=[], payroll_payees=[], interval_minutes=15,
                        coverage={"bill": "rent"}, forecasts={"food": "groceries"},
                        template=dict(protected={"rent": 800000}, essentials={"groceries": 100000},
                                      opening_reserves={"carry:rent": 400000}),
                        period=dict(payday=START.isoformat(), next_payday="2026-05-15", max_age_minutes=60,
                                    opening_confirmed=True, prior_reconciled=True),
                        policy=dict(deposits=deposits, loans={}, business=[], reimbursements=[], review=[],
                                    matches={}, other_credits=[]))
        self.save()
        self.queue()

    def save(self):
        self.path.write_text(json.dumps(self.raw), encoding="utf-8")
        if os.name != "nt":
            self.path.chmod(0o600)

    def queue(self, *other, version=3):
        self.wire.side_effect = [Response(*r) for r in (
            settings(), page("accounts", 2, account()), page("transactions", version, *self.pay,
                transaction("private-bill", -1100000, category_id="bill"),
                transaction("private-food", -30000, category_id="food"), *other),
            page("scheduled_transactions", 2, schedule(date_next="2026-05-13")))]

    def refresh(self):
        return pilot.refresh(self.folder, clock=lambda: self.now)

    def read(self):
        return pilot.load_view(self.folder, clock=lambda: self.now)

    def test_exactly_one_refresh_and_local_reads(self):
        self.refresh()
        result = self.read()
        self.assertEqual(self.wire.call_count, 4)
        self.assertTrue(all(call.args[0].get_method() == "GET" for call in self.wire.call_args_list))
        self.assertEqual(result["scheduled"], 1)
        self.assertEqual(result[EXPLAIN]["reserve_used"], 400000)
        self.assertEqual(result[EXPLAIN]["protected_used"], 700000)
        self.assertEqual(result[DASHBOARD]["remainder"], 2100000)
        self.assertEqual(result["estimates"], {"groceries": 70000})
        html = render(result, self.raw)
        for secret in (CANARY, "private-bill", "private-food", "owner-test-credential", "deposit-0", "plan-1"):
            self.assertNotIn(secret, html + json.dumps(result))
        self.assertNotIn("$2,100.00", html)
        self.assertFalse((self.folder / "finance.sqlite3").exists())
        self.assertEqual(self.wire.call_count, 4)
        with self.assertRaises(ValueError):
            load_config(self.path)

    async def test_incomplete_history_and_unknown_credits_block_guidance(self):
        self.raw["period"]["prior_reconciled"] = False
        self.save()
        self.queue(transaction("unrelated", 50000))
        self.refresh()
        day = self.read()[DASHBOARD]
        self.assertEqual(day["reasons"], ["incomplete_input", "unresolved_expense"])
        self.assertIsNone(day["remainder"])
        self.assertEqual(self.read()["review"], [["2026-05-10", 50000]])
        reader = OwnerReads(self.read)
        result = await reader.call_tool(PREVIEW, dict(revision=1, amount=1000, currency="USD"), None)
        self.assertIsNone(result["structuredContent"]["after"])

    def test_reject_rehearsals_family_and_wrong_scope_before_transport(self):
        original = self.raw.copy()
        for change in [dict(mode="rehearsal"), dict(mode="read-only"), dict(mode="off"), dict(plan="other"),
                       dict(period=dict(original["period"], opening_confirmed=False)),
                       dict(period=dict(original["period"], max_age_minutes=True))]:
            self.raw = dict(original, **change)
            self.save()
            with self.assertRaises((ValueError, PermissionError)):
                self.refresh()
        self.raw = original
        self.save()
        for env in [dict(HOME_MCP_PROFILE="family"), dict(HOME_MCP_FINANCE_SYNC="off")]:
            with patch.dict(os.environ, env), self.assertRaises(PermissionError):
                self.refresh()
        self.wire.assert_not_called()

    def test_stale_wrong_date_and_changed_settings_fail_closed(self):
        self.refresh()
        self.now += timedelta(hours=1)
        with self.assertRaises(ValueError):
            self.read()
        self.now = NOW - timedelta(seconds=1)
        with self.assertRaises(ValueError):
            self.read()
        self.now = NOW + timedelta(days=5)
        with self.assertRaises(ValueError):
            self.refresh()
        self.now = NOW
        self.raw["template"]["protected"]["rent"] += 1
        self.save()
        with self.assertRaises(PermissionError):
            self.read()
        with self.assertRaises(ValueError):
            self.refresh()
        self.assertEqual(self.wire.call_count, 4)

    def test_failed_refresh_invalidates_published_result_and_rejects_rollback(self):
        self.refresh()
        self.wire.side_effect = [Response(401, b"")]
        with self.assertRaises(UpstreamError):
            self.refresh()
        with self.assertRaises(PermissionError):
            self.read()
        self.queue(version=2)
        with self.assertRaises(ValueError):
            self.refresh()
        self.queue(version=4)
        self.refresh()
        self.assertEqual(self.read()["revision"], 4)

    def test_missing_paycheck_or_modified_deposit_never_substituted(self):
        self.pay[0]["amount"] += 1
        self.queue()
        with self.assertRaises(ValueError):
            self.refresh()
        with self.assertRaises(PermissionError):
            self.read()

    def test_review_marker_preserves_debit_without_double_counting(self):
        self.raw["policy"]["review"] = ["unknown"]
        self.save()
        self.queue(transaction("secret-charge", -37000, category_id="unknown"))
        self.refresh()
        view = self.read()
        self.assertEqual(view["review"], [["2026-05-10", -37000]])
        self.assertEqual(view[EXPLAIN]["posted_total"], 1167000)
        self.assertIsNone(view[DASHBOARD]["remainder"])
        self.assertNotIn("secret-charge", json.dumps(view))

    def test_revoke_or_mix_revisions_after_refresh(self):
        self.refresh()
        view = self.read()
        view[EXPLAIN]["revision"] += 1
        pilot._publish(self.folder, view)
        with self.assertRaises(PermissionError):
            self.read()
        self.raw = {"mode": "off"}
        self.save()
        with self.assertRaises(PermissionError):
            self.read()
        self.assertEqual(self.wire.call_count, 4)

    def test_no_estimated_opening_in_unconfirmed_period(self):
        self.raw["period"]["opening_confirmed"] = False
        self.raw["template"]["opening_reserves"] = {}
        self.save()
        self.refresh()
        self.assertIsNone(self.read()[DASHBOARD]["remainder"])
        self.assertEqual(self.read()[EXPLAIN]["reserve_used"], 0)
        self.assertIn("Opening balances", render(self.read(), self.raw))

    async def test_offline_owner_tools_enforce_revision_profile_and_no_workflows(self):
        self.refresh()
        reader = OwnerReads(self.read)

        async def call(name, **args):
            return await reader.call_tool(name, args, None)

        with patch.dict(os.environ, HOME_MCP_FINANCE_SYNC="off", YNAB_PAT=""):
            self.assertEqual({v["name"] for v in await reader.list_tools(None)},
                             {DASHBOARD, EXPLAIN, PREVIEW})
            self.assertEqual((await call(DASHBOARD))["structuredContent"], self.read()[DASHBOARD])
            self.assertEqual((await call(EXPLAIN, revision=1))["structuredContent"], self.read()[EXPLAIN])
            self.assertEqual((await call(PREVIEW, revision=1, amount=25000, currency="USD"))["structuredContent"]["after"],
                             2075000)
            self.assertTrue((await call(EXPLAIN, revision=2))["isError"])
            self.assertTrue((await call("finance_confirm_change"))["isError"])
            self.assertTrue((await call(DASHBOARD, household="other"))["isError"])
        with patch.dict(os.environ, HOME_MCP_PROFILE="family"):
            self.assertTrue((await call(DASHBOARD))["isError"])
            self.assertEqual(await reader.list_tools(None), [])
        self.assertEqual(self.wire.call_count, 4)

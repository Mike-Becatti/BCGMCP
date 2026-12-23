"""Synthetic YNAB wire responses only. Never read local secrets or talk to a server."""
from dataclasses import replace
from datetime import date, datetime, timezone
import json
import os
from pathlib import Path
import tempfile
import traceback
import unittest
from unittest.mock import Mock, patch

from home_mcp_server.finance.ledger import Ledger
from home_mcp_server.integrations.ynab.client import Settings, UpstreamError, YnabReadClient
from home_mcp_server.integrations.ynab.finance_import import FinanceImporter, ImportRules
from home_mcp_server.integrations.ynab.finance_reads import YnabFinanceClient
from tests.integrations.finance.test_calculation import baseline


SCOPE = str(Path(__file__).resolve().parents[2] / "fixtures/ynab-scope.json")
SETTINGS = Settings("synthetic-ynab-only", "http://127.0.0.1/v1", synthetic=True)
START = date(2026, 5, 1)
NOW = datetime(2026, 5, 10, 16, tzinfo=timezone.utc)
CANARY = "private-synthetic-canary"


def page(resource, knowledge, *rows):
    return 200, json.dumps({"data": {resource: rows, "server_knowledge": knowledge}}).encode()


def account(key="checking", **changes):
    row = dict(id=key, balance=-9007199254740993, closed=False, on_budget=True, deleted=False,
               name=CANARY, note=CANARY)
    return {**row, **changes}


def transaction(key="purchase", amount=-80000, **changes):
    row = dict(id=key, account_id="checking", category_id="optional", date="2026-05-10",
               amount=amount, approved=True, cleared="cleared", subtransactions=[],
               deleted=False, memo=CANARY, payee_name=CANARY)
    return {**row, **changes}


def schedule(**changes):
    row = dict(id="scheduled", account_id="checking", date_first="2026-05-01", date_next="2026-06-01",
               amount=-30000, deleted=False, frequency="monthly", subtransactions=[], memo=CANARY)
    return {**row, **changes}


def split(key, amount, **changes):
    row = dict(id=key, transaction_id="purchase", category_id="optional", amount=amount, deleted=False)
    return {**row, **changes}


PAY = transaction("pay", 3000000, date=START.isoformat(), category_id=None)


class FixtureCase(unittest.TestCase):
    def setUp(self):
        environment = patch.dict(os.environ, {"HOME_MCP_PROFILE": "owner",
                                              "HOME_MCP_YNAB_SCOPE_FILE": SCOPE}, clear=True)
        environment.start()
        self.addCleanup(environment.stop)
        for target in ("socket.create_connection", "socket.getaddrinfo",
                       "home_mcp_server.integrations.ynab.client.configured_pat"):
            guard = patch(target, side_effect=AssertionError("Unexpected external access"))
            mock = guard.start()
            self.addCleanup(guard.stop)
            self.addCleanup(mock.assert_not_called)
        self.wire = Mock()
        self.client = YnabFinanceClient("plan-1", SETTINGS, self.wire)


class FinanceReadTests(FixtureCase):
    def test_fixed_routes_headers_signed_values_and_private_projection(self):
        self.wire.side_effect = [
            page("accounts", 10, account()),
            page("transactions", 11, transaction(amount=-1), transaction("credit", 9007199254740993)),
            page("scheduled_transactions", 12, schedule()),
        ]
        accounts = self.client.accounts()
        tx = self.client.transactions(START)
        schedules = self.client.scheduled_transactions()
        self.assertEqual(accounts.rows[0].balance, -9007199254740993)
        self.assertEqual([t.amount for t in tx.rows], [9007199254740993, -1])
        self.assertEqual(schedules.rows[0].amount, -30000)
        self.assertEqual(schedules.rows[0].next_due, date(2026, 6, 1))
        for projection in (accounts, tx, schedules):
            self.assertNotIn(CANARY, repr(projection.rows))
            for row in projection.rows:
                self.assertFalse(any(hasattr(row, k) for k in ("name", "payee_name", "memo", "note")))
        self.assertEqual(self.wire.call_count, 3)
        routes = ("accounts", "transactions?since_date=2026-05-01", "scheduled_transactions")
        for call, path in zip(self.wire.call_args_list, routes):
            request, timeout = call.args
            self.assertEqual(request.full_url, SETTINGS.upstream_url + "/plans/plan-1/" + path)
            self.assertEqual(request.get_method(), "GET")
            self.assertIsNone(request.data)
            self.assertEqual(request.get_header("Authorization"), "Bearer synthetic-ynab-only")
            self.assertEqual(request.get_header("Accept"), "application/json")
            self.assertEqual(timeout, 30)

    def test_no_production_settings_arbitrary_paths_or_cross_plan(self):
        for plan in ("other", "default", "last-used", "../user"):
            with self.assertRaises(PermissionError):
                YnabFinanceClient(plan, SETTINGS, self.wire)
        for settings in (Settings(CANARY), replace(SETTINGS, pat=CANARY),
                         replace(SETTINGS, upstream_url="https://api.ynab.com/v1")):
            with self.assertRaises(ValueError):
                YnabFinanceClient("plan-1", settings, self.wire)
        for route in ("plans", "accounts?x=1", "transactions", "../user"):
            with self.assertRaises(ValueError):
                self.client._read(route, None, None)
        with self.assertRaises(ValueError):
            self.client.transactions("2026-05-01")
        with patch("home_mcp_server.integrations.ynab.finance_reads.locked_plan_id", return_value="changed"):
            with self.assertRaises(PermissionError):
                self.client.accounts()
        self.wire.assert_not_called()

    def test_family_denied_before_plan_access_and_on_existing_reader(self):
        with patch.dict(os.environ, {"HOME_MCP_PROFILE": "family"}), \
                patch("home_mcp_server.integrations.ynab.finance_reads.locked_plan_id") as lock:
            with self.assertRaises(PermissionError):
                YnabFinanceClient("plan-1", SETTINGS, self.wire)
            with self.assertRaises(PermissionError):
                self.client.accounts()
            lock.assert_not_called()
        self.wire.assert_not_called()

    def test_scope_change_during_read_discards_response(self):
        self.wire.return_value = page("accounts", 1, account())
        with patch("home_mcp_server.integrations.ynab.finance_reads.locked_plan_id",
                   side_effect=["plan-1", "other"]):
            with self.assertRaises(PermissionError):
                self.client.accounts()
        self.wire.assert_called_once()

    def test_original_owner_client_still_rejects_finance_routes(self):
        original = YnabReadClient(SETTINGS)
        with patch.object(original._opener, "open") as transport:
            for route in ("accounts", "transactions", "scheduled_transactions"):
                with self.assertRaises(ValueError):
                    original._get("/plans/plan-1/" + route)
            transport.assert_not_called()

    def test_independent_cursors_and_schedule_deletion(self):
        self.wire.side_effect = [
            page("accounts", 0, account()), page("scheduled_transactions", 43, schedule()),
            page("accounts", 44, account(balance=0)), page("scheduled_transactions", 45, schedule(deleted=True)),
        ]
        accounts, schedules = self.client.accounts(), self.client.scheduled_transactions()
        self.assertEqual(self.client.accounts(accounts).rows[0].balance, 0)
        self.assertEqual(self.client.scheduled_transactions(schedules).rows, ())
        self.assertEqual(self.wire.call_args_list[2].args[0].full_url.split("?")[1], "last_knowledge_of_server=0")
        self.assertTrue(self.wire.call_args_list[3].args[0].full_url.endswith("last_knowledge_of_server=43"))
        for prior in (schedules, replace(accounts, plan="other"), replace(accounts, knowledge=True)):
            with self.assertRaises(ValueError):
                self.client.accounts(prior)
        self.assertEqual(self.wire.call_count, 4)

    def test_reject_conflicting_version_window_and_duplicate_ids(self):
        self.wire.return_value = page("transactions", 8, transaction())
        old = self.client.transactions(START)
        with self.assertRaises(ValueError):
            self.client.transactions(date(2026, 5, 2), old)
        for result in (page("transactions", 7), page("transactions", 8, transaction(amount=-1)),
                       page("transactions", 9, transaction(), transaction()),
                       page("transactions", 9, transaction(date="2026-04-30"))):
            self.wire.return_value = result
            with self.assertRaises(UpstreamError):
                self.client.transactions(START, old)
        self.assertEqual(old.rows[0].amount, -80000)

    def test_untrusted_payloads_do_not_escape_or_retry(self):
        for result in (
            TimeoutError(CANARY), (429, CANARY.encode()), (302, CANARY.encode()),
            (200, b'{"data":{"server_knowledge":0,"accounts":[],"accounts":[]}}'),
            (200, b'{"data":{"plan_id":"other","server_knowledge":0,"accounts":[]}}'),
            (200, b'{"data":{"server_knowledge":0,"accounts":[],"bad":NaN}}'),
            (200, b'{"data":{"server_knowledge":0,"accounts":[],"bad":1e999}}'),
            (200, CANARY.encode()), (200, b'[]'), (200, b'{"data":{}}'),
            page("accounts", True), page("accounts", 1, account(plan_id="other")),
            page("accounts", 1, account(balance=1.0)), page("accounts", 1, account(balance=False)),
            page("accounts", 1, account(deleted="false")), page("accounts", 1, account(balance=2**63)),
        ):
            self.wire.reset_mock()
            self.wire.side_effect = [result]
            with self.assertRaises(UpstreamError) as caught:
                self.client.accounts()
            self.assertNotIn(CANARY, "".join(traceback.format_exception(caught.exception)))
            self.wire.assert_called_once()

    def test_reject_malformed_transaction_or_schedule(self):
        for row in (
            transaction(amount=True), transaction(amount=-1.25), transaction(date="2026-02-30"),
            transaction(subtransactions=[split("a", -80000, transaction_id="wrong")]),
            transaction(subtransactions=[split("a", -80000, plan_id="wrong")]),
            transaction(subtransactions=[split("a", -70000)]),
            transaction(subtransactions=[split("a", -40000), split("a", -40000)]),
        ):
            self.wire.return_value = page("transactions", 1, row)
            with self.assertRaises(UpstreamError):
                self.client.transactions(START)
        for row in (schedule(frequency="unknown"), schedule(date_next="2026-04-01"), schedule(amount="1")):
            self.wire.return_value = page("scheduled_transactions", 1, row)
            with self.assertRaises(UpstreamError):
                self.client.scheduled_transactions()


class ImportTests(FixtureCase):
    def setUp(self):
        super().setUp()
        self.rules = ImportRules("sample", "plan-1", START, frozenset({"checking", "card"}),
                                 frozenset({"optional"}), frozenset({"pay"}))
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "finance.sqlite3"
        self.ledger = Ledger(self.path, household="sample", source=self.rules.source, plan="plan-1")
        self.importer = FinanceImporter(self.client, self.ledger, self.rules)

    def initial(self, *items):
        self.wire.side_effect = [
            page("accounts", 10, account(), account("card"), account("business")),
            page("transactions", 11, PAY, *items), page("scheduled_transactions", 12, schedule()),
        ]
        self.importer.refresh(now=NOW)
        self.ledger.open_period(baseline(), "pay", actor="fixture", revision=1, now=NOW)

    def snapshot(self):
        return self.ledger.snapshot(START, NOW.date())

    def refresh(self, version, *changed):
        self.wire.side_effect = [page("accounts", 10), page("transactions", version, *changed),
                                 page("scheduled_transactions", 12)]
        self.importer.refresh(now=NOW)

    def test_update_delete_no_change_and_restart(self):
        self.initial(transaction(), transaction("business-item", -40000, account_id="business"),
                     transaction("payment", -30000, transfer_account_id="card"),
                     transaction("settled", 30000, account_id="card", transfer_account_id="checking"))
        self.assertEqual(self.snapshot().result.remainder, 520000)
        self.refresh(13, transaction(amount=-45000))
        self.assertEqual(self.snapshot().result.remainder, 555000)
        url = self.wire.call_args_list[4].args[0].full_url
        self.assertTrue(url.endswith("transactions?since_date=2026-05-01&last_knowledge_of_server=11"))
        self.refresh(14, transaction(deleted=True))
        deleted = self.snapshot()
        self.assertEqual(deleted.result.remainder, 600000)
        self.refresh(14)
        self.assertEqual(self.snapshot(), deleted)
        self.assertNotIn(CANARY.encode(), self.path.read_bytes())
        self.importer = FinanceImporter(self.client, self.ledger, self.rules)
        self.wire.side_effect = [page("accounts", 15, account(), account("card")),
                                 page("transactions", 15, PAY), page("scheduled_transactions", 15)]
        self.importer.refresh(now=NOW)
        self.assertNotIn("last_knowledge", self.wire.call_args_list[-2].args[0].full_url)
        self.assertEqual(self.snapshot().result.remainder, 600000)

    def test_split_edit_and_deleted_children(self):
        self.initial(transaction(subtransactions=[split("a", -60000), split("b", -20000)]))
        self.assertEqual(len(self.snapshot().period.expenses), 2)
        self.refresh(13, transaction(amount=-60000, subtransactions=[
            split("a", -60000), split("b", -20000, deleted=True)]))
        self.assertEqual(self.snapshot().result.remainder, 540000)
        self.refresh(14, transaction(amount=-35000))
        self.assertEqual(self.snapshot().result.remainder, 565000)
        self.assertEqual(len(self.snapshot().period.expenses), 1)

    def test_uncertain_credits_debits_and_transfers_require_review(self):
        self.initial()
        for version, row in enumerate((transaction(amount=90000), transaction(category_id="unknown"),
                                       transaction(approved=False), transaction(transfer_account_id="business")), 13):
            self.refresh(version, row)
            self.assertIsNone(self.snapshot().result.remainder)
            self.assertEqual(self.snapshot().result.reasons, ("unresolved_expense",))
        self.refresh(17, transaction(deleted=True), dict(PAY, deleted=True))
        self.assertEqual(self.snapshot().result.reasons, ("missing_payroll",))

    def test_scope_and_window_pinned_before_transport(self):
        for rules in (replace(self.rules, plan="different"), replace(self.rules, household="elsewhere"),
                      replace(self.rules, since=NOW.date()), replace(self.rules, accounts=frozenset({"business"}))):
            with self.assertRaises(PermissionError):
                FinanceImporter(self.client, self.ledger, rules)
        self.wire.assert_not_called()

    def test_selected_account_deleted_blocks_publication(self):
        self.initial(transaction())
        before = self.snapshot()
        self.wire.side_effect = [page("accounts", 13, account("card", deleted=True)),
                                 page("transactions", 14, transaction(deleted=True)),
                                 page("scheduled_transactions", 15)]
        with self.assertRaises(UpstreamError):
            self.importer.refresh(now=NOW)
        after = self.snapshot()
        self.assertEqual(after.checkpoint, before.checkpoint)
        self.assertEqual(after.result.breakdown, before.result.breakdown)
        self.assertEqual(after.result.reasons, ("stale_input",))

    def test_partial_failure_keeps_checkpoint_and_requires_full_refresh(self):
        self.initial(transaction())
        old = self.snapshot()
        self.wire.side_effect = [page("accounts", 13), page("transactions", 14, transaction(deleted=True)),
                                 TimeoutError(CANARY)]
        with self.assertRaises(UpstreamError) as captured:
            self.importer.refresh(now=NOW)
        self.assertNotIn(CANARY, str(captured.exception))
        stale = self.snapshot()
        self.assertEqual(stale.checkpoint, old.checkpoint)
        self.assertEqual(stale.result.breakdown, old.result.breakdown)
        self.assertEqual(stale.result.reasons, ("stale_input",))
        self.wire.side_effect = [page("accounts", 15, account(), account("card")),
                                 page("transactions", 15, PAY), page("scheduled_transactions", 15)]
        self.importer.refresh(now=NOW)
        self.assertTrue(all("last_knowledge" not in c.args[0].full_url for c in self.wire.call_args_list[-3:]))
        self.assertEqual(self.snapshot().result.remainder, 600000)

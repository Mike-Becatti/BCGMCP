"""Exercise the live code path with a fake HTTPS opener. No user settings or network."""
from contextlib import closing, redirect_stdout
from datetime import timedelta
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from uuid import uuid4

from home_mcp_server.integrations.ynab.client import API_URL, NoRedirects
from home_mcp_server.integrations.ynab.finance_import import FinanceImporter, ImportRules
from home_mcp_server.integrations.ynab.finance_reads import LiveFinanceClient
from home_mcp_server.integrations.ynab.finance_sync import SyncWorker, load_config, main
from tests.integrations.finance.test_calculation import baseline
from tests.integrations.ynab.test_finance_reads import (
    account, CANARY, NOW, page, PAY, schedule, SCOPE, split, START, transaction,
)


def settings(currency="USD"):
    return 200, json.dumps({"data": {"settings": {"currency_format": {
        "iso_code": currency, "decimal_digits": 2}}}}).encode()


class Response(BytesIO):
    def __init__(self, status, data):
        super().__init__(data)
        self.status = status


class SyncTests(unittest.TestCase):
    def setUp(self):
        # Other fixtures clear TEMP during discovery, caching the working directory on Windows.
        directory = TemporaryDirectory(dir=os.environ.get("TEMP") if os.name == "nt" else None)
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = self.root / "private.json"
        self.raw = dict(mode="read-only", household=str(uuid4()), plan="plan-1", accounts=["checking"],
                        expense_categories=["optional"], payroll=["pay"], payroll_payees=["employer"],
                        coverage={"rent": "bills"}, forecasts={"food": "groceries"}, since="2026-05-01",
                        interval_minutes=15)
        self.write()
        env = patch.dict(os.environ, {"HOME_MCP_PROFILE": "owner", "HOME_MCP_FINANCE_SYNC": "read-only",
                                      "HOME_MCP_YNAB_SCOPE_FILE": SCOPE, "HOME_MCP_SKIP_LOCAL_ENV_FILE": "1",
                                      "YNAB_PAT": "mock-private-owner-credential"}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        for target in ("socket.getaddrinfo", "socket.create_connection", "socket.socket.connect"):
            guard = patch(target, side_effect=AssertionError("No network allowed"))
            tripwire = guard.start()
            self.addCleanup(guard.stop)
            self.addCleanup(tripwire.assert_not_called)
        opener = patch("home_mcp_server.integrations.ynab.finance_reads.build_opener")
        self.build = opener.start()
        self.addCleanup(opener.stop)
        self.open = self.build.return_value.open
        self.now = NOW
        self.config = load_config(self.path)

    def write(self, **changes):
        self.path.write_text(json.dumps({**self.raw, **changes}), encoding="utf-8")

    def worker(self):
        return SyncWorker(self.path, self.root, self.config, clock=lambda: self.now)

    def full(self, *items, version=10):
        self.open.side_effect = [Response(*result) for result in (
            settings(), page("accounts", version, account(), account("business")),
            page("transactions", version, PAY, *items), page("scheduled_transactions", version, schedule()))]

    def delta(self, *items, version=10):
        self.open.side_effect = [Response(*result) for result in (
            settings(), page("accounts", version), page("transactions", version, *items),
            page("scheduled_transactions", version))]

    def begin(self, *items):
        self.full(*items)
        worker = self.worker()
        self.assertEqual(worker.tick().status, "synced")
        worker.ledger.open_period(baseline(), "pay", actor="synthetic", revision=1, now=self.now)
        return worker

    def test_switch_and_profile_checked_before_credential_or_transport(self):
        with patch("home_mcp_server.integrations.ynab.client.configured_pat") as token:
            for override in (dict(HOME_MCP_PROFILE="family"), dict(HOME_MCP_FINANCE_SYNC="off"),
                             dict(HOME_MCP_YNAB_SYNTHETIC="1"), dict(HOME_MCP_YNAB_TEST_URL="https://bad.invalid")):
                with patch.dict(os.environ, override), self.assertRaises(PermissionError):
                    LiveFinanceClient("plan-1")
            for plan in ("other", "default", "last-used", "../plan-1"):
                with self.assertRaises(PermissionError):
                    LiveFinanceClient(plan)
            token.assert_not_called()
        self.build.assert_not_called()

    def test_check_and_off_never_use_credentials_create_files_or_expose_values(self):
        for mode, expected in (("read-only", "configuration_valid"), ("off", "disabled")):
            if mode == "off":
                self.path.write_text('{"mode":"off"}', encoding="utf-8")
            output = StringIO()
            with patch("sys.argv", ["sync", "check", "--config", str(self.path)]), redirect_stdout(output), \
                    patch("home_mcp_server.integrations.ynab.client.configured_pat") as token:
                self.assertEqual(main(), 0)
                token.assert_not_called()
                self.assertEqual(output.getvalue().strip(), expected)
        self.assertEqual(list(self.root.iterdir()), [self.path])

    def test_config_closed_immutable_unique_and_bounded(self):
        for changes in (dict(unknown=True), dict(plan="different"), dict(accounts=[]),
                        dict(interval_minutes=1), dict(interval_minutes=True), dict(household="bad"),
                        dict(coverage={"food": "bills"}), dict(forecasts={"optional": "food"}),
                        dict(accounts=["x", "x"]), dict(payroll=[], payroll_payees=[]), dict(since="2026-02-30")):
            self.write(**changes)
            with self.assertRaises(ValueError):
                load_config(self.path)
        self.path.write_text('{"mode":"off","mode":"off"}', encoding="utf-8")
        with self.assertRaises(ValueError):
            load_config(self.path)
        self.open.assert_not_called()

    def test_fixed_gets_projection_currency_and_scope(self):
        worker = self.begin(transaction(), transaction("other", account_id="business"))
        self.assertEqual(worker.ledger.snapshot(START, NOW.date()).result.remainder, 520000)
        self.assertTrue(worker.ledger.scope[1].startswith("ynab-live:"))
        self.assertTrue(any(isinstance(h, NoRedirects) for h in self.build.call_args.args))
        self.assertEqual(self.open.call_count, 4)
        for call, suffix in zip(self.open.call_args_list, ("settings", "accounts",
                                                           "transactions?since_date=2026-05-01", "scheduled_transactions")):
            req = call.args[0]
            self.assertEqual(req.full_url, API_URL + "/plans/plan-1/" + suffix)
            self.assertEqual(req.get_method(), "GET")
            self.assertIsNone(req.data)
            self.assertEqual(req.get_header("Authorization"), "Bearer mock-private-owner-credential")
        for file in self.root.glob("*.sqlite3"):
            self.assertNotIn(CANARY.encode(), file.read_bytes())
            self.assertNotIn(b"mock-private-owner-credential", file.read_bytes())
        client = LiveFinanceClient("plan-1")
        for name in ("plans", "accounts/other", "../settings", "settings?other=1"):
            with self.assertRaises(ValueError):
                client._get(name, {})
        with self.assertRaises(PermissionError):
            FinanceImporter(client, worker.ledger, ImportRules("home", "plan-1", START, frozenset({"a"}),
                                                              frozenset(), frozenset()))
        self.assertEqual(self.open.call_count, 4)

    def test_approved_payee_split_coverage_forecast_and_unknown(self):
        items = [transaction("rent1", -100000, category_id="rent"),
                 transaction("purchase", -100000, subtransactions=[
                     split("a", -80000, category_id="food"), split("b", -20000)])]
        worker = self.worker()
        self.open.side_effect = [Response(*r) for r in (
            settings(), page("accounts", 1, account()),
            page("transactions", 2, dict(PAY, id="new-pay", payee_id="employer"), *items),
            page("scheduled_transactions", 3))]
        self.assertEqual(worker.tick().status, "synced")
        worker.ledger.open_period(baseline(), "new-pay", actor="test", revision=1, now=NOW)
        result = worker.ledger.snapshot(START, NOW.date()).result
        self.assertEqual(result.remainder, 580000)
        self.assertEqual(result.breakdown.remaining_essentials, 520000)
        self.assertNotIn(b"employer", worker.ledger.path.read_bytes())
        self.now += timedelta(minutes=15)
        self.delta(transaction("unknown", category_id="not-mapped"), version=4)
        self.assertEqual(worker.tick().status, "synced")
        self.assertIsNone(worker.ledger.snapshot(START, NOW.date()).result.remainder)

    def test_unchanged_success_updates_freshness_without_losing_review(self):
        worker = self.begin()
        review = worker.ledger.prepare_pending(START, NOW.date(), 10000, "Supplies", actor="a", revision=2, now=NOW)
        self.now += timedelta(minutes=15)
        self.delta()
        self.assertEqual(worker.tick().status, "synced")
        snapshot = worker.ledger.snapshot(START, NOW.date())
        self.assertEqual(snapshot.last_success, self.now.isoformat(timespec="microseconds"))
        self.assertEqual(snapshot.revision, review.revision)
        self.assertTrue(self.open.call_args_list[-2].args[0].full_url.endswith("last_knowledge_of_server=10"))
        self.now += timedelta(minutes=45)
        self.full()
        self.assertEqual(worker.tick().status, "synced")
        self.assertNotIn("last_knowledge", self.open.call_args_list[-2].args[0].full_url)

    def test_durable_schedule_restart_and_no_overlap(self):
        worker = self.begin()
        second = self.worker()
        self.assertEqual(second.tick().status, "waiting")
        self.now += timedelta(minutes=15)
        with closing(sqlite3.connect(worker.db_path)) as db:
            db.execute("BEGIN IMMEDIATE")
            self.assertEqual(second.tick().status, "busy")
        self.assertEqual(self.open.call_count, 4)
        self.full(transaction(), version=12)
        self.assertEqual(second.tick().status, "synced")
        self.assertNotIn("last_knowledge", self.open.call_args_list[-2].args[0].full_url)
        self.assertEqual(worker.tick().status, "waiting")
        self.now += timedelta(minutes=15)
        self.full(transaction(), version=12)
        worker.tick()
        self.assertNotIn("last_knowledge", self.open.call_args_list[-2].args[0].full_url)

    def test_failed_sync_preserves_data_and_forces_full_rebuild(self):
        worker = self.begin(transaction())
        for invalid in (settings("CAD"), (302, CANARY.encode()), (500, b"{}")):
            self.now += timedelta(hours=2)
            self.open.side_effect = [Response(*invalid)]
            self.assertEqual(worker.tick().status, "refresh_failed")
            snapshot = worker.ledger.snapshot(START, NOW.date())
            self.assertEqual(snapshot.checkpoint, 10)
            self.assertIsNone(snapshot.result.remainder)
            self.assertEqual(snapshot.result.breakdown.uncovered_posted, 80000)
        self.now += timedelta(hours=2)
        self.full(version=11)
        self.assertEqual(worker.tick().status, "synced")
        self.assertEqual(worker.ledger.snapshot(START, NOW.date()).result.remainder, 600000)

    def test_rate_limit_and_authentication_stop_across_restart(self):
        worker = self.worker()
        self.open.side_effect = [HTTPError("https://example.invalid", 429, CANARY, {}, BytesIO(b"bad"))]
        self.assertEqual(worker.tick().wait_seconds, 3600)
        self.now += timedelta(minutes=59)
        self.assertEqual(self.worker().tick().status, "waiting")
        self.now += timedelta(minutes=1)
        self.open.side_effect = [Response(401, CANARY.encode())]
        self.assertEqual(worker.tick().status, "authorization_required")
        self.now += timedelta(days=2)
        self.assertEqual(self.worker().tick().status, "authorization_required")
        self.assertEqual(self.open.call_count, 2)
        self.full()
        self.assertEqual(self.worker().tick(resume=True).status, "synced")

    def test_mid_refresh_disable_discards_results(self):
        worker = self.begin()
        self.now += timedelta(minutes=15)
        pages = [settings(), page("accounts", 11), page("transactions", 11, transaction()),
                 page("scheduled_transactions", 11)]
        def fetch(*args, **kwargs):
            if len(pages) == 3:
                self.path.write_text('{"mode":"off"}', encoding="utf-8")
            return Response(*pages.pop(0))
        self.open.side_effect = fetch
        with self.assertRaises(PermissionError):
            worker.tick()
        self.assertEqual(len(pages), 2)
        snapshot = worker.ledger.snapshot(START, NOW.date())
        self.assertEqual(snapshot.checkpoint, 10)
        self.assertIsNone(snapshot.result.remainder)

    def test_worker_wakes_on_schedule_and_stops(self):
        worker = self.worker()
        self.full()
        output = []
        stop = Mock()
        stop.is_set.return_value = False
        def wait(seconds):
            if len(output) == 2:
                return True
            self.now += timedelta(seconds=seconds)
            self.delta(transaction(), version=12)
            return False
        stop.wait.side_effect = wait
        self.assertEqual(worker.run(stop, report=output.append), 0)
        self.assertEqual(output, ["synced", "synced"])
        self.assertEqual(self.open.call_count, 8)
        self.assertEqual(worker.ledger.revision, 2)

    def test_private_selection_minimizes_output_and_does_not_publish(self):
        category = dict(id="food", name="Food", internal=False, deleted=False, hidden=False,
                        category_group_id="group", balance=500000, note=CANARY)
        group = dict(id="group", name="House", internal=False, hidden=False, deleted=False,
                     categories=[category, dict(category, id="old", name=CANARY, hidden=True)])
        wire = [settings(), page("accounts", 2, account(name="Main"), account("archived", closed=True)),
                page("category_groups", 2, group)]
        args = ["sync", "selection", "--config", str(self.path), "--directory", str(self.root)]
        for chosen in ([], ["checking"]):
            self.path.write_text(json.dumps(dict(mode="selection", plan="plan-1", since=START.isoformat(),
                                                 accounts=chosen)), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(self.path)
            if chosen:
                wire.append(page("transactions", 3, dict(PAY, payee_id="employer"), transaction(),
                                 dict(PAY, id="other", account_id="excluded"),
                                 dict(PAY, id="internal", transfer_account_id="checking")))
            self.open.reset_mock()
            self.open.side_effect = [Response(*r) for r in wire]
            output = StringIO()
            with patch("sys.argv", args), redirect_stdout(output):
                self.assertEqual(main(), 0)
                self.assertEqual(main(), 1)  # No overwrite or repeated lookup.
            self.assertEqual(output.getvalue().splitlines(), ["selection_saved", "sync_unavailable"])
            self.assertEqual(self.open.call_count, len(wire))
            self.assertTrue(self.open.call_args_list[2].args[0].full_url.endswith("/categories"))
            target = self.root / "finance-selection.json"
            self.assertEqual(json.loads(target.read_text(encoding="utf-8")), {
                "accounts": {"checking": "Main"}, "categories": {"food": {"group": "House", "name": "Food"}},
                "possible_deposits": [dict(account="checking", transaction="pay", payee="employer",
                                           date=START.isoformat())] if chosen else []})
            target.unlink()
        self.assertFalse(list(self.root.glob("*.sqlite3")))

    def test_selection_rejects_wrong_scope_and_closed_account(self):
        self.path.write_text(json.dumps(dict(mode="selection", plan="plan-1", since=START.isoformat(),
                                             accounts=["checking"])), encoding="utf-8")
        for invalid in (account(plan_id="different"), account(closed=True)):
            self.open.side_effect = [Response(*r) for r in (settings(), page("accounts", 1, invalid))]
            output = StringIO()
            with patch("sys.argv", ["sync", "selection", "--config", str(self.path), "--directory", str(self.root)]), \
                    redirect_stdout(output):
                self.assertEqual(main(), 1)
            self.assertEqual(output.getvalue().strip(), "sync_unavailable")
            self.assertFalse((self.root / "finance-selection.json").exists())

    def test_edit_delete_stale_and_timeout_recovery(self):
        worker = self.begin(transaction())
        for version, row, expected in [(11, transaction(amount=-100000), 500000),
                                       (12, dict(id="purchase", deleted=True), 600000)]:
            self.now += timedelta(minutes=15)
            self.delta(row, version=version)
            self.assertEqual(worker.tick().status, "synced")
            self.assertEqual(worker.ledger.snapshot(START, NOW.date()).result.remainder, expected)
        worker.ledger.mark_stale(now=self.now)
        self.now += timedelta(minutes=15)
        self.full(version=12)
        self.assertEqual(worker.tick().status, "synced")
        self.assertNotIn("last_knowledge", self.open.call_args_list[-2].args[0].full_url)
        self.now += timedelta(minutes=15)
        self.open.side_effect = TimeoutError(CANARY)
        self.assertEqual(worker.tick().status, "refresh_failed")
        self.assertTrue(worker.ledger.needs_full_refresh)
        self.assertIsNone(worker.ledger.snapshot(START, NOW.date()).result.remainder)

    def test_cli_once_restart_scope_binding_and_private_directory(self):
        args = ["sync", "once", "--config", str(self.path), "--directory", str(self.root)]
        output = StringIO()
        self.full()
        with patch("sys.argv", args), redirect_stdout(output):
            self.assertEqual(main(), 0)
            self.assertEqual(main(), 1)
            self.write(accounts=["business"])
            self.assertEqual(main(), 1)
        self.assertEqual(output.getvalue().splitlines(), ["synced", "waiting", "sync_unavailable"])
        self.assertEqual(self.open.call_count, 4)
        self.write()
        with self.assertRaises(ValueError):
            SyncWorker(self.path, Path(__file__).resolve().parent, self.config)
        self.assertEqual(self.open.call_count, 4)

    def test_offline_scope_digest_matches_ledger_and_missing_switch_is_off(self):
        output = StringIO()
        with patch("sys.argv", ["sync", "check", "--config", str(self.path), "--show-scope-digest"]), \
                redirect_stdout(output), patch("home_mcp_server.integrations.ynab.client.configured_pat") as token:
            self.assertEqual(main(), 0)
            self.path.unlink()
            self.assertEqual(main(), 0)
            token.assert_not_called()
        self.assertEqual(output.getvalue().splitlines(), [self.config.binding, "disabled"])
        self.assertFalse(list(self.root.iterdir()))

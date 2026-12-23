"""Synthetic local ledger acceptance checks. No accounts, network, PWA or MCP client."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from datetime import date, datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from unittest.mock import patch

from home_mcp_server.finance.ledger import Ledger
from home_mcp_server.finance.reconcile import Batch, Entry
from home_mcp_server.finance.storage import MIGRATIONS
from home_mcp_server.integrations.finance.calculation import Expense, Line, preview_purchase
from .test_calculation import USD, balances, baseline


SCOPE = dict(household="sample-home", source="fixture", plan="synthetic")
NOW = datetime(2026, 5, 10, 16, tzinfo=timezone.utc)
FIRST, TODAY, NEXT = date(2026, 5, 1), date(2026, 5, 10), date(2026, 5, 15)
PAY = Entry("pay-1", FIRST, "payroll", 3000 * USD)
NEXT_PAY = Entry("pay-2", NEXT, "payroll", 3000 * USD)
REPAIR = Entry("repair", TODAY, "expense", -1200 * USD, coverage=(Line("vehicle", 850 * USD),))
GOALS = (Line("rainy-day", 150 * USD), Line("vacation", 100 * USD))


def batch(checkpoint, *entries, previous=None):
    return Batch(**SCOPE, currency="USD", checkpoint=checkpoint, entries=entries, previous=previous)


class LedgerTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "finance.sqlite3"
        self.store = Ledger(self.path, **SCOPE)

    def start(self, *entries, reserves=()):
        self.store.import_batch(batch(1, PAY, *entries), now=NOW)
        template = replace(baseline(), opening_reserves=reserves)
        self.store.open_period(template, PAY.key, actor="adult-a", revision=1, now=NOW)

    def read(self):
        return self.store.snapshot(FIRST, TODAY)

    def pending(self, amount=80 * USD, actor="adult-a"):
        return self.store.prepare_pending(FIRST, TODAY, amount, "Supplies",
                                          actor=actor, revision=self.store.revision, now=NOW)

    def approve(self, review):
        return self.store.confirm(review, actor="adult-a", now=NOW)

    def close_review(self, sweep=0, goals=()):
        return self.store.prepare_close(FIRST, TODAY, sweep, goals, actor="adult-a",
                                        revision=self.store.revision, now=NOW)

    def open_next(self):
        template = replace(baseline(), payday=NEXT, as_of=NEXT, next_payday=date(2026, 5, 29))
        self.store.open_period(template, NEXT_PAY.key, actor="adult-a",
                               revision=self.store.revision, now=NOW + timedelta(days=5))
        return self.store.snapshot(NEXT, NEXT)

    def test_replay_split_children_transfers_card_and_tombstone(self):
        parent = Entry("order", TODAY, "split", -100 * USD)
        items = (parent, Entry("a", TODAY, "expense", -75 * USD, parent="order",
                               forecast_use=(Line("groceries", 75 * USD),)),
                 Entry("b", TODAY, "expense", -25 * USD, parent="order"),
                 Entry("out", TODAY, "transfer", -40 * USD),
                 Entry("in", TODAY, "transfer", 40 * USD),
                 Entry("settled", TODAY, "card_payment", -100 * USD))
        self.start(*items)
        original = self.read()
        self.assertEqual(original.result.remainder, 575 * USD)
        self.assertEqual(original.result.breakdown.uncovered, 100 * USD)
        self.store.import_batch(batch(1, *reversed(items), PAY), now=NOW)
        self.assertEqual(self.read(), original)
        self.store.import_batch(batch(2, replace(parent, deleted=True), previous=1), now=NOW)
        self.assertEqual(self.read().result.remainder, 600 * USD)
        self.assertEqual(self.read().checkpoint, 2)

    def test_contract_amounts_survive_restart_without_clients(self):
        examples = Path(__file__).resolve().parents[3] / "docs/finance/examples-v1.json"
        dashboard, preview, prepare, confirm = json.loads(examples.read_text(encoding="utf-8"))
        self.start(REPAIR, reserves=(Line("vehicle", 850 * USD),))
        snapshot = self.read()
        self.assertEqual(snapshot.result.remainder, dashboard["result"]["remainder"])
        purchase = Expense("preview", preview["arguments"]["amount"])
        self.assertEqual(preview_purchase(snapshot.period, purchase).remainder, preview["result"]["after"])
        change = prepare["arguments"]
        review = self.store.prepare_pending(FIRST, TODAY, change["amount"], change["label"],
                                            actor="adult-a", revision=snapshot.revision, now=NOW)
        self.assertEqual((review.before, review.after), (prepare["result"]["before"], prepare["result"]["after"]))
        self.assertEqual(self.read(), snapshot)
        self.store = Ledger(self.path, **SCOPE)
        receipt = self.approve(review)
        for key in ("version", "currency", "status", "kind", "remainder"):
            self.assertEqual(receipt[key], confirm["result"][key])
        self.assertEqual(receipt["revision"], snapshot.revision + 1)
        self.assertEqual(self.read().result.remainder, 170 * USD)

    def test_new_and_carried_protection_can_both_pay_the_same_bill(self):
        self.start(NEXT_PAY)
        self.approve(self.close_review())
        self.open_next()
        payment = Entry("bill", NEXT, "expense", -200 * USD,
                        coverage=(Line("carry:bills", 120 * USD), Line("bills", 80 * USD)))
        self.store.import_batch(batch(2, payment, previous=1), now=NOW + timedelta(days=5))
        second = self.store.snapshot(NEXT, NEXT)
        self.assertEqual(second.result.remainder, 600 * USD)
        review = self.store.prepare_close(NEXT, NEXT, 0, (), actor="adult-a",
                                          revision=second.revision, now=NOW + timedelta(days=5))
        self.store.confirm(review, actor="adult-a", now=NOW + timedelta(days=5))
        third = date(2026, 5, 29)
        self.store.import_batch(batch(3, Entry("pay-3", third, "payroll", 3000 * USD), previous=2),
                                now=NOW + timedelta(days=19))
        template = replace(baseline(), payday=third, as_of=third, next_payday=third + timedelta(days=14))
        self.store.open_period(template, "pay-3", actor="adult-a", revision=self.store.revision,
                               now=NOW + timedelta(days=19))
        reserves = balances(self.store.snapshot(third, third).period.opening_reserves)
        self.assertEqual(reserves["carry:bills"], 2200 * USD)

    def test_duplicate_delivery_after_restart_and_deterministic_full_rebuild(self):
        item = Entry("chair", TODAY, "expense", -60 * USD)
        self.start(item)
        delta = batch(2, replace(item, amount=-90 * USD), previous=1)
        self.store.import_batch(delta, now=NOW)
        expected = self.read()
        self.store = Ledger(self.path, **SCOPE)
        self.store.import_batch(delta, now=NOW + timedelta(seconds=30))
        self.assertEqual(self.read(), expected)
        rebuilt = Ledger(self.path.with_name("independent.sqlite3"), **SCOPE)
        rebuilt.import_batch(batch(2, *delta.entries, PAY), now=NOW)
        rebuilt.open_period(baseline(), PAY.key, actor="adult-a", revision=1, now=NOW)
        other = rebuilt.snapshot(FIRST, TODAY)
        self.assertEqual((other.period, other.result), (expected.period, expected.result))
        self.store.import_batch(batch(3, PAY), now=NOW)
        self.assertEqual(self.read().result.remainder, 600 * USD)

    def test_interruption_at_checkpoint_rolls_back_entries_and_audit(self):
        self.start()
        before = self.read()
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("""CREATE TRIGGER simulate_failure BEFORE UPDATE OF checkpoint ON source_state
                          BEGIN SELECT RAISE(ABORT,'checkpoint interruption'); END""")
        change = batch(2, Entry("new", TODAY, "expense", -1000), previous=1)
        with self.assertRaisesRegex(sqlite3.IntegrityError, "checkpoint interruption"):
            self.store.import_batch(change, now=NOW)
        self.assertEqual(self.read(), before)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM audit_events").fetchone()[0], 2)
            db.execute("DROP TRIGGER simulate_failure")
        self.store.mark_stale(now=NOW)
        stale = self.read()
        self.assertEqual(stale.result.reasons, ("stale_input",))
        self.assertEqual((stale.checkpoint, stale.last_success), (before.checkpoint, before.last_success))
        with self.assertRaisesRegex(ValueError, "full_refresh_required"):
            self.store.import_batch(change, now=NOW)
        self.store.import_batch(batch(2, PAY, *change.entries), now=NOW)
        self.assertEqual(self.read().result.remainder, 599 * USD)

    def test_refund_restores_prior_reserve_before_releasing_spending(self):
        self.start(REPAIR, reserves=(Line("vehicle", 850 * USD),))
        credit = Entry("refund", TODAY, "refund", 300 * USD, original="repair")
        self.store.import_batch(batch(2, credit, previous=1), now=NOW)
        result = self.read().result
        self.assertEqual(result.remaining_reserves, (Line("vehicle", 300 * USD),))
        self.assertEqual(result.remainder, 250 * USD)
        self.store.import_batch(batch(3, replace(credit, amount=900 * USD), previous=2), now=NOW)
        self.assertEqual(self.read().result.remainder, 300 * USD)
        self.store.import_batch(batch(4, replace(credit, original=None), previous=3), now=NOW)
        self.assertEqual(self.read().result.reasons, ("unresolved_expense",))
        with self.assertRaisesRegex(ValueError, "review_required"):
            self.close_review()

    def test_pending_matched_across_payday_exactly_once(self):
        self.start()
        pending = self.pending()
        self.assertEqual(self.approve(pending)["remainder"], 520 * USD)
        with self.assertRaisesRegex(ValueError, "unreconciled"):
            self.close_review()
        post = Entry("purchase", NEXT, "expense", -80 * USD)
        self.store.import_batch(batch(2, NEXT_PAY, post, previous=1), now=NOW)
        self.assertEqual(self.read().result.reasons, ("ambiguous_match",))
        self.store.match(pending.proposal_id, post.key, actor="adult-a", revision=4, now=NOW)
        with self.assertRaisesRegex(ValueError, "already_matched"):
            self.store.match(pending.proposal_id, post.key, actor="adult-a", revision=5, now=NOW)
        result = self.read().result
        self.assertEqual(result.remainder, 520 * USD)
        self.assertEqual(result.breakdown.uncovered_pending, 0)
        self.approve(self.close_review())
        self.assertEqual(self.open_next().result.remainder, 600 * USD)

    def test_equal_purchases_need_explicit_selection_then_deletion_reopens_review(self):
        self.start()
        pending = self.pending()
        self.approve(pending)
        first = Entry("first", TODAY, "expense", -80 * USD)
        second = replace(first, key="second")
        self.store.import_batch(batch(2, first, second, previous=1), now=NOW)
        self.assertIsNone(self.read().result.remainder)
        self.store.match(pending.proposal_id, second.key, actor="adult-b", revision=4, now=NOW)
        self.assertEqual(self.read().result.remainder, 440 * USD)
        self.store.import_batch(batch(3, replace(second, deleted=True), previous=2), now=NOW)
        self.assertIsNone(self.read().result.remainder)
        self.assertEqual(self.read().result.breakdown.uncovered_pending, 80 * USD)

    def test_close_split_receipt_replay_and_carry(self):
        reserves = (Line("vehicle", 850 * USD), Line("roof", 700 * USD))
        self.start(REPAIR, NEXT_PAY, reserves=reserves)
        self.assertEqual(self.read().result.remainder, 250 * USD)
        for sweep, goals in ((251, (Line("x", 251 * USD),)), (200, GOALS)):
            with self.assertRaises(ValueError):
                self.close_review(sweep * USD, goals)
        review = self.close_review(250 * USD, GOALS)
        receipt = self.approve(review)
        self.assertEqual(receipt["remainder"], 0)
        self.store = Ledger(self.path, **SCOPE)
        self.assertEqual(self.approve(review), receipt)
        next_period = self.open_next()
        self.assertEqual(next_period.result.remainder, 600 * USD)
        carried = balances(next_period.period.opening_reserves)
        self.assertEqual(carried["roof"], 700 * USD)
        self.assertEqual(carried["carry:contribution"], 100 * USD)
        self.assertEqual(self.approve(review), receipt)
        self.assertEqual(self.store.goal_balances(), balances(GOALS))
        self.assertEqual(self.store.revision, 4)

    def test_late_correction_is_audited_without_rewriting_statement(self):
        expense = Entry("food", TODAY, "expense", -50 * USD)
        self.start(expense, NEXT_PAY)
        self.approve(self.close_review())
        statement = self.store.statement(FIRST)
        self.open_next()
        change = batch(2, replace(expense, amount=-60 * USD), previous=1)
        self.store.import_batch(change, now=NOW)
        self.store.import_batch(change, now=NOW)
        self.store.import_batch(batch(3, previous=2), now=NOW)
        self.assertEqual(self.store.statement(FIRST), statement)
        self.assertEqual(statement["result"]["remainder"], 550 * USD)
        events = self.store.adjustments(FIRST)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["revised_remainder"], 540 * USD)
        self.assertEqual(events[0]["checkpoint"], "2")
        self.assertIsNone(self.store.snapshot(NEXT, NEXT).result.remainder)

    def test_concurrent_confirms_and_duplicate_retries(self):
        self.start()
        for identical in (False, True):
            one = self.pending(10 * USD)
            two = one if identical else self.pending(20 * USD)
            barrier = Barrier(2)

            def worker(review):
                other = Ledger(self.path, **SCOPE)
                barrier.wait(timeout=10)
                try:
                    return other.confirm(review, actor="adult-a", now=NOW)
                except ValueError as exc:
                    return str(exc)

            with ThreadPoolExecutor(max_workers=2) as executor:
                results = list(executor.map(worker, (one, two)))
            if identical:
                self.assertEqual(results[0], results[1])
                self.assertIsInstance(results[0], dict)
            else:
                self.assertEqual(results.count("revision_changed"), 1)
            self.assertEqual(self.store.revision, one.revision + 1)
        self.assertEqual(len(self.read().period.expenses), 2)

    def test_restore_preserves_receipt_and_requires_safe_refresh(self):
        self.start()
        approved = self.pending()
        receipt = self.approve(approved)
        outstanding = self.pending(20 * USD)
        dest = self.path.with_name("restored.sqlite3")
        self.store.recovery_copy(dest, now=NOW)
        with self.assertRaises(FileExistsError):
            self.store.recovery_copy(dest, now=NOW)
        restored = Ledger(dest, **SCOPE)
        snapshot = restored.snapshot(FIRST, TODAY)
        self.assertEqual(snapshot.checkpoint, 1)
        self.assertEqual(snapshot.result.reasons, ("stale_input",))
        self.assertIsNone(snapshot.result.remainder)
        self.assertEqual(restored.confirm(approved, actor="adult-a", now=NOW), receipt)
        for review, actor in ((outstanding, "adult-a"), (approved, "adult-b")):
            with self.assertRaises(PermissionError):
                restored.confirm(review, actor=actor, now=NOW)
        restored.import_batch(batch(1, PAY), now=NOW)
        self.assertEqual(restored.snapshot(FIRST, TODAY).result, self.read().result)
        self.assertEqual(self.approve(outstanding)["remainder"], 500 * USD)

    def test_failed_recovery_never_publishes_unsanitized_copy(self):
        self.start()
        dest = self.path.with_name("failed.sqlite3")
        with patch.object(self.store, "_invalidate_copy", side_effect=RuntimeError):
            with self.assertRaises(RuntimeError):
                self.store.recovery_copy(dest, now=NOW)
        self.assertFalse(dest.exists())

    def test_scope_dates_revision_and_review_binding(self):
        self.start(NEXT_PAY)
        original = self.read()
        for field in (*SCOPE, "currency"):
            with self.assertRaisesRegex(ValueError, "scope_mismatch"):
                Ledger(self.path, **dict(SCOPE, **{field: "wrong"}))
            with self.assertRaisesRegex(ValueError, "scope_mismatch"):
                self.store.import_batch(replace(batch(2), **{field: "wrong"}), now=NOW)
        with self.assertRaisesRegex(ValueError, "prior_period_unreconciled"):
            self.open_next()
        with self.assertRaisesRegex(ValueError, "revision_changed"):
            self.store.prepare_pending(FIRST, TODAY, 1, "test", actor="adult-a", revision=1, now=NOW)
        review = self.pending()
        with self.assertRaises(PermissionError):
            self.approve(replace(review, after=1))
        with self.assertRaises(PermissionError):
            self.store.confirm(review, actor="adult-b", now=NOW)
        with self.assertRaisesRegex(ValueError, "proposal_expired"):
            self.store.confirm(review, actor="adult-a", now=NOW + timedelta(minutes=5))
        self.assertEqual(self.read(), original)

    def test_reject_bad_batches_and_deficit_close(self):
        self.start(Entry("over", TODAY, "expense", -650 * USD))
        with self.assertRaisesRegex(ValueError, "insufficient_surplus"):
            self.close_review()
        before = self.read()
        for change in (batch(0, PAY), batch(1, PAY), batch(3, previous=2),
                       batch(2, Entry("split", TODAY, "split", -500), previous=1),
                       batch(2, Entry("x", TODAY, "expense", -1, parent="missing"), previous=1)):
            with self.assertRaises(ValueError):
                self.store.import_batch(change, now=NOW)
        self.assertEqual(self.read(), before)
        for amount in (True, 1.0, 0, 2**63):
            with self.assertRaises(ValueError):
                Entry("x", TODAY, "expense", amount)

    def test_version_guard_and_foreign_keys(self):
        self.start()
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], len(MIGRATIONS))
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
            db.execute("PRAGMA user_version=999")
        with self.assertRaisesRegex(ValueError, "unsupported_database"):
            Ledger(self.path, **SCOPE)

    def test_upgrade_from_first_migration_preserves_import_checkpoint(self):
        path = self.path.with_name("older.sqlite3")
        with patch("home_mcp_server.finance.storage.MIGRATIONS", MIGRATIONS[:1]):
            old = Ledger(path, **SCOPE)
            old.import_batch(batch(1, PAY), now=NOW)
        upgraded = Ledger(path, **SCOPE)
        upgraded.open_period(baseline(), PAY.key, actor="adult-a", revision=1, now=NOW)
        self.assertEqual(upgraded.snapshot(FIRST, TODAY).checkpoint, 1)
        self.assertEqual(upgraded.snapshot(FIRST, TODAY).result.remainder, 600 * USD)

    def test_close_after_payday_uses_final_day_without_reopening_dashboard(self):
        self.start(NEXT_PAY)
        self.assertIsNone(self.store.snapshot(FIRST, NEXT).result.remainder)
        later = NOW + timedelta(days=5)
        review = self.store.prepare_close(FIRST, NEXT, 0, (), actor="adult-a", revision=2, now=later)
        self.store.confirm(review, actor="adult-a", now=later)
        self.assertEqual(self.store.statement(FIRST)["period"]["as_of"], "2026-05-14")
        self.assertEqual(self.open_next().result.remainder, 600 * USD)

    def test_sweep_and_receipt_rollback_together(self):
        self.start()
        review = self.close_review(250 * USD, GOALS)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("""CREATE TRIGGER receipt_failure BEFORE INSERT ON receipts
                          BEGIN SELECT RAISE(ABORT, 'lost receipt'); END""")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "lost receipt"):
            self.approve(review)
        self.assertEqual(self.store.revision, 2)
        self.assertEqual(self.store.goal_balances(), {})
        self.assertEqual(self.read().result.remainder, 600 * USD)
        with self.assertRaisesRegex(ValueError, "statement_unavailable"):
            self.store.statement(FIRST)

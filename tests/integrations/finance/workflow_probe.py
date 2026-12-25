"""Optional workflow tests using the same environment as mcp_probe."""
import asyncio
from dataclasses import replace
from datetime import timedelta
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from home_mcp_server.finance import workflow_contract as c
from home_mcp_server.finance.approval import ApprovalAuthority
from home_mcp_server.finance.broker import FinanceBroker
from home_mcp_server.finance.reconcile import Batch, Entry
from home_mcp_server.integrations.finance.calculation import Line
from home_mcp_server.finance.ledger import Ledger
from home_mcp_server.finance.storage import MIGRATIONS
from home_mcp_server.security import PolicyRule, PolicySnapshot, RuleEffect
from unittest.mock import patch
from .test_broker import Household
from .test_ledger import NOW, PAY, NEXT_PAY, REPAIR, FIRST


def enable(home):
    home.approvals = ApprovalAuthority(b"synthetic-approval-only" * 2)
    home.broker = FinanceBroker(home.ledger, home.codec, lambda: PolicySnapshot.create(1, home.rules),
                                max_age=timedelta(hours=12), clock=lambda: home.now,
                                workflows=True, approvals=home.approvals)
    home.rules.extend(PolicyRule(uuid4(), RuleEffect.ALLOW, spec[2], name, "finance_ledger",
                                 principal_id=adult.principal_id, resource_id=home.ledger.household)
                      for adult in home.adults for name, spec in c.TOOLS.items())


def reference(review):
    return {k: review[k] for k in ("proposal_id", "revision")}


PENDING = dict(kind="add_pending", amount=80000, label="Towels")
DEFER = dict(kind="defer", amount=70000, label="Lamp", category="home", priority="want")


class WorkflowTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Household(folder.name)
        self.actor, self.other = self.home.adults
        self.store = self.home.ledger
        enable(self.home)

    async def call(self, name, args=None, *, actor=None, proof=None, error=None):
        result = await self.home.broker.call_tool(name, args or {}, self.home.sign(actor or self.actor), approval=proof)
        if error:
            self.assertEqual(json.loads(result["content"][0]["text"]), dict(error=error))
            self.assertNotIn("structuredContent", result)
            return
        self.assertFalse(result["isError"], result)
        return result["structuredContent"]

    async def prepare(self, change, error=None):
        rev = self.store.revision
        review = await self.call(c.PREPARE, dict(change=change, currency="USD", revision=rev), error=error)
        self.assertEqual(rev, self.store.revision)
        return review

    async def confirm(self, review, **kw):
        proof = self.home.approvals.sign(self.actor, review["review_sha256"])
        return await self.call(c.CONFIRM, reference(review), proof=proof, **kw)

    async def apply(self, change):
        review = await self.prepare(change)
        receipt = await self.confirm(review)
        self.assertEqual(receipt["remainder"], review["after"])
        return receipt

    async def test_carried_opening_funds_only_in_their_own_namespace(self):
        self.store.import_batch(Batch(*self.store.scope, 1, (PAY,)), now=NOW)
        change = dict(kind="open_period", payday=FIRST.isoformat(), net_pay=PAY.amount,
                      next_payday="2026-05-15", adjustments=0, allowances=[], essentials=[],
                      protected=[dict(key="rent", amount=500000)],
                      opening_reserves=[dict(key="carry:rent", amount=300000)])
        for key in ("carry:", "carry:carry:rent", "carry:other", "rent", "private:rent"):
            await self.prepare(dict(change, opening_reserves=[dict(key=key, amount=1)]), "invalid_input")
        await self.prepare(dict(change, opening_reserves=change["opening_reserves"] * 2), "invalid_input")
        await self.prepare(dict(change, protected=change["opening_reserves"]), "invalid_input")
        await self.apply(change)
        self.assertEqual((await self.call(c.PLAN))["reserves"], change["opening_reserves"])

    async def test_open_obligation_transfer_estimate_deferral_and_history(self):
        self.store.import_batch(Batch(*self.store.scope, 1, (PAY, REPAIR)), now=NOW)
        plan = await self.call(c.PLAN)
        self.assertIsNone(plan["payday"])
        change = dict(kind="open_period", **plan["payroll"][0], next_payday="2026-05-15", adjustments=0,
                      protected=[dict(key="rent", amount=1800000)], essentials=[dict(key="food", amount=600000)],
                      opening_reserves=[dict(key="vehicle", amount=850000)],
                      allowances=[dict(key=k, amount=100000) for k in ("dining", "fun")])
        self.assertEqual((await self.apply(change))["remainder"], 250000)
        await self.apply(dict(kind="set_obligation", key="phone", amount=50000))
        await self.apply(dict(kind="set_estimate", key="food", amount=550000))
        await self.apply(dict(kind="transfer", source="fun", target="dining", amount=40000))
        await self.apply(DEFER)
        plan = await self.call(c.PLAN)
        self.assertEqual(plan["template"]["allowances"][0]["amount"], 140000)
        self.assertEqual(plan["estimates"][0]["amount"], 550000)
        self.assertEqual(len(plan["obligations"]), 2)
        await self.prepare(dict(kind="close", goals=[]), "review_required")
        self.home.now += timedelta(days=5)
        self.store.import_batch(Batch(*self.store.scope, 2, (NEXT_PAY,), previous=1), now=self.home.now)
        await self.prepare(dict(kind="close", goals=[dict(key="over", amount=250001)]), "insufficient_surplus")
        close = dict(kind="close", goals=[dict(key="trip", amount=150000), dict(key="rain", amount=100000)])
        self.assertEqual((await self.apply(close))["remainder"], 0)
        plan = await self.call(c.PLAN)
        self.assertEqual(sum(line["amount"] for line in plan["goals"]), 250000)
        self.assertEqual(plan["history"][0]["remainder"], 250000)
        statement = await self.call(c.STATEMENT, {"payday": FIRST.isoformat()})
        self.assertEqual(statement["allocated"], 250000)
        self.assertNotIn("repair", json.dumps(statement))
        await self.apply(dict(kind="open_period", **plan["payroll"][0], **plan["template"],
                              next_payday="2026-05-29", adjustments=0, opening_reserves=[]))
        current = await self.call(c.PLAN)
        self.assertEqual(current["deferred"], plan["deferred"])
        self.assertTrue(current["reserves"])
        await self.apply(dict(kind="resolve_deferred", item_id=plan["deferred"][0]["item_id"]))
        self.assertEqual((await self.call(c.PLAN))["deferred"], [])

    async def test_revise_remaining_estimate_after_mapped_overrun(self):
        self.home.ledger = self.store = Ledger(self.store.path.with_name("mapped.sqlite3"),
                                              household=self.store.household, source="ynab-live:test", plan="sample")
        self.home.rules = [r for r in self.home.rules if r.operation not in c.TOOLS]
        enable(self.home)
        groceries = Entry("shopping", FIRST, "expense", -180000, forecast_use=(Line("food", 180000),))
        self.store.import_batch(Batch(*self.store.scope, 1, (PAY, groceries)), now=NOW)
        plan = await self.call(c.PLAN)
        await self.apply(dict(kind="open_period", **plan["payroll"][0], next_payday="2026-05-15",
                              adjustments=0, protected=[], essentials=[dict(key="food", amount=100000)],
                              opening_reserves=[], allowances=[]))
        self.assertEqual((await self.call(c.PLAN))["estimates"][0]["amount"], 0)
        await self.apply(dict(kind="set_estimate", key="food", amount=30000))
        self.assertEqual((await self.call(c.PLAN))["estimates"][0]["amount"], 30000)

    async def test_subject_session_approval_replay_concurrency(self):
        self.home.start()
        review = await self.prepare(PENDING)
        ref = reference(review)
        self.assertEqual((review["before"], review["after"]), (250000, 170000))
        await self.call(c.CONFIRM, ref, error="approval_required")
        await self.call(c.CONFIRM, dict(ref, approved=True), error="invalid_input")
        await self.call(c.REVIEW, ref, actor=self.other, error="access_denied")
        await self.confirm(review, actor=self.other, error="access_denied")
        old = self.home.approvals.sign(self.actor, review["review_sha256"])
        self.actor = replace(self.actor, session_id=uuid4(), client_id="new-client")
        await self.call(c.CONFIRM, ref, proof=old, error="approval_required")
        self.assertEqual(await self.call(c.REVIEW, ref), review)
        receipts = await asyncio.gather(self.confirm(review), self.confirm(review))
        self.assertEqual(receipts[0], receipts[1])
        self.assertEqual(self.store.revision, 3)
        self.assertEqual(await self.call(c.RECEIPT, ref), receipts[0])
        await self.call(c.RECEIPT, ref, actor=self.other, error="access_denied")
        with self.store._session() as (db, _):
            for table in ("receipts", "pending_entries"):
                self.assertEqual(db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0], 3)

    async def test_expiry_revocation_cancel_and_stale(self):
        self.home.start()
        review = await self.prepare(PENDING)
        await self.call(c.CANCEL, reference(review))
        await self.confirm(review, error="access_denied")
        review = await self.prepare(PENDING)
        self.home.now += timedelta(minutes=5)
        await self.confirm(review, error="proposal_expired")
        review = await self.prepare(PENDING)
        rules = self.home.rules.copy()
        self.home.rules[:] = [r for r in rules if r.operation != c.PREPARE]
        await self.confirm(review, error="access_denied")
        self.home.rules[:] = rules
        await self.apply(DEFER)
        await self.confirm(review, error="revision_changed")
        self.store.mark_stale(now=self.home.now)
        await self.prepare(PENDING, "review_required")

    async def test_pending_explicit_match_and_redaction(self):
        self.home.start()
        await self.apply(PENDING)
        entry = replace(REPAIR, key="private-entry", amount=-80000, coverage=())
        self.store.import_batch(Batch(*self.store.scope, 2, (entry,), previous=1), now=NOW)
        plan = await self.call(c.PLAN)
        self.assertNotIn("private-entry", json.dumps(plan))
        item = plan["pending"][0]
        change = dict(kind="match_pending", pending_id=item["pending_id"], candidate=item["candidates"][0]["candidate"])
        review = await self.prepare(change)
        self.assertIsNone(review["before"])
        self.assertEqual((await self.confirm(review))["remainder"], 170000)
        self.assertEqual((await self.call(c.PLAN))["pending"], [])

    async def test_revoked_during_confirmation_rolls_back_every_effect(self):
        self.home.start()
        review = await self.prepare(PENDING)
        verify = self.home.approvals.verifies

        def revoke(*args):
            approved = verify(*args)
            self.home.rules.clear()
            return approved

        with patch.object(self.home.approvals, "verifies", revoke):
            await self.confirm(review, error="access_denied")
        self.assertEqual(self.store.revision, 2)
        with self.store._session() as (db, _):
            self.assertEqual(db.execute("SELECT count(*) FROM receipts").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT count(*) FROM pending_entries").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT count(*) FROM audit_events").fetchone()[0], 2)

    async def test_receipt_survives_restart_and_review_cannot_be_substituted(self):
        self.home.start()
        first = await self.prepare(PENDING)
        second = await self.prepare(DEFER)
        proof = self.home.approvals.sign(self.actor, first["review_sha256"])
        await self.call(c.CONFIRM, reference(second), proof=proof, error="approval_required")
        receipt = await self.confirm(first)
        self.home.broker.ledger = Ledger(self.store.path, household=self.store.household,
                                         source="fixture", plan="synthetic")
        self.home.now += timedelta(minutes=10)
        self.assertEqual(await self.call(c.RECEIPT, reference(first)), receipt)
        self.assertEqual(await self.confirm(first), receipt)
        self.assertEqual(self.store.revision, 3)

    async def test_upgrade_from_v2(self):
        path = Path(self.store.path).with_name("v2.sqlite")
        with patch("home_mcp_server.finance.storage.MIGRATIONS", MIGRATIONS[:2]):
            old = Ledger(path, household=self.store.household, source="fixture", plan="synthetic")
            old.import_batch(Batch(*old.scope, 1, (PAY,)), now=NOW)
        upgraded = Ledger(path, household=self.store.household, source="fixture", plan="synthetic")
        self.assertEqual(upgraded.revision, 1)
        with upgraded._session() as (db, _):
            self.assertEqual(db.execute("SELECT count(*) FROM deferred_items").fetchone()[0], 0)

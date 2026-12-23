"""Offline read surface with signed test identities and a real temporary ledger."""
from dataclasses import replace
from datetime import timedelta
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

from home_mcp_server.finance.broker import FinanceBroker
from home_mcp_server.finance.contract import DASHBOARD, EXPLAIN, INPUTS, PREVIEW
from home_mcp_server.finance.ledger import Ledger
from home_mcp_server.finance.reconcile import Batch
from home_mcp_server.security import Action, MembershipRole, PolicyRule, PolicySnapshot, RuleEffect, StartupProfile
from home_mcp_server.security.envelope import HmacContextEnvelopeCodec
from home_mcp_server.security.factories import DISPATCHER_AUDIENCE
from tests.security.helpers import HOUSEHOLD_ID, make_context
from .test_calculation import baseline
from .test_ledger import FIRST, NOW, PAY, REPAIR, TODAY


class Household:
    def __init__(self, root):
        self.now = NOW
        self.adults = [make_context(authenticated_at=NOW, expires_at=NOW + timedelta(days=10))
                       for _ in range(2)]
        self.codec = HmacContextEnvelopeCodec(b"synthetic-only-" * 3)
        self.rules = [PolicyRule(uuid4(), RuleEffect.ALLOW, Action.VIEW, name, "finance_ledger",
                                 principal_id=actor.principal_id, resource_id=str(HOUSEHOLD_ID))
                      for actor in self.adults for name in INPUTS]
        self.ledger = Ledger(Path(root) / "ledger.sqlite", household=str(HOUSEHOLD_ID),
                             source="fixture", plan="synthetic")
        self.broker = FinanceBroker(self.ledger, self.codec, lambda: PolicySnapshot.create(1, self.rules),
                                    max_age=timedelta(hours=12), clock=lambda: self.now)

    def start(self):
        self.ledger.import_batch(Batch(*self.ledger.scope, 1, (PAY, REPAIR)), now=NOW)
        self.ledger.open_period(replace(baseline(), opening_reserves=REPAIR.coverage),
                                PAY.key, actor="test", revision=1, now=NOW)

    def pending(self, amount=80000):
        review = self.ledger.prepare_pending(FIRST, TODAY, amount, "private label",
                                             actor="test", revision=self.ledger.revision, now=NOW)
        self.ledger.confirm(review, actor="test", now=NOW)

    def sign(self, actor):
        return self.codec.mint(actor, audience=DISPATCHER_AUDIENCE, now=self.now, lifetime=timedelta(minutes=5))


class BrokerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Household(tmp.name)
        self.broker = self.home.broker
        self.actor = self.home.adults[0]

    async def read(self, name=DASHBOARD, **args):
        result = await self.broker.call_tool(name, args, self.home.sign(self.actor))
        data = json.loads(result["content"][0]["text"])
        self.assertEqual(result.get("structuredContent"), None if result["isError"] else data)
        return data

    async def test_no_period_and_read_only_repair(self):
        self.assertEqual(await self.read(), {"error": "no_open_period"})
        self.home.start()
        self.assertEqual((await self.read())["remainder"], 250000)
        why = await self.read(EXPLAIN, revision=2)
        self.assertEqual((why["posted_total"], why["reserve_used"], why["protected_used"]), (1200000, 850000, 0))
        for amount, after in ((100000, 150000), (250000, 0), (250001, -1)):
            quote = await self.read(PREVIEW, revision=2, amount=amount, currency="USD")
            self.assertEqual((quote["before"], quote["after"]), (250000, after))
        self.assertEqual(self.home.ledger.revision, 2)

    async def test_pending_and_review(self):
        self.home.start()
        self.home.pending()
        self.assertEqual(await self.read(EXPLAIN, revision=2), {"error": "revision_changed"})
        self.assertEqual((await self.read())["remainder"], 170000)
        why = await self.read(EXPLAIN, revision=3)
        self.assertEqual((why["pending_total"], why["pending_count"]), (80000, 1))
        self.assertNotIn("private label", str(why))
        item = replace(REPAIR, key="supplies", amount=-80000, coverage=())
        self.home.ledger.import_batch(Batch(*self.home.ledger.scope, 2, (item,), previous=1), now=NOW)
        self.assertEqual((await self.read())["reasons"], ["ambiguous_match"])
        self.assertIsNone((await self.read())["remainder"])

    async def test_staleness_and_eastern_date(self):
        self.home.start()
        self.home.now += timedelta(hours=11)
        self.assertEqual((await self.read())["as_of"], "2026-05-10")
        self.home.now += timedelta(hours=1)
        self.assertEqual((await self.read())["as_of"], "2026-05-11")
        self.assertIsNone((await self.read())["remainder"])
        self.home.now = NOW
        self.home.ledger.mark_stale(now=NOW)
        quote = await self.read(PREVIEW, revision=self.home.ledger.revision, currency="USD", amount=1000)
        self.assertEqual((quote["before"], quote["after"], quote["reasons"]), (None, None, ["stale_input"]))

    async def test_closed_inputs_and_scoped_grants(self):
        self.home.start()
        for value in (True, "100", 100.0, 0, -1, 2**53):
            self.assertEqual(await self.read(PREVIEW, revision=2, currency="USD", amount=value),
                             {"error": "invalid_input"})
        self.assertEqual(await self.read(household="other"), {"error": "invalid_input"})
        self.assertEqual(await self.read("finance_confirm_change"), {"error": "access_denied"})
        self.home.rules = [self.home.rules[0]]
        self.assertEqual(await self.read(EXPLAIN, revision=2), {"error": "access_denied"})
        self.assertEqual((await self.read())["status"], "available")
        self.home.rules.insert(0, replace(self.home.rules[0], rule_id=uuid4(), resource_id=None))
        self.assertEqual((await self.read())["status"], "available")
        self.home.rules.append(replace(self.home.rules[0], rule_id=uuid4(), effect=RuleEffect.DENY))
        self.assertEqual(await self.read(), {"error": "access_denied"})

    async def test_no_reads_for_invalid_or_ineligible_identity(self):
        actor = self.actor
        invalid = [replace(actor, **changes) for changes in (
            dict(principal_id=uuid4()), dict(role=MembershipRole.TEEN_MEMBER), dict(household_id=uuid4()),
            dict(startup_profile=StartupProfile.OWNER), dict(policy_version=2), dict(session_version=2),
            dict(membership_active=False), dict(principal_active=False))]
        tokens = [self.home.sign(a) for a in invalid] + ["invalid", None]
        with patch.object(self.home.ledger, "current_snapshot") as read:
            for token in tokens:
                self.assertEqual(await self.broker.list_tools(token), [])
                self.assertTrue((await self.broker.call_tool(DASHBOARD, {}, token))["isError"])
            for rule in (replace(self.home.rules[0], resource_id=None),
                         replace(self.home.rules[0], principal_id=None, role=actor.role)):
                self.home.rules = [rule]
                self.assertEqual(await self.read(), {"error": "access_denied"})
            read.assert_not_called()

    async def test_revocation_in_flight(self):
        self.home.start()
        read = self.broker._read

        def revoke(*args):
            data = read(*args)
            self.home.rules.clear()
            return data

        with patch.object(self.broker, "_read", revoke):
            self.assertEqual(await self.read(), {"error": "access_denied"})

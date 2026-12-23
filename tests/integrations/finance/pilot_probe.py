"""Isolated pilot rehearsal. No PWA, credentials, external requests or persistent records."""
from __future__ import annotations

from contextlib import asynccontextmanager, closing
from dataclasses import replace
from datetime import date, timedelta
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

import httpx

from home_mcp_server.finance import workflow_contract as flow
from home_mcp_server.finance.comparison import PeriodCheck, compare_two
from home_mcp_server.finance.contract import DASHBOARD, EXPLAIN, PREVIEW
from home_mcp_server.finance.ledger import Ledger
from home_mcp_server.finance.peer import FinancePeer
from home_mcp_server.finance.pilot import create_pilot
from home_mcp_server.finance.reconcile import Batch, digest
from home_mcp_server.finance.recovery import backup, restore
from home_mcp_server.integrations.ynab.finance_import import FinanceImporter, ImportRules
from home_mcp_server.integrations.ynab.finance_reads import YnabFinanceClient
from home_mcp_server.security import DescriptorRegistry, PolicySnapshot
from home_mcp_server.security.factories import DurableContextVerifier
from home_mcp_server.security.factory_config import MemberConfig, SecurityFactoryConfig
from home_mcp_server.security.sqlite_store import SqliteSecurityStore
from tests.integrations.ynab.test_finance_reads import SETTINGS, SCOPE, account, page, transaction
from .test_broker import Household
from .test_ledger import FIRST, NEXT, NOW, PAY, REPAIR
from .workflow_probe import enable, reference, PENDING, DEFER

HOST = "pilot.invalid"
URL = f"https://{HOST}/mcp"
END = date(2026, 5, 29)


class PilotDrill(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.switch = self.root / "private.json"
        self.home = Household(self.root)
        self.a, self.b = self.home.adults
        enable(self.home)
        self.denied = replace(self.a, principal_id=uuid4(), membership_id=uuid4())
        self.home.rules.extend(replace(r, rule_id=uuid4(), principal_id=self.denied.principal_id)
                               for r in list(self.home.rules) if r.principal_id == self.a.principal_id)
        members = tuple(MemberConfig(a.principal_id, a.membership_id, f"member{n}@example.test",
                                     f"Member {n}", a.role, 1, True, "", "")
                        for n, a in enumerate([self.a, self.b, self.denied]))
        config = SecurityFactoryConfig(self.a.household_id, "Synthetic", PolicySnapshot.create(1, self.home.rules),
                                       members, DescriptorRegistry())
        self.store = SqliteSecurityStore(self.root / "identities.sqlite", config, os.urandom(32),
                                         session_lifetime=timedelta(days=10), idle_lifetime=timedelta(days=7))
        self.verifier = DurableContextVerifier(self.home.codec, self.store)
        self.a, self.b, self.denied = [self.store.context_for_login(m.login, now=NOW) for m in members]
        self.home.adults = [self.a, self.b]
        self.config = dict(mode="workflows", host=HOST, household=self.home.ledger.household,
                           adults=[str(a.principal_id) for a in self.home.adults], max_age_minutes=720,
                           scope_digest=digest(self.home.ledger.scope), policy_version=1)
        self.write()
        for target in ("socket.create_connection", "socket.getaddrinfo",
                       "home_mcp_server.integrations.ynab.client.configured_pat"):
            guard = patch(target, side_effect=AssertionError("External access is forbidden in the pilot drill"))
            mock = guard.start()
            self.addCleanup(guard.stop)
            self.addCleanup(mock.assert_not_called)

    def write(self, **updates):
        self.switch.write_text(json.dumps({**self.config, **updates}), encoding="utf-8")

    def app(self, *, changes=True, from_disk=False):
        ledger = self.home.ledger.path if from_disk else self.home.ledger
        return create_pilot(self.switch, ledger=ledger, verifier=self.verifier,
                            policy=lambda: PolicySnapshot.create(1, self.home.rules),
                            approvals=self.home.approvals if changes else None, clock=lambda: self.home.now)

    @asynccontextmanager
    async def connected(self, *, changes=True, from_disk=False):
        app = self.app(changes=changes, from_disk=from_disk)
        async with app.router.lifespan_context(app):
            self.transport = httpx.ASGITransport(app=app)
            self.peer = FinancePeer(URL, transport=self.transport)
            yield

    async def call(self, actor, name, args=None, *, proof=None, error=None):
        result = await self.peer.call_tool(name, args or {}, self.home.sign(actor), approval=proof)
        if error:
            self.assertTrue(result["isError"])
            self.assertEqual(json.loads(result["content"][0]["text"]), {"error": error})
            return
        self.assertFalse(result["isError"], result)
        return result["structuredContent"]

    async def prepare(self, actor, change):
        return await self.call(actor, flow.PREPARE, dict(currency="USD", revision=self.home.ledger.revision,
                                                        change=change))

    async def approve(self, actor, review):
        # Stand-in for a separately verified human approval, never a model argument.
        proof = self.home.approvals.sign(actor, review["review_sha256"])
        return await self.call(actor, flow.CONFIRM, reference(review), proof=proof)

    async def change(self, actor, change):
        review = await self.prepare(actor, change)
        self.assertEqual(review, await self.call(actor, flow.REVIEW, reference(review)))
        return await self.approve(actor, review)

    async def status(self, token, **headers):
        async with httpx.AsyncClient(transport=self.transport, trust_env=False) as http:
            return (await http.post(URL, headers={"Authorization": "Bearer " + token, **headers})).status_code

    async def test_opt_in_scope_and_rollback(self):
        self.switch.write_text('{"mode":"off"}', encoding="utf-8")
        self.assertIsNone(self.app())
        for invalid in (dict(mode="on"), dict(adults=[str(self.a.principal_id)] * 2),
                        dict(extra="secret"), dict(max_age_minutes=True), dict(household=str(uuid4())),
                        dict(scope_digest="0"*64), dict(policy_version=2)):
            self.write(**invalid)
            with self.assertRaises((ValueError, PermissionError)):
                self.app()
        self.home.start()
        self.write()
        async with self.connected():
            token = self.home.sign(self.a)
            for credential in ["invalid", self.home.sign(self.denied), self.home.sign(replace(self.a, session_version=3))]:
                self.assertEqual(await self.status(credential), 403)
            for extra in ({"Origin": URL}, {"Host": "other.invalid"}, {"Cookie": "private=1"}):
                self.assertEqual(await self.status(token, **extra), 403)
            await self.call(self.a, DASHBOARD)
            self.write(mode="read-only")
            self.assertEqual(await self.status(token), 403)
        async with self.connected(changes=False):
            names = {tool["name"] for tool in await self.peer.list_tools(token)}
            self.assertEqual(names, {DASHBOARD, EXPLAIN, PREVIEW})
            await self.call(self.a, flow.PREPARE, {}, error="access_denied")
            self.home.now += timedelta(minutes=6)
            self.assertEqual(await self.status(token), 403)
            self.switch.write_text('{"mode":"off"}', encoding="utf-8")
            self.assertEqual(await self.status(self.home.sign(self.a)), 403)
        self.assertIsNone(self.app())
        self.assertEqual(self.home.ledger.revision, 2)

    async def test_restore_receipts_grants_pending_and_refresh(self):
        self.home.start()
        key = os.urandom(32)
        archive, target = self.root / "sealed", self.root / "restored"
        async with self.connected():
            recorded = await self.prepare(self.a, PENDING)
            receipt = await self.approve(self.a, recorded)
            outstanding = await self.prepare(self.b, DEFER)
        original = self.home.ledger
        record = backup(original.path, archive, key)
        self.assertEqual((record.revision, record.checkpoint), (3, 1))
        self.assertNotIn(b"Towels", archive.read_bytes())
        restored = restore(archive, target, key, record, now=NOW)
        self.assertEqual((restored.revision, restored.checkpoint), (4, 1))
        self.home.ledger = Ledger(target, household=original.household, source="fixture", plan="synthetic")
        async with self.connected():
            self.assertEqual(await self.status(self.home.sign(self.denied)), 403)
            stale = await self.call(self.a, DASHBOARD)
            self.assertEqual(stale["reasons"], ["stale_input"])
            self.assertIsNone(stale["remainder"])
            await self.call(self.b, flow.REVIEW, reference(outstanding), error="access_denied")
            await self.call(self.b, flow.RECEIPT, reference(recorded), error="access_denied")
            self.assertEqual(await self.call(self.a, flow.RECEIPT, reference(recorded)), receipt)
            with self.assertRaises(ValueError):
                self.home.ledger.import_batch(Batch(*original.scope, 2, (), previous=1), now=NOW)
            self.home.ledger.import_batch(Batch(*original.scope, 2, (PAY, REPAIR)), now=NOW)
            for adult in self.home.adults:
                self.assertEqual((await self.call(adult, DASHBOARD))["remainder"], 170000)
            self.assertEqual(await self.approve(self.a, recorded), receipt)
            self.assertEqual(self.home.ledger.revision, 5)
        self.assertEqual(original.revision, 3)

    async def test_revoked_session_cannot_confirm_after_review(self):
        self.home.start()
        async with self.connected():
            review = await self.prepare(self.a, PENDING)
            token = self.home.sign(self.a)
            with closing(sqlite3.connect(self.store.path)) as connection:
                connection.execute("UPDATE sessions SET revoked_at=? WHERE id=?",
                                   (NOW.isoformat(), str(self.a.session_id)))
                connection.commit()
            self.assertEqual(await self.status(token), 403)
            await self.call(self.b, flow.REVIEW, reference(review), error="access_denied")
            self.assertEqual((await self.call(self.b, DASHBOARD))["remainder"], 250000)
            self.assertEqual(self.home.ledger.revision, 2)

    def test_reject_tampered_unknown_and_occupied_recovery(self):
        self.home.start()
        source = self.home.ledger.path
        path, dest = self.root / "sealed", self.root / "restored"
        key = os.urandom(32)
        inventory = backup(source, path, key)
        with self.assertRaises(FileExistsError):
            backup(source, path, key)
        with self.assertRaises(FileExistsError):
            restore(path, source, key, inventory, now=NOW)
        for invalid in (replace(inventory, scope_digest="0"*64), replace(inventory, revision=100),
                        replace(inventory, checkpoint=0), replace(inventory, image_sha256="0"*64)):
            with self.assertRaises(ValueError):
                restore(path, dest, key, invalid, now=NOW)
        with self.assertRaises(ValueError):
            restore(path, dest, os.urandom(32), inventory, now=NOW)
        path.write_bytes(path.read_bytes()[:-1])
        with self.assertRaises(ValueError):
            restore(path, dest, key, inventory, now=NOW)
        self.assertFalse(dest.exists())
        with closing(sqlite3.connect(source)) as db:
            db.execute("PRAGMA user_version=999")
        with self.assertRaises(ValueError):
            backup(source, dest, key)
        self.assertFalse(dest.exists())

    def test_operator_commands_use_separate_private_files(self):
        archives = self.root / "archives"
        archives.mkdir()
        self.home.start()
        key = self.root / "backup.key"
        key.write_bytes(os.urandom(32))
        key.chmod(0o600)
        archive = archives / "pilot.bcgfinance"
        inventory = self.root / "inventory.json"
        restored = self.root / "verified.sqlite"

        def run(action, source, dest, expected):
            result = subprocess.run([sys.executable, "-B", "-m", "home_mcp_server.finance.recovery",
                                     action, str(source), str(dest), "--key-file", str(key),
                                     "--inventory-file", str(inventory)], capture_output=True, text=True,
                                    timeout=30, check=False)
            self.assertEqual(result.returncode, expected, result.stderr)
            self.assertNotIn(str(self.root), result.stdout + result.stderr)

        run("backup", self.home.ledger.path, archive, 0)
        run("restore", archive, restored, 0)
        run("restore", archive, restored, 1)
        self.assertEqual(set(archives.iterdir()), {archive})
        self.assertNotIn(self.home.ledger.household, inventory.read_text(encoding="utf-8"))

    def refresh(self, rows, knowledge):
        # Only this fixture import has an owner context. No credential lookup or live transport.
        with patch.dict(os.environ, {"HOME_MCP_PROFILE": "owner", "HOME_MCP_YNAB_SCOPE_FILE": SCOPE}, clear=True):
            wire = Mock(side_effect=[page("accounts", knowledge, account()), page("transactions", knowledge, *rows),
                                     page("scheduled_transactions", knowledge)])
            reader = YnabFinanceClient("plan-1", SETTINGS, wire)
            FinanceImporter(reader, self.home.ledger, self.rules).refresh(now=self.home.now)
            self.assertEqual(wire.call_count, 3)

    async def test_synced_ledger_first_paycheck_and_read_only_refresh(self):
        from home_mcp_server.integrations.ynab.finance_sync import SyncWorker, load_config
        from tests.integrations.ynab.test_finance_sync import Response, settings

        sync = self.root / "sync.json"
        sync.write_text(json.dumps(dict(mode="read-only", household=self.home.ledger.household, plan="plan-1",
                                        since=FIRST.isoformat(), accounts=["checking"], expense_categories=["optional"],
                                        payroll=[], payroll_payees=["employer"], coverage={}, forecasts={},
                                        interval_minutes=15)), encoding="utf-8")
        env = dict(HOME_MCP_PROFILE="owner", HOME_MCP_YNAB_SCOPE_FILE=SCOPE, HOME_MCP_FINANCE_SYNC="read-only")
        with patch.dict(os.environ, env, clear=True):
            config = load_config(sync)
            worker = SyncWorker(sync, self.root, config, clock=lambda: self.home.now)
        self.home.ledger = worker.ledger
        self.config.update(scope_digest=config.binding)
        self.write()
        with self.assertRaises(ValueError):
            self.app(from_disk=True)  # Never attach a ledger before the first import.

        opener = Mock()
        def tick(*responses):
            opener.open.side_effect = [Response(*r) for r in responses]
            with patch.dict(os.environ, env, clear=True), \
                    patch("home_mcp_server.integrations.ynab.client.configured_pat", return_value="mock-token"), \
                    patch("home_mcp_server.integrations.ynab.finance_reads.build_opener", return_value=opener):
                return worker.tick().status

        pay = transaction("pay", 3000000, date=FIRST.isoformat(), category_id=None, payee_id="employer")
        self.assertEqual(tick(settings(), page("accounts", 1, account()), page("transactions", 1, pay),
                              page("scheduled_transactions", 1)), "synced")
        self.write(scope_digest="0" * 64)
        with self.assertRaises(ValueError):
            self.app(from_disk=True)
        self.write()
        async with self.connected(from_disk=True):
            plan = await self.call(self.a, flow.PLAN)
            self.assertEqual(plan["payroll"], [dict(payday=FIRST.isoformat(), net_pay=3000000)])
            await self.change(self.a, dict(kind="open_period", **plan["payroll"][0], next_payday=NEXT.isoformat(),
                                           adjustments=0, opening_reserves=[], protected=[dict(key="bills", amount=1800000)],
                                           essentials=[dict(key="food", amount=600000)], allowances=[]))
        self.write(mode="read-only")
        async with self.connected(changes=False, from_disk=True):
            self.assertEqual((await self.call(self.b, DASHBOARD))["remainder"], 600000)
            self.assertEqual(await self.status(self.home.sign(self.denied)), 403)
            self.home.now += timedelta(minutes=15)
            self.assertEqual(tick(settings(), page("accounts", 2), page("transactions", 2, transaction()),
                                  page("scheduled_transactions", 2)), "synced")
            self.assertEqual((await self.call(self.a, DASHBOARD))["remainder"], 520000)
            self.home.now += timedelta(minutes=15)
            self.assertEqual(tick((503, b"")), "refresh_failed")
            self.assertIsNone((await self.call(self.b, DASHBOARD))["remainder"])

    async def test_two_periods_without_pwa(self):
        self.assertFalse(any(k == "family_pwa" or k.startswith("family_pwa.") for k in sys.modules))
        self.rules = ImportRules(self.home.ledger.household, "plan-1", FIRST, frozenset({"checking"}),
                                 frozenset({"optional"}), frozenset({"pay1", "pay2"}))
        store = Ledger(self.root / "periods", household=self.rules.household, source=self.rules.source, plan="plan-1")
        self.home.ledger = store
        self.config.update(scope_digest=digest(store.scope))
        self.write()
        for index, adult in enumerate(self.home.adults):
            if index:
                store = Ledger(self.root / "second", household=self.rules.household, source=self.rules.source,
                               plan="plan-1")
                self.home.ledger = store
            self.home.now = NOW
            other = self.home.adults[1-index]
            rows = [transaction("pay1", 3000000, date=FIRST.isoformat(), category_id=None),
                    transaction("a", -350000)]
            self.refresh(rows, 1)
            async with self.connected():
                template = dict(kind="open_period", net_pay=3000000, adjustments=0, opening_reserves=[],
                                protected=[dict(key="bills", amount=1800000)],
                                essentials=[dict(key="food", amount=600000)],
                                allowances=[dict(key=k, amount=100000) for k in ("dining", "fun")])
                await self.change(adult, dict(template, payday=FIRST.isoformat(), next_payday=NEXT.isoformat()))
                day = await self.call(adult, DASHBOARD)
                self.assertEqual(day["remainder"], 250000)
                args = {"revision": day["revision"]}
                self.assertEqual((await self.call(adult, EXPLAIN, args))["posted_total"], 350000)
                preview = await self.call(adult, PREVIEW, dict(args, currency="USD", amount=100000))
                self.assertEqual(preview["after"], 150000)
                await self.change(adult, dict(kind="set_obligation", key="bills", amount=1790000))
                await self.change(adult, dict(kind="set_estimate", key="food", amount=610000))
                await self.change(adult, dict(kind="transfer", source="fun", target="dining", amount=10000))
                cancelled = await self.prepare(adult, DEFER)
                await self.call(adult, flow.CANCEL, reference(cancelled))
                await self.call(adult, flow.REVIEW, reference(cancelled), error="access_denied")
                proposal = await self.prepare(adult, DEFER)
                ref = reference(proposal)
                await self.call(other, flow.CONFIRM, ref, error="access_denied")
                await self.call(adult, flow.CONFIRM, ref, error="approval_required")
                receipt = await self.approve(adult, proposal)
                self.assertEqual(await self.approve(adult, proposal), receipt)
                self.assertEqual(await self.call(adult, flow.RECEIPT, ref), receipt)
                self.home.now = NOW + timedelta(days=5)
                rows.append(transaction("pay2", 3000000, date=NEXT.isoformat(), category_id=None))
                self.refresh(rows, 2)
                split = [dict(key="trip", amount=150000), dict(key="rain", amount=100000)]
                await self.change(adult, dict(kind="close", goals=split))
                plan = await self.call(adult, flow.PLAN)
                self.assertEqual(len(plan["deferred"]), 1)
                await self.change(adult, dict(template, payday=NEXT.isoformat(), next_payday=END.isoformat()))
                await self.change(adult, dict(kind="resolve_deferred", item_id=plan["deferred"][0]["item_id"]))
                await self.change(adult, PENDING)
                rows.append(transaction("b", -80000, date=NEXT.isoformat()))
                self.refresh(rows, 3)
                self.assertIsNone((await self.call(adult, DASHBOARD))["remainder"])
                pending = (await self.call(adult, flow.PLAN))["pending"][0]
                await self.change(adult, dict(kind="match_pending", pending_id=pending["pending_id"],
                                              candidate=pending["candidates"][0]["candidate"]))
                self.home.now = NOW + timedelta(days=19)
                self.assertEqual(await self.status(self.home.sign(adult)), 403)
                adult = self.store.context_for_login(f"member{index}@example.test", now=self.home.now)
                self.refresh(rows, 4)
                await self.change(adult, dict(kind="close", goals=[]))
                statement = await self.call(adult, flow.STATEMENT, {"payday": NEXT.isoformat()})
                self.assertEqual(statement["remainder"], 520000)
            first = PeriodCheck(FIRST, NEXT, 3000000, 0, {"a": 350000}, 1790000, 350000, 610000, 250000,
                                {"trip": 150000, "rain": 100000}, {"carry:bills": 1790000})
            second = PeriodCheck(NEXT, END, 3000000, 0, {"b": 80000}, 1800000, 80000, 600000, 520000,
                                 {}, {"carry:bills": 3590000})
            inputs = dict(scope_digest=digest(store.scope), checkpoint=4)
            difference = compare_two(store, (first, replace(second, posted={"other": 80000})), **inputs)
            self.assertEqual(difference, ("period_2.posted",))
            self.assertEqual(compare_two(store, (first, second), **inputs), ())
            self.assertEqual(compare_two(store, (first, second), **dict(inputs, checkpoint=3)), ("refresh_required",))
            rows[-1] = transaction("b", -90000, date=NEXT.isoformat())
            self.refresh(rows, 5)
            self.assertIn("period_2.late_adjustment", compare_two(store, (first, second), **dict(inputs, checkpoint=5)))

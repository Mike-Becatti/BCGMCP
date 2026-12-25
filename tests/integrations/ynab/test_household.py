"""Synthetic owner-only household policies and two-period rehearsals."""
from dataclasses import replace
from datetime import timedelta
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

from home_mcp_server.finance.reconcile import Entry, reconcile
from home_mcp_server.integrations.finance.calculation import Line, PayPeriod, calculate
from home_mcp_server.integrations.ynab.finance_policy import project
from home_mcp_server.integrations.ynab.finance_reads import _merge
from home_mcp_server.integrations.ynab.finance_replay import rehearsal_config, replay, run
from home_mcp_server.integrations.ynab.finance_sync import SyncWorker, load_config, parse_config
from tests.integrations.ynab.test_finance_reads import (
    CANARY, NOW, SCOPE, START, account, page, split, transaction,
)
from tests.integrations.ynab.test_finance_sync import Response, settings


def purchase(key, amount, category="food", **options):
    return transaction(key, amount, category_id=category, **options)


def transfer(target, cat=None):
    return (purchase("from", -150000, cat, transfer_account_id=target, transfer_transaction_id="to"),
            purchase("to", 150000, None, account_id=target, transfer_account_id="checking",
                     transfer_transaction_id="from"))


class HouseholdTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(dir=os.environ.get("TEMP") if os.name == "nt" else None)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "input.json"
        env = patch.dict(os.environ, dict(HOME_MCP_PROFILE="owner", HOME_MCP_FINANCE_SYNC="read-only",
                                         HOME_MCP_YNAB_SCOPE_FILE=SCOPE, HOME_MCP_SKIP_LOCAL_ENV_FILE="1",
                                         YNAB_PAT="mock-owner-only"), clear=True)
        env.start()
        self.addCleanup(env.stop)
        for name in ("socket.getaddrinfo", "socket.create_connection", "socket.socket.connect"):
            guard = patch(name, side_effect=AssertionError("no external access"))
            mock = guard.start()
            self.addCleanup(guard.stop)
            self.addCleanup(mock.assert_not_called)
        self.accounts = [account(type="checking"), account("card", type="creditCard"),
                         account("loan", on_budget=False, type="mortgage")]
        self.bank = {r.key: r for r in _merge(page("accounts", 1, *self.accounts)[1], "plan-1",
                                             "accounts", None, None).rows}
        self.pay = [purchase("pay" + str(i), 1000000, None, payee_id="shared",
                             date=(START + timedelta(days=14 * i)).isoformat()) for i in range(3)]
        deposits = {row["id"]: dict(account="checking", date=row["date"], amount=row["amount"], confirmed=True)
                    for row in self.pay}
        self.policy = dict(deposits=deposits, loans={"loan": "rent"}, business=["work"],
                           reimbursements=["project"], review=["uncertain"], matches={}, other_credits=[])
        self.raw = dict(mode="read-only", household=str(uuid4()), plan="plan-1", since=START.isoformat(),
                        accounts=["checking", "card"], expense_categories=["optional"], payroll=[], payroll_payees=[],
                        coverage={"rent": "bills"}, forecasts={"food": "groceries"}, interval_minutes=15,
                        policy=self.policy)
        self.draft = dict(self.raw, mode="rehearsal", template=dict(protected={"bills": 100000},
                          essentials={"groceries": 50000}, opening_reserves={}))

    def image(self, *rows):
        return _merge(page("transactions", 2, *self.pay, *rows)[1], "plan-1", "transactions", START, None)

    def entries(self, *rows):
        rules = parse_config(self.raw).rules
        return {e.key: e for e in project(rules, self.bank, self.image(*rows).rows)}

    def simulate(self, *rows):
        return replay(*rehearsal_config(self.draft), self.bank, self.image(*rows))["periods"]

    def test_only_exact_confirmed_payroll(self):
        other = purchase("bonus", 1000000, None, payee_id="shared")
        entries = self.entries(other)
        self.assertEqual(entries["pay0"].kind, "payroll")
        self.assertEqual(entries["bonus"].kind, "unclassified")
        self.policy["deposits"]["pay0"]["confirmed"] = False
        self.assertEqual(self.entries()["pay0"].kind, "unclassified")
        self.assertIsNone(self.simulate()[0]["remainder"])

    def test_payroll_must_still_match_evidence(self):
        original = self.pay[0]
        for change in [dict(account_id="card"), dict(date="2026-05-02"), dict(amount=999999),
                       dict(approved=False), dict(cleared="uncleared")]:
            self.pay[0] = dict(original, **change)
            self.assertEqual(self.entries()["pay0"].kind, "unclassified")
            with self.assertRaises(ValueError):
                self.simulate()
        self.pay.pop(0)
        with self.assertRaises(ValueError):
            self.simulate()

    def test_scope_and_ambiguous_config(self):
        binding = parse_config(self.raw).binding
        self.policy["other_credits"] = ["interest"]
        self.assertNotEqual(binding, parse_config(self.raw).binding)
        for change in [dict(other_credits=["pay0"]), dict(review=["food"]), dict(business=["work", "work"]),
                       dict(loans={"checking": "rent"}), dict(loans={"loan": "unknown"}),
                       dict(matches={"credit": {"charge": True}}), dict(extra=True)]:
            with self.assertRaises(ValueError):
                parse_config(dict(self.raw, policy=dict(self.policy, **change)))
        with self.assertRaises(ValueError):
            parse_config(dict(self.raw, payroll_payees=["shared"]))

    def test_card_and_paired_loan(self):
        self.assertEqual([self.entries(*transfer("card"))[key].kind for key in ("from", "to")],
                         ["card_payment", "card_payment"])
        entries = self.entries(*transfer("loan", "rent"))
        self.assertNotIn("to", entries)
        self.assertEqual(entries["from"].coverage, (Line("bills", 150000),))
        self.assertEqual(entries["from"].kind, "expense")
        self.assertEqual(self.entries(*transfer("loan", "optional"))["from"].kind, "unclassified")

    def test_invalid_pair_never_disappears(self):
        out, incoming = transfer("card")
        for change in [dict(amount=140000), dict(transfer_transaction_id="missing"),
                       dict(approved=False), dict(date="2026-05-09")]:
            first, _ = self.simulate(out, dict(incoming, **change))
            self.assertIn("unresolved_expense", first["reasons"])
            self.assertEqual(first["card_settlements"], 0)
        self.assertEqual(self.entries(out)["from"].kind, "unclassified")
        self.bank["loan"] = replace(self.bank["loan"], kind="otherAsset")
        self.assertEqual(self.entries(*transfer("loan", "rent"))["from"].kind, "unclassified")

    def test_partial_coverage_forecast_overruns_and_carry(self):
        charges = [purchase("a", -50000, "rent"), purchase("b", -90000, "rent"),
                   purchase("g", -60000)]
        first, _ = self.simulate(*charges)
        self.assertEqual((first["uncovered"], first["remainder"], first["remaining_estimates"]), (100000, 800000, 0))
        self.assertEqual(first, self.simulate(*reversed(charges))[0])
        first, second = self.simulate(purchase("next", -240000, "rent", date="2026-05-15"))
        self.assertEqual(first["carry"], 100000)
        self.assertEqual((second["uncovered"], second["carry"], second["remainder"]), (40000, 0, 810000))

    def test_refund_restores_opening_reserve_first(self):
        template = PayPeriod(payday=START, next_payday=START + timedelta(days=14), as_of=START,
                             net_pay=1000000, protected=(Line("bills", 100000),),
                             opening_reserves=(Line("carry:bills", 50000),))
        entries = self.entries(purchase("bill", -200000, "rent"))
        entries["refund"] = Entry("refund", START + timedelta(days=10), "refund", 30000, original="bill")
        result = calculate(reconcile(template, "pay0", entries, {}, {}, mapped=True)[0])
        self.assertEqual(result.remaining_reserves, (Line("carry:bills", 30000),))
        self.assertEqual(result.breakdown.uncovered, 50000)

    def test_business_and_partial_many_to_many_links(self):
        a, b = purchase("a", -80000, "work"), purchase("b", -20000, "work")
        c, d = purchase("c", 70000, "work"), purchase("d", 20000, "work")
        first, _ = self.simulate(a, b, c, d)
        self.assertIsNone(first["remainder"])
        self.assertEqual(first["uncovered"], 100000)
        self.policy["matches"] = {"c": {"a": 50000, "b": 20000}, "d": {"a": 20000}}
        first, _ = self.simulate(a, b, c, d)
        self.assertEqual(first["applied_credits"], 90000)
        self.assertEqual(first["uncovered"], 10000)
        self.assertEqual(first["remainder"], 840000)
        self.assertEqual(first["pools"]["business"], dict(debits=100000, credits=90000))

    def test_wrong_cross_pool_overpayment_or_missing_purchase_requires_review(self):
        self.policy["matches"] = {"c": {"a": 50000}}
        credit = purchase("c", 50000, "project")
        for items in [[], [purchase("a", -50000, "work")], [purchase("a", -45000, "project")],
                      [purchase("a", -50000, "project", date="2026-05-11")]]:
            self.assertEqual(self.entries(credit, *items)["c"].kind, "unclassified")
        self.assertIsNone(self.simulate(purchase("q", -20000, "uncertain"))[0]["remainder"])

    def test_unresolved_period_or_deficit_never_frees_next_paycheck(self):
        for item in (purchase("large", -1200000, "optional"), purchase("other", -30000, "unmapped")):
            first, second = self.simulate(item)
            self.assertEqual(first["signed_change"], 1000000 + item["amount"])
            self.assertIn("prior_period_unreconciled", second["reasons"])
            self.assertIsNone(second["remainder"])
        self.assertFalse(first["debit_ids_match"])

    def test_reviewed_non_payroll_credit_cannot_release_business_spending(self):
        self.policy["other_credits"] = ["ordinary", "work-credit"]
        first, _ = self.simulate(purchase("ordinary", 50000, None))
        self.assertEqual(first["remainder"], 850000)
        self.assertEqual(first["other_inflows"], 50000)
        first, _ = self.simulate(purchase("work-credit", 50000, "work"))
        self.assertIsNone(first["remainder"])

    def test_split_child_and_late_credit_restore_original_period(self):
        item = purchase("purchase", -50000, None, subtransactions=[split("a", -30000, category_id="project"),
                                                                  split("b", -20000)])
        self.policy["matches"] = {"c": {"a": 30000}}
        credit = purchase("c", 30000, "project", date="2026-05-21")
        first, second = self.simulate(item, credit)
        self.assertEqual((first["debit_count"], first["uncovered"], first["applied_credits"]), (2, 20000, 30000))
        self.assertTrue(first["debit_ids_match"])
        self.assertEqual(second["applied_credits"], 0)

    def test_owner_replay_does_not_enable_sync_or_write_ledger(self):
        self.path.write_text(json.dumps(self.draft), encoding="utf-8")
        with self.assertRaises(ValueError):
            load_config(self.path)
        with patch("home_mcp_server.integrations.ynab.finance_reads.build_opener") as opener:
            wire = opener.return_value.open
            wire.side_effect = [Response(*r) for r in (settings(), page("accounts", 1, *self.accounts),
                                                       page("transactions", 2, *self.pay))]
            result = run(self.path, self.root)
            self.assertEqual(len(result["periods"]), 2)
            self.assertTrue(all(c.args[0].get_method() == "GET" for c in wire.call_args_list))
            self.assertEqual(wire.call_count, 3)
            with self.assertRaises(FileExistsError):
                run(self.path, self.root)
            self.assertEqual(wire.call_count, 3)
        self.assertNotIn(CANARY, json.dumps(result))
        self.assertFalse(list(self.root.glob("*.sqlite3")))
        with patch.dict(os.environ, HOME_MCP_PROFILE="family"), self.assertRaises(PermissionError):
            run(self.path, self.root)

    def test_live_worker_keeps_dashboard_current_after_overrun(self):
        self.path.write_text(json.dumps(self.raw), encoding="utf-8")
        worker = SyncWorker(self.path, self.root, load_config(self.path), clock=lambda: NOW)
        with patch("home_mcp_server.integrations.ynab.finance_reads.build_opener") as opener:
            opener.return_value.open.side_effect = [Response(*r) for r in (
                settings(), page("accounts", 1, *self.accounts),
                page("transactions", 2, *self.pay, *transfer("loan", "rent"), purchase("g", -60000)),
                page("scheduled_transactions", 1))]
            self.assertEqual(worker.tick().status, "synced")
        template = PayPeriod(payday=START, next_payday=START + timedelta(days=14), as_of=START,
                             net_pay=1000000, protected=(Line("bills", 100000),),
                             essentials=(Line("groceries", 50000),))
        worker.ledger.open_period(template, "pay0", actor="test", revision=1, now=NOW)
        result = worker.ledger.snapshot(START, NOW.date()).result
        self.assertEqual(result.remainder, 790000)
        self.assertFalse(worker.ledger.needs_full_refresh)

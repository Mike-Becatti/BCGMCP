"""Synthetic May paycheck scenarios from docs/finance/acceptance-tests.md."""
from dataclasses import FrozenInstanceError, replace
from datetime import date, datetime
import unittest

from home_mcp_server.integrations.finance.calculation import (
    Breakdown, Expense, Line, PayPeriod, calculate, preview_purchase,
    revise_estimate, transfer_allowance,
)


USD = 1_000


def baseline():
    return PayPeriod(
        payday=date(2026, 5, 1), next_payday=date(2026, 5, 15), as_of=date(2026, 5, 10),
        net_pay=3000 * USD,
        protected=(Line("bills", 1200 * USD), Line("giving", 300 * USD),
                   Line("savings", 200 * USD), Line("contribution", 100 * USD)),
        essentials=(Line("groceries", 300 * USD), Line("fuel", 200 * USD),
                    Line("supplies", 100 * USD)),
        allowances=(Line("dining", 100 * USD), Line("leisure", 150 * USD)),
    )


def repair_period():
    return replace(
        baseline(), opening_reserves=(Line("vehicle", 850 * USD),),
        expenses=(Expense("repair", 1200 * USD, coverage=(Line("vehicle", 850 * USD),)),),
    )


def balances(lines):
    return {line.key: line.amount for line in lines}


class AcceptanceTests(unittest.TestCase):
    def test_A1_repair_with_opening_reserve(self):
        before = calculate(baseline())
        self.assertEqual(before.status, "available")
        self.assertEqual(before.remainder, 600 * USD)
        self.assertEqual(before.days_remaining, 5)
        self.assertEqual(before.breakdown, Breakdown(3000 * USD, 0, 1800 * USD, 0, 0, 600 * USD))
        after = calculate(repair_period())
        self.assertEqual(after.remaining_reserves, (Line("vehicle", 0),))
        self.assertEqual(after.breakdown.uncovered, 350 * USD)
        self.assertEqual(after.remainder, 250 * USD)

    def test_A2_towels_preview_only(self):
        actual = repair_period()
        preview = preview_purchase(actual, Expense("towels", 100 * USD))
        self.assertEqual(preview.remainder, 150 * USD)
        self.assertEqual(calculate(actual).remainder, 250 * USD)
        self.assertEqual(actual, repair_period())

    def test_A3_paid_bill_reduces_hold_only(self):
        bill = Expense("utility", 200 * USD, coverage=(Line("bills", 200 * USD),))
        result = calculate(replace(baseline(), expenses=(bill,)))
        self.assertEqual(balances(result.remaining_holds)["bills"], 1000 * USD)
        self.assertEqual(result.breakdown.protected, 1800 * USD)
        self.assertEqual(result.breakdown.uncovered, 0)
        self.assertEqual(result.remainder, 600 * USD)

    def test_A4_new_contribution_is_charged_once(self):
        repair = Expense("repair", 125 * USD, coverage=(Line("contribution", 100 * USD),))
        result = calculate(replace(baseline(), expenses=(repair,)))
        self.assertEqual(balances(result.remaining_holds)["contribution"], 0)
        self.assertEqual(result.breakdown.uncovered, 25 * USD)
        self.assertEqual(result.remainder, 575 * USD)

    def test_A5_forecast_consumption_and_revision(self):
        food = Expense("food", 75 * USD, forecast_use=(Line("groceries", 75 * USD),))
        period = replace(baseline(), expenses=(food,))
        result = calculate(period)
        self.assertEqual(result.breakdown.uncovered, 75 * USD)
        self.assertEqual(result.breakdown.remaining_essentials, 525 * USD)
        self.assertEqual(balances(result.remaining_estimates)["groceries"], 225 * USD)
        self.assertEqual(result.remainder, 600 * USD)
        revised = calculate(revise_estimate(period, "groceries", 265 * USD))
        self.assertEqual(revised.breakdown.remaining_essentials, 565 * USD)
        self.assertEqual(revised.remainder, 560 * USD)
        self.assertEqual(calculate(period), result)

    def test_A6_optional_allowance_transfer(self):
        original = baseline()
        moved = transfer_allowance(original, "dining", "leisure", 50 * USD)
        self.assertEqual(balances(moved.allowances), {"dining": 50 * USD, "leisure": 200 * USD})
        self.assertEqual(sum(balances(moved.allowances).values()), 250 * USD)
        self.assertEqual(calculate(moved).remainder, 600 * USD)
        self.assertEqual(original, baseline())

    def test_A7_pending_replaced_by_posted(self):
        purchase = Expense("purchase", 80 * USD, pending=True)
        pending = calculate(replace(baseline(), expenses=(purchase,)))
        posted = calculate(replace(baseline(), expenses=(replace(purchase, pending=False),)))
        self.assertEqual(pending.breakdown.uncovered_pending, 80 * USD)
        self.assertEqual(pending.breakdown.uncovered_posted, 0)
        self.assertEqual(posted.breakdown.uncovered_pending, 0)
        self.assertEqual(posted.breakdown.uncovered_posted, 80 * USD)
        self.assertEqual(pending.remainder, 520 * USD)
        self.assertEqual(posted.remainder, 520 * USD)

    def test_A8_signed_shortfall(self):
        result = calculate(replace(baseline(), expenses=(Expense("optional", 650 * USD),)))
        self.assertEqual(result.status, "shortfall")
        self.assertEqual(result.remainder, -50 * USD)
        self.assertEqual(result.shortfall, 50 * USD)

    def test_A9_review_suppresses_headline(self):
        for reason, change in (
            ("missing_payroll", {"net_pay": None}),
            ("stale_input", {"stale": True}),
            ("ambiguous_match", {"ambiguous_match": True}),
            ("period_expired", {"as_of": date(2026, 5, 15)}),
            ("incomplete_input", {"incomplete": True}),
            ("unresolved_expense", {"unresolved_expense": True}),
        ):
            with self.subTest(reason=reason):
                period = replace(baseline(), **change)
                for result in (calculate(period), preview_purchase(period, Expense("test", USD))):
                    self.assertEqual(result.status, "review")
                    self.assertEqual(result.reasons, (reason,))
                    self.assertIsNone(result.remainder)
                    self.assertIsNone(result.shortfall)

    def test_A10_zero_then_one_milliunit_short(self):
        period = replace(baseline(), expenses=(Expense("exact", 600 * USD),))
        exact = calculate(period)
        self.assertEqual((exact.status, exact.remainder, exact.shortfall), ("available", 0, 0))
        extra = calculate(replace(period, expenses=period.expenses + (Expense("extra", 1),)))
        self.assertEqual((extra.status, extra.remainder, extra.shortfall), ("shortfall", -1, 1))

    def test_A11_reject_malformed_inputs(self):
        period = baseline()
        for label, change in (
            ("empty period", {"next_payday": period.payday}),
            ("reversed dates", {"payday": date(2026, 5, 16)}),
            ("early as-of", {"as_of": date(2026, 4, 30)}),
            ("timestamp", {"as_of": datetime(2026, 5, 10)}),
            ("duplicate fund", {"opening_reserves": (Line("bills", 1),)}),
            ("duplicate allocation", {"protected": (Line("same", 1), Line("same", 2))}),
            ("duplicate expense", {"expenses": (Expense("same", 1), Expense("same", 2))}),
            ("missing fund", {"expenses": (Expense("e", 1, (Line("other", 1),)),)}),
            ("mutable facts", {"expenses": []}),
            ("malformed flag", {"stale": 0}),
        ):
            with self.subTest(case=label), self.assertRaises(ValueError):
                calculate(replace(period, **change))
        with self.assertRaisesRegex(ValueError, "exceed expense"):
            Expense("e", 5, coverage=(Line("bills", 6),))
        with self.assertRaisesRegex(ValueError, "exceed expense"):
            Expense("e", 5, coverage=(Line("bills", 4),), forecast_use=(Line("fuel", 2),))
        for invalid in (-1, 1.0, True, False):
            for make in (lambda n: Expense("e", n), lambda n: Line("bills", n),
                         lambda n: replace(period, net_pay=n), lambda n: revise_estimate(period, "fuel", n),
                         lambda n: transfer_allowance(period, "dining", "leisure", n)):
                with self.subTest(amount=invalid, constructor=make), self.assertRaises(ValueError):
                    make(invalid)
        for invalid in (True, 1.0):
            with self.assertRaises(ValueError):
                replace(period, adjustments=invalid)


class InvariantTests(unittest.TestCase):
    def test_repeatable_immutable_and_order_independent(self):
        shares = (Line("vehicle", 500 * USD), Line("contribution", 60 * USD))
        first = Expense("repair", 600 * USD, coverage=shares)
        second = Expense("parts", 375 * USD, coverage=(Line("vehicle", 350 * USD),), pending=True)
        period = replace(repair_period(), expenses=(first, second))
        original_hash = hash(period)
        result = calculate(period)
        self.assertEqual(result, calculate(period))
        self.assertEqual(original_hash, hash(period))
        with self.assertRaises(FrozenInstanceError):
            period.expenses[0].amount = 0
        reordered = replace(period, protected=period.protected[::-1],
                            expenses=(second, replace(first, coverage=shares[::-1])))
        self.assertEqual(result, calculate(reordered))
        self.assertEqual(result.remainder, 535 * USD)
        remaining = balances(result.remaining_reserves + result.remaining_holds)
        for fund in period.opening_reserves + period.protected:
            spent = sum(s.amount for e in period.expenses for s in e.coverage if s.key == fund.key)
            self.assertEqual(fund.amount, remaining[fund.key] + spent)
        covered = sum(s.amount for e in period.expenses for s in e.coverage)
        self.assertEqual(covered + result.breakdown.uncovered, sum(e.amount for e in period.expenses))

    def test_cumulative_overdraw_and_invalid_transfers(self):
        for field, key in (("coverage", "contribution"), ("forecast_use", "supplies")):
            expenses = tuple(Expense(name, 60 * USD, **{field: (Line(key, 60 * USD),)})
                             for name in ("first", "second"))
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "balance exceeded"):
                calculate(replace(baseline(), expenses=expenses))
        with self.assertRaisesRegex(ValueError, "balance exceeded"):
            preview_purchase(repair_period(), Expense("parts", 1, coverage=(Line("vehicle", 1),)))
        for target, amount in (("unknown", 1), ("dining", 1), ("leisure", 101 * USD)):
            with self.subTest(target=target), self.assertRaises(ValueError):
                transfer_allowance(baseline(), "dining", target, amount)

    def test_signed_adjustments_and_local_date_boundaries(self):
        period = replace(baseline(), as_of=date(2026, 5, 1), adjustments=-1)
        self.assertEqual(calculate(period).days_remaining, 14)
        self.assertEqual(calculate(period).remainder, 600 * USD - 1)
        self.assertEqual(calculate(replace(period, adjustments=1)).remainder, 600 * USD + 1)
        expired = calculate(replace(period, as_of=date(2026, 5, 20), stale=True, net_pay=None))
        self.assertEqual(expired.days_remaining, 0)
        self.assertEqual(expired.reasons, ("missing_payroll", "period_expired", "stale_input"))
        self.assertIsNone(expired.remainder)

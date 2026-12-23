"""Private, offline reconciliation of two consecutive USD periods. No provider calls."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date
import json

from .ledger import Ledger
from .reconcile import digest, identifier, integer


@dataclass(frozen=True, repr=False)
class PeriodCheck:
    """Independent expectations after removing transfers, duplicates and matched pending rows."""
    payday: date
    next_payday: date
    net_pay: int
    adjustments: int
    posted: dict[str, int]  # provider expense ID -> net debit magnitude after attributed credits
    protected: int
    uncovered_posted: int
    remaining_essentials: int
    remainder: int
    goals: dict[str, int]
    carried: dict[str, int]

    def __post_init__(self):
        if type(self.payday) is not date or type(self.next_payday) is not date or self.next_payday <= self.payday:
            raise ValueError("invalid_period")
        integer(self.adjustments)
        integer(self.remainder)
        if any(integer(v) < 0 for v in (self.net_pay, self.protected, self.uncovered_posted, self.remaining_essentials)):
            raise ValueError("invalid_amount")
        for items in (self.posted, self.goals, self.carried):
            if type(items) is not dict or any(not identifier(k) or integer(v) < 0 for k, v in items.items()):
                raise ValueError("invalid_items")


def compare_two(ledger: Ledger, periods: tuple[PeriodCheck, PeriodCheck], *, scope_digest: str,
                checkpoint: int) -> tuple[str, ...]:
    """Return discrepancy categories only. An empty result does not attest live acceptance."""
    if (len(periods) != 2 or periods[0].next_payday != periods[1].payday
            or ledger.scope[3] != "USD" or digest(ledger.scope) != scope_digest):
        raise ValueError("comparison_scope_mismatch")
    problems = []
    with ledger._session() as (db, state):
        if state["stale"] or state["checkpoint"] != integer(checkpoint):
            problems.append("refresh_required")
        for n, expected in enumerate(periods, 1):
            start = expected.payday.isoformat()
            prefix = f"period_{n}."
            row = db.execute("SELECT snapshot FROM statements WHERE household=? AND payday=?",
                             (ledger.household, start)).fetchone()
            if not row:
                problems.append(prefix + "missing_statement")
                continue
            if db.execute("SELECT 1 FROM adjustments WHERE household=? AND payday=?",
                          (ledger.household, start)).fetchone():
                problems.append(prefix + "late_adjustment")
            snapshot = json.loads(row[0])
            period, result = snapshot["period"], snapshot["result"]
            expenses = period["expenses"]
            if result["reasons"] or any(item["pending"] for item in expenses):
                problems.append(prefix + "review_required")
            actual = {field: result["breakdown"][field] for field in (
                "net_pay", "adjustments", "protected", "uncovered_posted", "remaining_essentials")}
            actual.update(
                next_payday=date.fromisoformat(period["next_payday"]),
                remainder=result["remainder"],
                posted={item["key"].removeprefix("posted:"): item["amount"] for item in expenses},
                goals=snapshot["allocation"]["goals"],
                carried=dict(db.execute("""SELECT fund,sum(amount) FROM ledger_entries
                    WHERE household=? AND payday=? AND kind!='goal' GROUP BY fund HAVING sum(amount)>0""",
                                        (ledger.household, start))),
            )
            problems.extend(prefix + field for field, value in actual.items() if value != getattr(expected, field))
    return tuple(problems)

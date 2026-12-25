"""Normalized facts and deterministic reconstruction of a paycheck."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict, dataclass, replace
from datetime import date
import hashlib
import json

from ..integrations.finance.calculation import Expense, Line, Lines, PayPeriod


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(value) -> str:
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def identifier(value: str) -> str:
    if type(value) is not str or not value or value.strip() != value or len(value) > 128:
        raise ValueError("invalid_identifier")
    return value


def integer(value: int) -> int:
    if type(value) is not int or abs(value) >= 2**63:
        raise ValueError("invalid_integer")
    return value


@dataclass(frozen=True, slots=True)
class Entry:
    """Signed milliunits. Only split children and ordinary expenses consume funds."""

    key: str
    posted: date
    kind: str
    amount: int
    parent: str | None = None
    original: str | None = None
    coverage: Lines = ()
    forecast_use: Lines = ()
    deleted: bool = False

    def __post_init__(self):
        identifier(self.key)
        integer(self.amount)
        if type(self.posted) is not date or type(self.deleted) is not bool:
            raise ValueError("invalid_entry")
        if self.kind not in ("payroll", "expense", "split", "refund", "transfer", "card_payment",
                             "other_credit", "repayment", "contribution", "unclassified"):
            raise ValueError("invalid_kind")
        if self.parent is not None:
            identifier(self.parent)
            if self.kind != "expense" or self.parent == self.key:
                raise ValueError("invalid_parent")
        if self.original is not None:
            identifier(self.original)
            if self.kind != "refund" or self.original == self.key:
                raise ValueError("invalid_refund")
        if self.kind in ("payroll", "refund", "other_credit", "repayment", "contribution") and self.amount <= 0:
            raise ValueError("invalid_credit")
        if self.kind in ("expense", "split") and self.amount >= 0:
            raise ValueError("invalid_debit")
        if self.kind == "expense":
            Expense(self.key, -self.amount, self.coverage, self.forecast_use)
        elif self.coverage != () or self.forecast_use != ():
            raise ValueError("unexpected_funding")

    def record(self):
        return dict(asdict(self), posted=self.posted.isoformat())


@dataclass(frozen=True, slots=True)
class Batch:
    """A missing predecessor denotes a complete snapshot, including omissions."""

    household: str
    source: str
    plan: str
    currency: str
    checkpoint: int
    entries: tuple[Entry, ...]
    previous: int | None = None

    def __post_init__(self):
        if integer(self.checkpoint) < 0 or (self.previous is not None
                                            and not 0 <= integer(self.previous) < self.checkpoint):
            raise ValueError("invalid_checkpoint")
        if type(self.entries) is not tuple or any(type(e) is not Entry for e in self.entries):
            raise ValueError("invalid_batch")
        if len({e.key for e in self.entries}) != len(self.entries):
            raise ValueError("duplicate_entry")


def active_entries(entries: dict[str, Entry]) -> dict[str, Entry]:
    """A parent tombstone suppresses its children even in a delta-only import."""
    active = {}
    totals = defaultdict(int)
    for key, entry in entries.items():
        if entry.deleted:
            continue
        if entry.parent:
            parent = entries.get(entry.parent)
            if parent is None or parent.kind != "split" or parent.posted != entry.posted:
                raise ValueError("invalid_split_parent")
            if parent.deleted:
                continue
            totals[entry.parent] += entry.amount
        active[key] = entry
    for entry in active.values():
        if entry.kind == "split" and totals[entry.key] != entry.amount:
            raise ValueError("split_total_mismatch")
    return active


def _expense(entry: Entry, refund: int, reserves: set[str]) -> Expense:
    # Restore opening money first, then current holds, then forecast spending.
    # Unallocated discretionary spending is the last part to be credited.
    if refund > -entry.amount:
        raise ValueError("refund_exceeds_purchase")
    credit = refund

    def net(lines):
        nonlocal credit
        remaining = []
        for line in lines:
            restored = min(line.amount, credit)
            credit -= restored
            if line.amount > restored:
                remaining.append(Line(line.key, line.amount - restored))
        return tuple(remaining)

    coverage = net(sorted(entry.coverage, key=lambda s: (s.key not in reserves, s.key)))
    forecast = net(sorted(entry.forecast_use, key=lambda s: s.key))
    return Expense("posted:" + entry.key, -entry.amount - refund, coverage, forecast)


def _claim(lines, balances, *, carry=False):
    """Cap a mapped request before applying refunds. Unknown funds still fail closed."""
    shares = []
    for line in lines:
        keys = [line.key]
        if carry and "carry:" + line.key in balances:
            keys.insert(0, "carry:" + line.key)
        if not any(key in balances for key in keys):
            raise ValueError("unknown_mapped_fund")
        remaining = line.amount
        for key in keys:
            used = min(remaining, balances.get(key, 0))
            if used:
                shares.append(Line(key, used))
                remaining -= used
    return tuple(shares)


def reconcile(template: PayPeriod, payroll_id: str, entries: dict[str, Entry], pending, matches, *, mapped=False):
    """Return the assigned snapshot and evidence digest, independent of import order."""
    start, end = template.payday, template.next_payday
    payroll = entries.get(payroll_id)
    if payroll and (payroll.kind != "payroll" or payroll.posted != start):
        payroll = None
    expenses = []
    repayments = contributions = 0
    disputed = False
    unresolved = False
    assigned = {}
    for pending_id, entry_id in matches.items():
        item = pending[pending_id]
        posted = entries.get(entry_id)
        if (posted and posted.kind == "expense" and -posted.amount == item["amount"]
                and posted.posted >= date.fromisoformat(item["purchased"])):
            assigned[entry_id] = item["payday"]
        elif item["payday"] == start.isoformat():
            unresolved = True

    refunds = defaultdict(int)
    evidence = []
    for row in entries.values():
        if row.kind != "refund":
            continue
        original = entries.get(row.original)
        if original and original.kind == "expense" and original.posted <= row.posted:
            refunds[original.key] += row.amount
            effective = date.fromisoformat(assigned[original.key]) if original.key in assigned else original.posted
            if start <= effective < end:
                evidence.append(row)
        elif start <= row.posted < end:
            evidence.append(row)
            unresolved = True

    for key, item in pending.items():
        if matches.get(key) in assigned or item["payday"] != start.isoformat():
            continue
        expenses.append(Expense("pending:" + key, item["amount"], pending=True))
        # An amount match is a suggestion only, including across a payday.
        if any(e.kind == "expense" and e.key not in assigned and -e.amount == item["amount"]
               and e.posted >= date.fromisoformat(item["purchased"]) for e in entries.values()):
            disputed = True

    reserves = {line.key for line in template.opening_reserves}
    funds = {line.key: line.amount for line in template.opening_reserves + template.protected}
    estimates = {line.key: line.amount for line in template.essentials}
    for entry in sorted(entries.values(), key=lambda item: (item.posted, item.key)):
        if entry.kind == "refund":
            continue
        if entry.key in assigned:
            if assigned[entry.key] != start.isoformat():
                continue
        elif not start <= entry.posted < end:
            continue
        evidence.append(entry)
        if entry.kind == "expense":
            if mapped:
                entry = replace(entry, coverage=_claim(entry.coverage, funds, carry=True),
                                forecast_use=_claim(entry.forecast_use, estimates))
            expense = _expense(entry, refunds[entry.key], reserves)
            if mapped:
                for line in expense.coverage:
                    funds[line.key] -= line.amount
                for line in expense.forecast_use:
                    estimates[line.key] -= line.amount
            expenses.append(expense)
        elif entry.kind == "repayment":
            repayments += entry.amount
        elif entry.kind == "contribution":
            contributions += entry.amount
        elif entry.kind == "unclassified" or (entry.kind == "payroll" and entry != payroll):
            unresolved = True

    snapshot = replace(template, net_pay=payroll.amount if payroll else None,
                       repayment_total=integer(repayments), contribution_total=integer(contributions),
                       expenses=tuple(sorted(expenses, key=lambda item: item.key)),
                       ambiguous_match=disputed, unresolved_expense=unresolved)
    return snapshot, digest([e.record() for e in sorted(evidence, key=lambda e: e.key)])

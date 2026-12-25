"""Private household decisions. No provider writes, name matching or family registration."""
from __future__ import annotations

from collections import Counter
from dataclasses import asdict, dataclass
from datetime import date

from ...finance.reconcile import Entry, digest, integer
from ..finance.calculation import Line
from .finance_reads import _date, _key


@dataclass(frozen=True, repr=False)
class Deposit:
    key: str
    account: str
    posted: date
    amount: int
    confirmed: bool

    def matches(self, tx):
        return (self.key == tx.key and self.account == tx.account_id and self.posted == tx.posted
                and self.amount == tx.amount and tx.amount > 0 and tx.approved
                and tx.cleared in ("cleared", "reconciled") and not tx.parts
                and not tx.transfer_account_id and not tx.transfer_id)


@dataclass(frozen=True, repr=False)
class Policy:
    deposits: tuple[Deposit, ...]
    loans: tuple[tuple[str, str], ...]
    business: tuple[str, ...]
    reimbursements: tuple[str, ...]
    review: tuple[str, ...]
    # Each approved credit can pay several purchases. Never infer links from amounts.
    matches: tuple[tuple[str, tuple[tuple[str, int], ...]], ...]
    other_credits: tuple[str, ...]

    @classmethod
    def parse(cls, obj):
        def ids(values):
            if type(values) is not list or len(values) > 1000 or len(set(values)) != len(values):
                raise ValueError
            return tuple(sorted(_key(v) for v in values))

        def mapping(value):
            if type(value) is not dict or len(value) > 1000:
                raise ValueError
            return sorted((_key(k), v) for k, v in value.items())

        if type(obj) is not dict or set(obj) != set(cls.__annotations__):
            raise ValueError
        deposits = []
        for key, info in mapping(obj["deposits"]):
            if (type(info) is not dict or set(info) != {"account", "date", "amount", "confirmed"}
                    or type(info["confirmed"]) is not bool or integer(info["amount"]) <= 0):
                raise ValueError
            deposits.append(Deposit(key, _key(info["account"]), _date(info["date"]),
                                    info["amount"], info["confirmed"]))
        loans = tuple((k, _key(v)) for k, v in mapping(obj["loans"]))
        links = []
        for credit, allocations in mapping(obj["matches"]):
            pairs = tuple(mapping(allocations))
            if not pairs or any(k == credit or integer(v) <= 0 for k, v in pairs):
                raise ValueError
            links.append((credit, pairs))
        return cls(tuple(deposits), loans, ids(obj["business"]), ids(obj["reimbursements"]),
                   ids(obj["review"]), tuple(links), ids(obj["other_credits"]))

    def validate(self, rules, categories):
        if (not self.deposits or rules.payroll or rules.payroll_payees
                or any(d.account not in rules.accounts or d.posted < rules.since for d in self.deposits)
                or any(k in rules.accounts or v not in categories for k, v in self.loans)):
            raise ValueError("invalid_household_scope")
        for key in self.business + self.reimbursements + self.review:
            if key in categories:
                raise ValueError("overlapping_category")
            categories.add(key)
        credits = [d.key for d in self.deposits] + list(self.other_credits) + list(dict(self.matches))
        if len(credits) != len(set(credits)):
            raise ValueError("conflicting_credit")

    def binding(self):
        values = asdict(self)
        values["deposits"] = [dict(asdict(d), posted=d.posted.isoformat()) for d in self.deposits]
        return digest(values)


def _paired(tx, rows):
    mate = rows.get(tx.transfer_id)
    return (mate is not None and tx.approved and mate.approved and tx.amount != 0
            and not tx.parts and not mate.parts and tx.account_id != tx.transfer_account_id
            and mate.transfer_id == tx.key and mate.account_id == tx.transfer_account_id
            and mate.transfer_account_id == tx.account_id and mate.posted == tx.posted
            and mate.amount == -tx.amount)


def project(rules, accounts, transactions):
    """Normalize an entire merged image, including counterparties outside the selection."""
    policy = rules.policy
    loans = dict(policy.loans)
    deposits = {d.key: d for d in policy.deposits}
    coverage, forecasts = dict(rules.coverage), dict(rules.forecasts)
    external = set(policy.business + policy.reimbursements)
    review = set(policy.review)
    rows = {tx.key: tx for tx in transactions}
    if (len(rows) != len(transactions) or not rules.accounts <= accounts.keys()
            or any(not accounts[k].on_budget or accounts[k].closed for k in rules.accounts)):
        raise ValueError("invalid_household_image")
    expenses, credits, result = {}, {}, []

    def expense(part, tx, parent=None):
        cat = part.category_id
        if (cat not in rules.expense_categories and cat not in coverage and cat not in forecasts
                and cat not in external and cat not in review):
            return None
        return Entry(part.key, tx.posted, "expense", part.amount, parent=parent,
                     coverage=(Line(coverage[cat], -part.amount),) if cat in coverage else (),
                     forecast_use=(Line(forecasts[cat], -part.amount),) if cat in forecasts else ())

    for tx in transactions:
        if tx.account_id not in rules.accounts:
            continue

        def record(kind):
            result.append(Entry(tx.key, tx.posted, kind, tx.amount))

        if not tx.approved:
            record("unclassified")
        elif tx.key in deposits:
            d = deposits[tx.key]
            record("payroll" if d.confirmed and d.matches(tx) else "unclassified")
        elif tx.transfer_account_id or tx.transfer_id:
            dest = tx.transfer_account_id
            if not _paired(tx, rows):
                record("unclassified")
            elif dest in rules.accounts:
                kinds = {accounts[tx.account_id].kind, accounts[dest].kind}
                record("card_payment" if "creditCard" in kinds else "transfer")
            elif (tx.amount < 0 and dest in loans and tx.category_id == loans[dest]
                  and dest in accounts and not accounts[dest].on_budget
                  and accounts[dest].kind in ("mortgage", "autoLoan", "studentLoan", "personalLoan",
                                              "medicalDebt", "otherDebt")):
                result.append(expense(tx, tx))
            else:
                record("unclassified")
        elif any(p.transfer_account_id or p.amount * tx.amount <= 0 for p in tx.parts or (tx,)):
            record("unclassified")
        elif tx.amount > 0:
            for part in tx.parts or (tx,):
                credits[part.key] = (part, tx)
        else:
            parts = tx.parts or (tx,)
            items = [expense(p, tx, tx.key if tx.parts else None) for p in parts]
            if None in items:
                record("unclassified")
                continue
            if tx.parts:
                record("split")
            result.extend(items)
            for p in parts:
                expenses[p.key] = (p, tx)
                if p.category_id in review:
                    # Count the charge in full while withholding a spendable headline.
                    result.append(Entry("review:" + digest(p.key), tx.posted, "unclassified", 0))

    links = dict(policy.matches)
    allocated = Counter()
    for credit, pairs in policy.matches:
        if credit in credits:
            for key, amount in pairs:
                allocated[key] += amount
    for key, (part, tx) in credits.items():
        pairs = links.get(key, ())
        if key in policy.other_credits and part.category_id not in external:
            # A reviewed, unrelated inflow contributes nothing to payroll or expense recovery.
            result.append(Entry(key, tx.posted, "other_credit", part.amount))
            continue
        valid = sum(amount for _, amount in pairs) == part.amount and all(
            original in expenses and expenses[original][1].posted <= tx.posted
            and expenses[original][0].category_id == part.category_id
            and allocated[original] <= -expenses[original][0].amount for original, amount in pairs)
        if not valid:
            result.append(Entry(key, tx.posted, "unclassified", part.amount))
            continue
        for original, amount in pairs:
            result.append(Entry("link:" + digest([key, original]), tx.posted, "refund", amount, original=original))
    return tuple(result)

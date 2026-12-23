"""Owner-side fixture import. No background jobs, account discovery or MCP registration."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime

from ...finance.ledger import Ledger
from ...finance.reconcile import Batch, Entry, digest, identifier
from .client import UpstreamError
from .finance_reads import Account, Collection, Schedule, Transaction, YnabFinanceClient


@dataclass(frozen=True, slots=True, repr=False)
class ImportRules:
    """Explicit decisions for one synthetic USD ledger. No matching on display names."""

    household: str
    plan: str
    since: date
    accounts: frozenset[str]
    expense_categories: frozenset[str]
    payroll: frozenset[str]

    def __post_init__(self):
        identifier(self.household)
        identifier(self.plan)
        if type(self.since) is not date or not self.accounts:
            raise ValueError("Invalid finance scope.")
        for keys in (self.accounts, self.expense_categories, self.payroll):
            if type(keys) is not frozenset:
                raise ValueError("Immutable finance decisions required.")
            for key in keys:
                identifier(key)

    @property
    def source(self):
        # Never reinterpret a narrower history or a changed scope as a full replacement.
        return "ynab-fixture:" + digest([self.since.isoformat(), sorted(self.accounts),
                                         sorted(self.expense_categories), sorted(self.payroll)])


@dataclass(frozen=True, slots=True, repr=False)
class _Snapshot:
    accounts: Collection[Account]
    transactions: Collection[Transaction]
    schedules: Collection[Schedule]


def _normalize(tx: Transaction, rules: ImportRules) -> tuple[Entry, ...]:
    """Keep uncertain purchases and credits visible as review blockers."""
    def entry(kind):
        return Entry(tx.key, tx.posted, kind, tx.amount)

    if not tx.approved:
        return (entry("unclassified"),)
    if tx.transfer_account_id:
        internal = tx.transfer_account_id in rules.accounts and tx.transfer_account_id != tx.account_id
        return (entry("transfer" if internal else "unclassified"),)
    if tx.key in rules.payroll:
        return (entry("payroll" if tx.amount > 0 and not tx.parts else "unclassified"),)
    if tx.amount >= 0:
        return (entry("unclassified"),)
    if tx.parts:
        if any(part.amount >= 0 or part.transfer_account_id or part.category_id not in rules.expense_categories
               for part in tx.parts):
            return (entry("unclassified"),)
        children = tuple(Entry(p.key, tx.posted, "expense", p.amount, parent=tx.key) for p in tx.parts)
        return (entry("split"), *children)
    return (entry("expense" if tx.category_id in rules.expense_categories else "unclassified"),)


class FinanceImporter:
    """Refresh private projections independently, then commit one complete transaction image."""

    def __init__(self, client: YnabFinanceClient, ledger: Ledger, rules: ImportRules):
        self._client = client
        self._ledger = ledger
        self._rules = rules
        self._last: _Snapshot | None = None
        self._check_scope()

    def _check_scope(self):
        rules = self._rules
        if (self._client.plan != rules.plan
                or self._ledger.scope != (rules.household, rules.source, rules.plan, "USD")):
            raise PermissionError("Finance ledger access denied.")

    def refresh(self, *, now: datetime) -> int:
        self._check_scope()
        rules, prior = self._rules, self._last
        try:
            snapshot = _Snapshot(
                self._client.accounts(prior.accounts if prior else None),
                self._client.transactions(rules.since, prior.transactions if prior else None),
                self._client.scheduled_transactions(prior.schedules if prior else None),
            )
            accounts = {a.key: a for a in snapshot.accounts.rows}
            if (not rules.accounts <= accounts.keys() or not all(accounts[k].on_budget for k in rules.accounts)
                    or any(tx.account_id not in accounts for tx in snapshot.transactions.rows)
                    or any(item.account_id not in accounts for item in snapshot.schedules.rows)):
                raise ValueError("Missing account")
            entries = tuple(entry for tx in snapshot.transactions.rows if tx.account_id in rules.accounts
                            for entry in _normalize(tx, rules))
            batch = Batch(rules.household, rules.source, rules.plan, "USD",
                          snapshot.transactions.knowledge, entries)
            self._check_scope()
            revision = self._ledger.import_batch(batch, now=now)
        except (UpstreamError, ValueError):
            # Never publish a partially updated set of collections or reuse a failed cursor.
            self._last = None
            self._ledger.mark_stale(now=now)
            raise UpstreamError("YNAB finance refresh failed. Full refresh required.") from None
        self._last = snapshot
        return revision

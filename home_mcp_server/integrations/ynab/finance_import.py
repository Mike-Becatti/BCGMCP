"""Owner-side publication of a scoped YNAB image. No MCP registration."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime

from ...finance.ledger import Ledger
from ...finance.reconcile import Batch, Entry, digest, identifier
from ..finance.calculation import Line
from .client import UpstreamError
from .finance_policy import Policy, project
from .finance_reads import (
    Account, AuthorizationFailed, Collection, LiveFinanceClient, RateLimited, Schedule, Transaction,
    YnabFinanceClient,
)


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
class LiveRules(ImportRules):
    """An explicit selection of IDs, bound to a different ledger from every fixture."""

    payroll_payees: frozenset[str] = frozenset()
    coverage: tuple[tuple[str, str], ...] = ()
    forecasts: tuple[tuple[str, str], ...] = ()
    policy: Policy | None = None

    def __post_init__(self):
        ImportRules.__post_init__(self)
        if type(self.payroll_payees) is not frozenset or not (self.payroll or self.payroll_payees or self.policy):
            raise ValueError("Payroll selection required.")
        for key in self.payroll_payees:
            identifier(key)
        categories = set(self.expense_categories)
        for mapping in (self.coverage, self.forecasts):
            if type(mapping) is not tuple:
                raise ValueError("Immutable mappings required.")
            for category, fund in mapping:
                identifier(fund)
                if identifier(category) in categories:
                    raise ValueError("Each category needs exactly one treatment.")
                categories.add(category)
        if self.policy is not None:
            self.policy.validate(self, categories)

    @property
    def source(self):
        scope = [self.since.isoformat(), sorted(self.accounts), sorted(self.expense_categories),
                 sorted(self.payroll), sorted(self.payroll_payees), sorted(self.coverage), sorted(self.forecasts)]
        if self.policy is not None:
            scope.append(self.policy.binding())
        return "ynab-live:" + digest(scope)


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
    if (tx.key in rules.payroll or
            (isinstance(rules, LiveRules) and tx.amount > 0 and tx.payee_id in rules.payroll_payees)):
        return (entry("payroll" if tx.amount > 0 and not tx.parts else "unclassified"),)
    if tx.amount >= 0:
        return (entry("unclassified"),)
    coverage = dict(rules.coverage) if isinstance(rules, LiveRules) else {}
    forecasts = dict(rules.forecasts) if isinstance(rules, LiveRules) else {}
    expenses = []
    for part in tx.parts or (tx,):
        category = part.category_id
        if (part.amount >= 0 or part.transfer_account_id or
                (category not in rules.expense_categories and category not in coverage and category not in forecasts)):
            return (entry("unclassified"),)
        expenses.append(Entry(part.key, tx.posted, "expense", part.amount, parent=tx.key if tx.parts else None,
                              coverage=(Line(coverage[category], -part.amount),) if category in coverage else (),
                              forecast_use=(Line(forecasts[category], -part.amount),) if category in forecasts else ()))
    return (entry("split"), *expenses) if tx.parts else tuple(expenses)


def read_image(client, rules, prior=None):
    """Read and validate all collections before publishing anything to disk or memory."""
    if client.live != isinstance(rules, LiveRules) or client.plan != rules.plan:
        raise PermissionError("Finance scope mismatch.")
    if client.live:
        client.check_currency()
    snapshot = _Snapshot(
        client.accounts(prior.accounts if prior else None),
        client.transactions(rules.since, prior.transactions if prior else None),
        client.scheduled_transactions(prior.schedules if prior else None),
    )
    accounts = {a.key: a for a in snapshot.accounts.rows}
    if (not rules.accounts <= accounts.keys() or not all(accounts[k].on_budget for k in rules.accounts)
            or (client.live and any(accounts[k].closed for k in rules.accounts))
            or any(tx.account_id not in accounts for tx in snapshot.transactions.rows)
            or any(item.account_id not in accounts for item in snapshot.schedules.rows)):
        raise ValueError("Missing account")
    if isinstance(rules, LiveRules) and rules.policy is not None:
        entries = project(rules, accounts, snapshot.transactions.rows)
    else:
        entries = tuple(entry for tx in snapshot.transactions.rows if tx.account_id in rules.accounts
                        for entry in _normalize(tx, rules))
    batch = Batch(rules.household, rules.source, rules.plan, "USD",
                  snapshot.transactions.knowledge, entries)
    return snapshot, batch


class FinanceImporter:
    """Refresh private projections independently, then commit one complete transaction image."""

    def __init__(self, client: YnabFinanceClient | LiveFinanceClient, ledger: Ledger, rules: ImportRules):
        self._client = client
        self._ledger = ledger
        self._rules = rules
        self._last: _Snapshot | None = None
        self._check_scope()

    def _check_scope(self):
        rules = self._rules
        if (self._client.live != isinstance(rules, LiveRules) or self._client.plan != rules.plan
                or self._ledger.scope != (rules.household, rules.source, rules.plan, "USD")):
            raise PermissionError("Finance ledger access denied.")

    def refresh(self, *, now: datetime, full: bool = False) -> int:
        self._check_scope()
        rules, prior = self._rules, None if full else self._last
        try:
            snapshot, batch = read_image(self._client, rules, prior)
            # Recheck the plan and current owner switch immediately before publication.
            self._check_scope()
            revision = self._ledger.import_batch(batch, now=now, verified_refresh=self._client.live)
        except (AuthorizationFailed, RateLimited, PermissionError):
            self._last = None
            self._ledger.mark_stale(now=now)
            raise
        except (UpstreamError, ValueError):
            # Never publish a partially updated set of collections or reuse a failed cursor.
            self._last = None
            self._ledger.mark_stale(now=now)
            raise UpstreamError("YNAB finance refresh failed. Full refresh required.") from None
        self._last = snapshot
        return revision

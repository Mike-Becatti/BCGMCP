"""Pure paycheck arithmetic. All amounts are integer milliunits in one currency.

Dates are already local to America/New_York. The caller assigns expenses to
periods and replaces matched pending entries before constructing a snapshot.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import date
from typing import Literal


def _amount(value: int) -> None:
    if type(value) is not int or value < 0:
        raise ValueError("Expected nonnegative integer milliunits")


def _identifier(key: str) -> None:
    if type(key) is not str or not key or key != key.strip():
        raise ValueError("Invalid identifier")


@dataclass(frozen=True, slots=True)
class Line:
    key: str
    amount: int

    def __post_init__(self) -> None:
        _identifier(self.key)
        _amount(self.amount)


Lines = tuple[Line, ...]
Status = Literal["available", "shortfall", "review"]


def _balances(lines: Lines) -> dict[str, int]:
    if type(lines) is not tuple or any(type(line) is not Line for line in lines):
        raise ValueError("Expected an immutable tuple of lines")
    balances = {line.key: line.amount for line in lines}
    if len(balances) != len(lines):
        raise ValueError("Duplicate line identifier")
    return balances


def _lines(balances: dict[str, int]) -> Lines:
    return tuple(Line(key, balances[key]) for key in sorted(balances))


@dataclass(frozen=True, slots=True)
class Expense:
    """Coverage draws from funds. Only uncovered spending can use a forecast."""

    key: str
    amount: int
    coverage: Lines = ()
    forecast_use: Lines = ()
    pending: bool = False

    def __post_init__(self) -> None:
        _identifier(self.key)
        _amount(self.amount)
        if type(self.pending) is not bool:
            raise ValueError("Invalid pending flag")
        covered = sum(_balances(self.coverage).values())
        forecast = sum(_balances(self.forecast_use).values())
        if covered + forecast > self.amount:
            raise ValueError("Attributed shares exceed expense")


@dataclass(frozen=True, slots=True, kw_only=True)
class PayPeriod:
    """A normalized snapshot. None means payroll is still unconfirmed."""

    payday: date
    next_payday: date
    as_of: date
    net_pay: int | None
    currency: str = "USD"
    adjustments: int = 0
    protected: Lines = ()
    opening_reserves: Lines = ()
    essentials: Lines = ()
    allowances: Lines = ()
    expenses: tuple[Expense, ...] = ()
    # Informational receipts only. Neither restores expense coverage or increases pay.
    repayment_total: int = 0
    contribution_total: int = 0
    stale: bool = False
    incomplete: bool = False
    ambiguous_match: bool = False
    unresolved_expense: bool = False

    def __post_init__(self) -> None:
        if (any(type(d) is not date for d in (self.payday, self.next_payday, self.as_of))
                or self.payday >= self.next_payday or self.as_of < self.payday):
            raise ValueError("Invalid period dates")
        if (type(self.currency) is not str or len(self.currency) != 3
                or not self.currency.isascii() or not self.currency.isalpha()
                or not self.currency.isupper()):
            raise ValueError("Expected a three-letter currency code")
        if self.net_pay is not None:
            _amount(self.net_pay)
        _amount(self.repayment_total)
        _amount(self.contribution_total)
        if type(self.adjustments) is not int:
            raise ValueError("Expected signed adjustment in integer milliunits")
        if any(type(flag) is not bool for flag in (
            self.stale, self.incomplete, self.ambiguous_match, self.unresolved_expense
        )):
            raise ValueError("Invalid review flag")
        if type(self.expenses) is not tuple or any(type(e) is not Expense for e in self.expenses):
            raise ValueError("Expected an immutable tuple of expenses")
        if len({e.key for e in self.expenses}) != len(self.expenses):
            raise ValueError("Duplicate expense identifier")
        if _balances(self.protected).keys() & _balances(self.opening_reserves).keys():
            raise ValueError("Duplicate funding identifier")
        _balances(self.essentials)
        _balances(self.allowances)


@dataclass(frozen=True, slots=True)
class Breakdown:
    net_pay: int | None
    adjustments: int
    protected: int
    uncovered_posted: int
    uncovered_pending: int
    remaining_essentials: int

    @property
    def uncovered(self) -> int:
        return self.uncovered_posted + self.uncovered_pending


@dataclass(frozen=True, slots=True)
class Result:
    status: Status
    remainder: int | None
    reasons: tuple[str, ...]
    days_remaining: int
    currency: str
    breakdown: Breakdown
    remaining_reserves: Lines
    remaining_holds: Lines
    remaining_estimates: Lines

    @property
    def shortfall(self) -> int | None:
        return None if self.remainder is None else max(0, -self.remainder)


def _draw(balances: dict[str, int], shares: Lines) -> None:
    for share in shares:
        if share.key not in balances:
            raise ValueError("Unknown funding or forecast identifier")
        if share.amount > balances[share.key]:
            raise ValueError("Funding or forecast balance exceeded")
        balances[share.key] -= share.amount


def calculate(period: PayPeriod) -> Result:
    """Compute the signed remainder without inferring matches or funding priorities."""
    funds = _balances(period.protected) | _balances(period.opening_reserves)
    estimates = _balances(period.essentials)
    posted = pending = 0
    for expense in period.expenses:
        _draw(funds, expense.coverage)
        _draw(estimates, expense.forecast_use)
        # Forecast use reduces future needs, but is still spending today.
        uncovered = expense.amount - sum(share.amount for share in expense.coverage)
        if expense.pending:
            pending += uncovered
        else:
            posted += uncovered

    # Paid and unpaid portions of this paycheck's commitments both count.
    breakdown = Breakdown(
        net_pay=period.net_pay,
        adjustments=period.adjustments,
        protected=sum(line.amount for line in period.protected),
        uncovered_posted=posted,
        uncovered_pending=pending,
        remaining_essentials=sum(estimates.values()),
    )
    days = (period.next_payday - period.as_of).days
    reasons = tuple(reason for reason, applies in (
        ("missing_payroll", period.net_pay is None),
        ("period_expired", days <= 0),
        ("stale_input", period.stale),
        ("incomplete_input", period.incomplete),
        ("ambiguous_match", period.ambiguous_match),
        ("unresolved_expense", period.unresolved_expense),
    ) if applies)
    remainder = None
    status: Status = "review"
    if not reasons and period.net_pay is not None:
        remainder = (period.net_pay + period.adjustments - breakdown.protected
                     - breakdown.uncovered - breakdown.remaining_essentials)
        status = "shortfall" if remainder < 0 else "available"
    return Result(
        status=status, remainder=remainder, reasons=reasons, days_remaining=max(0, days),
        currency=period.currency, breakdown=breakdown,
        remaining_reserves=_lines({line.key: funds[line.key] for line in period.opening_reserves}),
        remaining_holds=_lines({line.key: funds[line.key] for line in period.protected}),
        remaining_estimates=_lines(estimates),
    )


def preview_purchase(period: PayPeriod, purchase: Expense) -> Result:
    """Include one hypothetical expense in a separate snapshot."""
    return calculate(replace(period, expenses=period.expenses + (purchase,)))


def transfer_allowance(period: PayPeriod, source: str, target: str, amount: int) -> PayPeriod:
    """Move part of an optional limit without changing essential estimates."""
    _amount(amount)
    _identifier(source)
    _identifier(target)
    limits = _balances(period.allowances)
    if source == target or source not in limits or target not in limits or amount > limits[source]:
        raise ValueError("Invalid allowance transfer")
    limits[source] -= amount
    limits[target] += amount
    return replace(period, allowances=_lines(limits))


def revise_estimate(period: PayPeriod, key: str, remaining: int) -> PayPeriod:
    """Set a new remaining estimate while preserving spending already attributed."""
    _amount(remaining)
    _identifier(key)
    estimates = _balances(period.essentials)
    if key not in estimates:
        raise ValueError("Unknown essential estimate")
    current = _balances(calculate(period).remaining_estimates)
    estimates[key] += remaining - current[key]
    return replace(period, essentials=_lines(estimates))

"""Owner-only rehearsal of two consecutive periods. No ledger writes or approvals."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import timedelta
import json
import os
from pathlib import Path

from ...finance.reconcile import active_entries, integer, reconcile
from ..finance.calculation import Line, PayPeriod, calculate
from .client import UpstreamError
from .finance_policy import contribution_candidates, project
from .finance_reads import LiveFinanceClient
from .finance_sync import _private_directory, _read_config, parse_config


def _lines(values):
    if type(values) is not dict:
        raise ValueError
    return tuple(Line(key, integer(amount)) for key, amount in sorted(values.items()))


def rehearsal_config(obj):
    if not obj or obj.get("mode") != "rehearsal" or "template" not in obj:
        raise ValueError("rehearsal_only")
    raw = obj.copy()
    raw["mode"] = "read-only"
    template = raw.pop("template")
    config = parse_config(raw)
    rules = config.rules
    if (not rules.policy or len(rules.policy.deposits) < 3 or type(template) is not dict
            or set(template) != {"protected", "opening_reserves", "essentials"}):
        raise ValueError("invalid_rehearsal")
    lines = {k: _lines(v) for k, v in template.items()}
    if (set(dict(rules.coverage).values()) - template["protected"].keys()
            or set(dict(rules.forecasts).values()) - template["essentials"].keys()):
        raise ValueError("missing_template_fund")
    return config, lines


def _carry(result):
    balances = Counter({v.key: v.amount for v in result.remaining_reserves})
    for line in result.remaining_holds:
        balances["carry:" + line.key] += line.amount
    return tuple(Line(k, v) for k, v in sorted(balances.items()) if v)


def _period(rules, rows, entries, template, pay, following):
    start, end = pay.posted, following.posted
    period = PayPeriod(payday=start, next_payday=end, as_of=end - timedelta(days=1),
                       net_pay=None, **template)
    # replay() already verified this exact boundary deposit. An unconfirmed
    # payday blocks payroll, but is not a second, unexplained purchase.
    facts = entries if pay.confirmed else {k: v for k, v in entries.items() if k != pay.key}
    period, _ = reconcile(period, pay.key, facts, {}, {}, mapped=True)
    result = calculate(period)
    # Independently index source debits. Never count a split parent, internal
    # settlement, or a second copy of a payment on the tracked loan account.
    expected = {}
    exceptions = []
    pools = {"business": rules.policy.business, "reimbursements": rules.policy.reimbursements}
    totals = {name: {"debits": 0, "credits": 0} for name in pools}
    links = dict(rules.policy.matches)
    decisions = dict(rules.policy.settlements.decisions) if rules.policy.settlements else {}
    cards = loans = other_inflows = signed_change = 0
    for tx in rows.values():
        if tx.account_id not in rules.accounts or not start <= tx.posted < end:
            continue
        signed_change += tx.amount
        if tx.key == pay.key:
            continue
        for part in tx.parts or (tx,):
            item = entries.get(part.key)
            if part.transfer_account_id in rules.accounts:
                if item and item.kind == "card_payment" and part.amount < 0:
                    cards -= part.amount
                if item and item.kind in ("card_payment", "transfer"):
                    continue
            elif part.amount < 0:
                expected[part.key] = -part.amount
                if part.transfer_account_id in dict(rules.policy.loans):
                    loans -= part.amount
            elif part.amount > 0 and not part.transfer_account_id:
                other_inflows += part.amount
            pool = next((name for name, ids in pools.items() if part.category_id in ids), None)
            if pool:
                totals[pool]["debits" if part.amount < 0 else "credits"] += abs(part.amount)
            linked = (part.key in links and item is None and part.amount > 0
                      and tx.approved and all(p.amount > 0 and not p.transfer_account_id for p in tx.parts))
            decision = decisions.get(part.key)
            review = (not decision and not linked and part.category_id in rules.policy.review) or (
                not linked and (item is None or item.kind == "unclassified"))
            if pool or review or decision:
                exceptions.append(dict(id=part.key, date=tx.posted.isoformat(), amount=part.amount,
                                       category=part.category_id, pool=pool, linked=linked,
                                       review=review))
                if decision:
                    exceptions[-1]["settlement"] = decision.kind

    actual = {e.key: -e.amount for e in entries.values()
              if e.kind == "expense" and start <= e.posted < end}
    projected = {item.key.removeprefix("posted:"): item.amount for item in period.expenses}
    credited = Counter()
    for item in entries.values():
        if item.kind == "refund" and item.original in actual:
            credited[item.original] += item.amount
    if projected != {k: amount - credited[k] for k, amount in actual.items()}:
        raise ValueError("expense_reconstruction_mismatch")
    reasons = list(result.reasons)
    if not pay.confirmed or not following.confirmed:
        reasons.append("unconfirmed_boundary")
    if actual != expected:
        reasons.append("source_debit_mismatch")
    if signed_change != pay.amount + other_inflows - sum(expected.values()):
        reasons.append("source_total_mismatch")
    breakdown = result.breakdown
    report = dict(payday=start.isoformat(), next_payday=end.isoformat(), deposit=pay.amount,
                  confirmed=pay.confirmed, source_debits=sum(expected.values()), debit_count=len(expected),
                  debit_ids_match=actual == expected, card_settlements=cards, loan_payments=loans,
                  other_inflows=other_inflows, signed_change=signed_change, applied_credits=sum(credited.values()),
                  pools=totals, protected=breakdown.protected, uncovered=breakdown.uncovered_posted,
                  remaining_estimates=breakdown.remaining_essentials, carry=sum(v.amount for v in _carry(result)),
                  deposit_less_gross_debits=pay.amount - sum(expected.values()),
                  reasons=reasons, remainder=None if reasons else result.remainder,
                  exceptions=sorted(exceptions, key=lambda row: (row["date"], row["id"])))
    if rules.policy.settlements:
        report.update(repayment_total=period.repayment_total, contribution_total=period.contribution_total)
    return report, _carry(result)


def replay(config, template, accounts, transactions):
    """Project only evidence through the last boundary, with no simulated approval or close."""
    rules = config.rules
    deposits = sorted(rules.policy.deposits, key=lambda d: d.posted)
    first, second, end = deposits[-3:]
    rows = {tx.key: tx for tx in transactions.rows if tx.posted <= end.posted}
    if (transactions.plan != rules.plan or transactions.since != rules.since
            or len({d.posted for d in deposits}) != len(deposits)
            or any(d.key not in rows or not d.matches(rows[d.key]) for d in deposits)):
        raise ValueError("recheck_deposit_evidence")
    source = tuple(tx for tx in rows.values() if tx.posted < end.posted)
    image = project(rules, accounts, source)
    entries = active_entries({e.key: e for e in image})
    if len(entries) != len(image):
        raise ValueError("duplicate_evidence")
    periods = []
    opening = template["opening_reserves"]
    for pay, following in ((first, second), (second, end)):
        report, opening = _period(rules, rows, entries, dict(template, opening_reserves=opening), pay, following)
        if periods and (periods[-1]["reasons"] or periods[-1]["remainder"] < 0):
            report["reasons"].append("prior_period_unreconciled")
            report["remainder"] = None
        periods.append(report)
    result = dict(version=1, mode="rehearsal", currency="USD", unit="milliunits",
                  scope_digest=config.binding, checkpoint=transactions.knowledge, periods=periods)
    if rules.policy.settlements:
        result["contribution_candidates"] = contribution_candidates(rules.policy, source, entries)
    return result


def run(path, directory):
    raw = _read_config(path)
    config, template = rehearsal_config(raw)
    _private_directory(directory)
    target = directory / "finance-replay.private.json"
    if os.path.lexists(target):
        raise FileExistsError

    def check():
        if _read_config(path) != raw:
            raise PermissionError

    client = LiveFinanceClient(config.rules.plan, check_config=check)
    client.check_currency()
    accounts = {a.key: a for a in client.accounts().rows}
    transactions = client.transactions(config.rules.since)
    report = replay(config, template, accounts, transactions)
    if client.plan != config.rules.plan:
        raise PermissionError
    with target.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True)
    args = parser.parse_args()
    if os.name == "posix":
        os.umask(0o077)
    try:
        report = run(args.config, args.directory)
        print("review_required" if any(p["reasons"] for p in report["periods"]) else "replay_complete")
        return 0
    except (OSError, ValueError, TypeError, UpstreamError, OverflowError):
        print("replay_unavailable")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

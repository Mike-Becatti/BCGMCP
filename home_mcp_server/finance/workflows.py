"""Transactional local changes. The MCP broker owns identity and authorization."""
from __future__ import annotations

from dataclasses import asdict
from datetime import date, datetime, timedelta
import json
from uuid import uuid4

from ..integrations.finance.calculation import Line, PayPeriod, calculate, revise_estimate, transfer_allowance
from . import workflow_contract as c
from .approval import subject
from .ledger import _utc
from .reconcile import canonical, digest
from .storage import load_entries


def _require(test, code="invalid_input"):
    if not test:
        raise ValueError(code)


def _lines(items):
    return tuple(Line(item.key, item.amount) for item in items)


def _funds(lines):
    return [asdict(line) for line in lines]


def _summary(db, household, row, *, full=False):
    saved = json.loads(row["snapshot"])
    period, result, allocation = saved["period"], saved["result"], saved["allocation"]
    changes = db.execute("""SELECT revised_remainder FROM adjustments WHERE household=? AND payday=?
                            ORDER BY revision DESC""", (household, row["payday"])).fetchall()
    data = dict(payday=row["payday"], next_payday=period["next_payday"], remainder=result["remainder"],
                allocated=allocation["sweep"], adjustments=len(changes))
    if full:
        b = result["breakdown"]
        carried = db.execute("""SELECT fund,sum(amount) FROM ledger_entries WHERE household=? AND payday=?
                                AND kind!='goal' GROUP BY fund HAVING sum(amount)>0 ORDER BY fund""",
                             (household, row["payday"]))
        data.update(version=1, currency="USD", revision=row["revision"], net_pay=b["net_pay"],
                    pay_adjustments=b["adjustments"], protected=b["protected"],
                    uncovered_posted=b["uncovered_posted"], remaining_essentials=b["remaining_essentials"],
                    goals=[dict(key=k, amount=v) for k, v in allocation["goals"].items()],
                    carried=[dict(key=k, amount=v) for k, v in carried],
                    revised_remainder=changes[0][0] if changes else None)
    return data


class Workflows:
    def __init__(self, broker, db, state, actor, now):
        self.broker, self.db, self.state = broker, db, state
        self.actor, self.owner = actor, subject(actor)
        self.store = broker.ledger
        self.hh, self.revision = self.store.household, state["revision"]
        self.now, self.today = now, now.astimezone(broker.zone).date()
        self.day = self.today.isoformat()
        self.stale = state["stale"] or not broker.fresh(state["last_success"], now)
        self.latest = db.execute("""SELECT p.*,s.revision AS closed FROM periods p LEFT JOIN statements s
                                    USING(household,payday) WHERE household=? ORDER BY payday DESC LIMIT 1""",
                                 (self.hh,)).fetchone()
        self.start = self.latest["payday"] if self.latest and not self.latest["closed"] else None

    def _candidates(self, item, entries, matched):
        for entry in entries.values():
            if (entry.kind == "expense" and entry.key not in matched and -entry.amount == item["amount"]
                    and item["purchased"] <= entry.posted.isoformat() <= self.day):
                opaque = digest([self.hh, self.revision, item["pending_id"], entry.key])
                yield entry.key, dict(candidate=opaque, posted=entry.posted.isoformat(), amount=-entry.amount)

    def _pending(self, entries):
        matched = {r[0] for r in self.db.execute("SELECT entry_id FROM matches WHERE household=?", (self.hh,))}
        for row in self.db.execute("""SELECT pending_id,purchased,label,amount FROM pending_entries
                LEFT JOIN matches USING(household,pending_id) WHERE household=? AND payday=? AND entry_id IS NULL
                ORDER BY purchased,pending_id""", (self.hh, self.start)):
            yield dict(row), list(self._candidates(row, entries, matched))

    def plan(self, query):
        _require(self.revision > 0, "no_open_period")
        db, hh = self.db, self.hh
        template = dict(protected=[], essentials=[], allowances=[])
        if self.latest:
            for row in db.execute("""SELECT kind,fund,amount FROM allocations WHERE household=? AND payday=?
                                     ORDER BY fund""", (hh, self.latest["payday"])):
                if row["kind"] in template:
                    template[row["kind"]].append(dict(key=row["fund"], amount=row["amount"]))
        entries = load_entries(db, hh)
        payroll = []
        obligations, reserves, estimates, pending = [], [], [], []
        if self.start:
            period, _ = self.store._current(db, self.state, self.start, self.today)
            result = calculate(period)
            obligations, reserves, estimates = map(_funds, (result.remaining_holds, result.remaining_reserves,
                                                            result.remaining_estimates))
            pending = [dict(item, candidates=[data for _, data in options]) for item, options in self._pending(entries)]
        else:
            payroll = [dict(payday=e.posted.isoformat(), net_pay=e.amount) for e in entries.values()
                       if e.kind == "payroll" and e.posted <= self.today
                       and (not self.latest or self.latest["next_payday"] == e.posted.isoformat())]
        deferred = [dict(kind="defer", **dict(row)) for row in db.execute("""
            SELECT item_id,added,label,category,priority,amount FROM deferred_items
            WHERE household=? AND resolved_at IS NULL ORDER BY added,item_id""", (hh,))]
        goals = [dict(key=k, amount=v) for k, v in db.execute("""
            SELECT fund,sum(amount) FROM ledger_entries WHERE household=? AND kind='goal'
            GROUP BY fund ORDER BY fund""", (hh,))]
        history = db.execute("""SELECT * FROM statements WHERE household=? AND payday<?
                                ORDER BY payday DESC LIMIT 13""", (hh, query.before_payday or "9999-12-31")).fetchall()
        recent = []
        for row in db.execute("""SELECT p.review,r.result FROM proposals p LEFT JOIN receipts r
                                 USING(household,proposal_id) WHERE household=? AND actor=?
                                 ORDER BY p.rowid DESC LIMIT 20""", (hh, self.owner)):
            review = json.loads(row["review"])
            if row["result"] or (review["expires_at"] > _utc(self.now) and review["revision"] == self.revision):
                recent.append(dict(proposal_id=review["proposal_id"], revision=review["revision"],
                                   kind=review["change"]["kind"], applied=bool(row["result"])))
        _require(max(map(len, [payroll, pending, deferred, goals, reserves]), default=0) <= 128, "review_required")
        return dict(version=1, currency="USD", revision=self.revision, as_of=self.day, payday=self.start,
                    next_payday=self.latest["next_payday"] if self.latest else None, stale=bool(self.stale),
                    template=template, payroll=payroll, obligations=obligations, reserves=reserves, estimates=estimates,
                    pending=pending, deferred=deferred, goals=goals, recent=recent, more_history=len(history) > 12,
                    history=[_summary(db, hh, row) for row in history[:12]])

    def _open(self, change):
        _require(not self.start)
        payday = date.fromisoformat(change.payday)
        entries = load_entries(self.db, self.hh)
        deposits = [e for e in entries.values() if e.kind == "payroll" and e.posted == payday]
        _require(len(deposits) == 1 and deposits[0].amount == change.net_pay, "review_required")
        period = PayPeriod(payday=payday, next_payday=date.fromisoformat(change.next_payday),
                           as_of=self.today, net_pay=change.net_pay, adjustments=change.adjustments,
                           protected=_lines(change.protected), essentials=_lines(change.essentials),
                           opening_reserves=_lines(change.opening_reserves), allowances=_lines(change.allowances))
        self.store._open(self.db, self.state, period, deposits[0].key, self.owner, self.revision, self.now)
        opened, _ = self.store._current(self.db, self.state, change.payday, self.today)
        return None, calculate(opened).remainder, "Open the paycheck and freeze these allocations"

    def _allocate(self, period, change):
        if change.kind == "transfer":
            target = transfer_allowance(period, change.source, change.target, change.amount)
            kind, lines = "allowances", target.allowances
        elif change.kind == "set_estimate":
            target = revise_estimate(period, change.key, change.amount)
            kind, lines = "essentials", target.essentials
            if self.store.scope[1].startswith("ynab-live:"):
                # The old estimate capped forecast use. Preserve spending beyond
                # that cap when setting the remaining amount for this paycheck.
                entries = load_entries(self.db, self.hh)
                spent = sum(item.amount for item in period.expenses if not item.pending
                            and any(line.key == change.key for line in
                                    entries[item.key.removeprefix("posted:")].forecast_use))
                lines = (Line(change.key, spent + change.amount),)
        else:
            kind, lines = "protected", (Line(change.key, change.amount),)
            _require(len(period.protected) < 64 or change.key in {x.key for x in period.protected})
        self.db.executemany("""INSERT INTO allocations VALUES (?,?,?,?,?)
            ON CONFLICT(household,payday,kind,fund) DO UPDATE SET amount=excluded.amount""",
            ((self.hh, self.start, kind, line.key, line.amount) for line in lines))

    def _apply(self, change, key):
        kind, db, hh = change.kind, self.db, self.hh
        if kind == "open_period":
            return self._open(change)
        _require(self.start, "no_open_period")
        closing = kind in ("close", "match_pending")
        period, evidence = self.store._current(db, self.state, self.start, self.today, closing_period=closing)
        result = calculate(period)
        before = result.remainder
        _require(before is not None or (kind == "match_pending" and result.reasons == ("ambiguous_match",)),
                 "review_required")
        revision = self.store._advance(db, self.state, self.now, self.owner, kind, key)
        if kind == "close":
            _require(self.today >= period.next_payday, "review_required")
            goals = {g.key: g.amount for g in change.goals}
            _require(len(goals) == len(change.goals) and all(goals.values()))
            details = dict(sweep=sum(goals.values()), goals=goals)
            _, after = self.store._quote(period, kind, details)
            self.store._close(db, period, result, revision, evidence, details)
            return before, after, "Close the period and allocate surplus to local goals"
        if kind == "add_pending":
            db.execute("INSERT INTO pending_entries VALUES (?,?,?,?,?,?)",
                       (hh, key, self.start, self.day, change.label, change.amount))
            summary = "Record this pending purchase once"
        elif kind == "match_pending":
            entries = load_entries(db, hh)
            choices = [(entry, candidate, item) for item, options in self._pending(entries)
                       if item["pending_id"] == change.pending_id for entry, candidate in options
                       if candidate["candidate"] == change.candidate]
            _require(len(choices) == 1)
            entry, candidate, item = choices[0]
            db.execute("INSERT INTO matches VALUES (?,?,?)", (hh, change.pending_id, entry))
            self.store._check_periods(db, entries, revision)
            amount = candidate["amount"]
            dollars = f"${amount // 1000:,}.{amount % 1000:03d}".rstrip("0").rstrip(".")
            summary = (f"Match {item['label']} ({item['purchased']}) to {dollars} posted "
                       f"{candidate['posted']} · {candidate['candidate'][:8]}")
        elif kind == "defer":
            db.execute("INSERT INTO deferred_items VALUES (?,?,?,?,?,?,?,NULL)",
                       (hh, key, self.day, change.label, change.category, change.priority, change.amount))
            summary = "Save this idea for a later payday without spending money"
        elif kind == "resolve_deferred":
            row = db.execute("""SELECT label FROM deferred_items WHERE household=? AND item_id=?
                                AND resolved_at IS NULL""", (hh, change.item_id)).fetchone()
            _require(row)
            db.execute("UPDATE deferred_items SET resolved_at=? WHERE household=? AND item_id=?",
                       (_utc(self.now), hh, change.item_id))
            summary = "Remove from the deferred list without spending money — " + row["label"]
        else:
            self._allocate(period, change)
            summary = {"set_estimate": "Replace the remaining need, preserving past spending",
                       "set_obligation": "Set this paycheck commitment including payments already made",
                       "transfer": "Move an optional allowance without changing essential needs"}[kind]
        updated, _ = self.store._current(db, self.state, self.start, self.today, closing_period=closing)
        actual = calculate(updated)
        _require(actual.remainder is not None or (kind == "match_pending" and actual.reasons == ("ambiguous_match",)),
                 "review_required")
        return before, actual.remainder, summary

    def run(self, name, args, proof):
        db, hh = self.db, self.hh
        if name == c.PLAN:
            return self.plan(args)
        if name == c.STATEMENT:
            row = db.execute("SELECT * FROM statements WHERE household=? AND payday=?", (hh, args.payday)).fetchone()
            _require(row, "no_open_period")
            return _summary(db, hh, row, full=True)
        if name == c.PREPARE:
            self.store._check(self.state, args.revision)
            _require(not self.stale, "review_required")
            key = uuid4().hex
            # Use the identical transaction path for review, undoing every effect including audit.
            db.execute("SAVEPOINT preview")
            before, after, summary = self._apply(args.change, key)
            db.execute("ROLLBACK TO preview")
            db.execute("RELEASE preview")
            data = dict(version=1, **args.model_dump(), proposal_id=key, before=before, after=after,
                        summary=summary, as_of=self.day, expires_at=_utc(self.now + timedelta(minutes=5)))
            data["review_sha256"] = digest(data)
            db.execute("INSERT INTO proposals VALUES (?,?,?,?)", (hh, key, self.owner, canonical(data)))
            return data

        key = args.proposal_id
        row = db.execute("""SELECT p.review,r.result FROM proposals p LEFT JOIN receipts r USING(household,proposal_id)
                            WHERE household=? AND actor=? AND proposal_id=?""", (hh, self.owner, key)).fetchone()
        if not row:
            raise PermissionError
        review = c.Review.model_validate_json(row["review"])
        _require(review.matches_digest(), "review_required")
        _require(review.revision == args.revision, "revision_changed")
        if row["result"]:
            _require(name in (c.RECEIPT, c.CONFIRM), "already_applied")
            return json.loads(row["result"])
        if name == c.RECEIPT:
            raise ValueError("not_applied")
        if name == c.CANCEL:
            db.execute("DELETE FROM proposals WHERE household=? AND proposal_id=?", (hh, key))
            return dict(version=1, currency="USD", revision=self.revision, proposal_id=key, status="cancelled")
        _require(review.expires_at > _utc(self.now) and review.as_of == self.day, "proposal_expired")
        self.store._check(self.state, review.revision)
        _require(not self.stale, "review_required")
        if name == c.REVIEW:
            return review.model_dump()
        _require(name == c.CONFIRM and self.broker.approvals is not None and
                 self.broker.approvals.verifies(self.actor, review.review_sha256, proof), "approval_required")
        before, after, summary = self._apply(review.change, key)
        _require((before, after, summary) == (review.before, review.after, review.summary), "revision_changed")
        receipt = dict(version=1, currency="USD", revision=self.revision + 1, kind=review.change.kind,
                       receipt_id=key, status="applied", remainder=after)
        db.execute("INSERT INTO receipts VALUES (?,?,?)", (hh, key, canonical(receipt)))
        return receipt

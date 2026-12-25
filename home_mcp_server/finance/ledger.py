"""Local-only ledger. Actor IDs come from a trusted caller, never from a tool payload."""
from __future__ import annotations

from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass, replace
from datetime import date, datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from uuid import uuid4

from ..integrations.finance.calculation import Expense, Line, Lines, PayPeriod, Result, calculate, preview_purchase
from .reconcile import Batch, canonical, digest, identifier, integer, reconcile
from .storage import load_entries, migrate, store_entry, transaction


def _utc(now: datetime) -> str:
    if not isinstance(now, datetime) or now.utcoffset() is None:
        raise ValueError("aware_time_required")
    return now.astimezone(timezone.utc).isoformat(timespec="microseconds")


def _day(value: date) -> str:
    if type(value) is not date:
        raise ValueError("local_date_required")
    return value.isoformat()


@dataclass(frozen=True)
class Snapshot:
    revision: int
    checkpoint: int | None
    last_success: str | None
    period: PayPeriod
    result: Result


@dataclass(frozen=True)
class Review:
    proposal_id: str
    operation: str
    revision: int
    payday: str
    as_of: str
    expires_at: str
    before: int
    after: int
    currency: str
    details: str


class Ledger:
    """One SQLite file per immutable household/source/plan binding."""

    def __init__(self, path: Path, *, household: str, source: str, plan: str, currency: str = "USD"):
        self.path = Path(path).absolute()
        self.scope = tuple(identifier(value) for value in (household, source, plan, currency))
        self.household = household
        with transaction(self.path, write=True) as db:
            migrate(db)
            if not db.execute("SELECT 1 FROM source_state").fetchone():
                db.execute("""INSERT INTO source_state(household,source,plan,currency,singleton)
                              VALUES (?,?,?,?,1)""", self.scope)
            self._state(db)

    def _state(self, db):
        row = db.execute("SELECT * FROM source_state").fetchone()
        if not row or tuple(row[k] for k in ("household", "source", "plan", "currency")) != self.scope:
            raise ValueError("scope_mismatch")
        return row

    @contextmanager
    def _session(self, *, write=False):
        with transaction(self.path, write=write) as db:
            yield db, self._state(db)

    @property
    def revision(self):
        with self._session() as (_, state):
            return state["revision"]

    @property
    def needs_full_refresh(self):
        with self._session() as (_, state):
            return bool(state["stale"]) or state["checkpoint"] is None

    @staticmethod
    def _check(state, revision):
        if integer(revision) != state["revision"]:
            raise ValueError("revision_changed")

    def _advance(self, db, state, now, actor, operation, reference):
        revision = state["revision"] + 1
        db.execute("UPDATE source_state SET revision=? WHERE household=?", (revision, self.household))
        db.execute("INSERT INTO audit_events VALUES (?,?,?,?,?,?)",
                   (self.household, revision, _utc(now), identifier(actor), operation, reference))
        return revision

    def import_batch(self, batch: Batch, *, now: datetime, verified_refresh: bool = False) -> int:
        """Publish atomically. A replay alone is not evidence of a fresh provider read."""
        if (batch.household, batch.source, batch.plan, batch.currency) != self.scope:
            raise ValueError("scope_mismatch")
        fingerprint = digest([batch.previous, [e.record() for e in sorted(batch.entries, key=lambda e: e.key)]])
        with self._session(write=True) as (db, state):
            checkpoint = state["checkpoint"]
            if batch.checkpoint == checkpoint:
                if state["batch_digest"] == fingerprint and not state["stale"]:
                    if verified_refresh and batch.previous is None:
                        db.execute("UPDATE source_state SET last_success=? WHERE household=? AND last_success<?",
                                   (_utc(now), self.household, _utc(now)))
                    return state["revision"]
                if not state["stale"] or batch.previous is not None:
                    raise ValueError("checkpoint_conflict")
            if checkpoint is not None and batch.checkpoint < checkpoint:
                raise ValueError("checkpoint_regression")
            if batch.previous is not None and (state["stale"] or batch.previous != checkpoint):
                raise ValueError("full_refresh_required")
            if batch.previous is None:
                db.execute("UPDATE imported_entries SET deleted=1 WHERE household=?", (self.household,))
            for entry in batch.entries:
                store_entry(db, self.household, entry)
            entries = load_entries(db, self.household)
            revision = self._advance(db, state, now, "importer", "import", str(batch.checkpoint))
            self._check_periods(db, entries, revision)
            db.execute("""UPDATE source_state SET checkpoint=?, batch_digest=?, last_success=?, stale=0
                          WHERE household=?""", (batch.checkpoint, fingerprint, _utc(now), self.household))
            return revision

    def mark_stale(self, *, now: datetime):
        """Record a failed sync separately after rollback. Preserve the last successful facts."""
        with self._session(write=True) as (db, state):
            if not state["stale"]:
                db.execute("UPDATE source_state SET stale=1 WHERE household=?", (self.household,))
                self._advance(db, state, now, "importer", "stale", "")

    def _check_periods(self, db, entries, revision):
        for row in db.execute("SELECT payday,next_payday FROM periods WHERE household=?", (self.household,)):
            start = row["payday"]
            last_day = date.fromisoformat(row["next_payday"]) - timedelta(days=1)
            statement = db.execute("SELECT * FROM statements WHERE household=? AND payday=?",
                                   (self.household, start)).fetchone()
            period, evidence = self._period(db, entries, start, last_day)
            try:
                result = calculate(period)
            except ValueError:
                # Invalid coverage must never silently change a closed statement.
                if not statement:
                    raise
                result = None
            if statement:
                latest = db.execute("""SELECT facts_digest FROM adjustments WHERE household=? AND payday=?
                                       ORDER BY revision DESC LIMIT 1""", (self.household, start)).fetchone()
                if evidence != (latest or statement)["facts_digest"]:
                    db.execute("INSERT INTO adjustments VALUES (?,?,?,?,?)",
                               (self.household, start, revision, evidence, result.remainder if result else None))

    def open_period(self, template: PayPeriod, payroll_id: str, *, actor: str, revision: int, now: datetime):
        """Freeze approved allocations. Only the first period accepts opening evidence."""
        with self._session(write=True) as (db, state):
            return self._open(db, state, template, payroll_id, actor, revision, now)

    def _open(self, db, state, template, payroll_id, actor, revision, now):
        if (template.expenses or template.repayment_total or template.contribution_total
                or template.currency != self.scope[3] or template.stale
                or template.as_of >= template.next_payday
                or template.ambiguous_match or template.incomplete or template.unresolved_expense):
            raise ValueError("invalid_template")
        self._check(state, revision)
        entries = load_entries(db, self.household)
        pay = entries.get(identifier(payroll_id))
        if (state["stale"] or not pay or pay.kind != "payroll" or pay.posted != template.payday
                or pay.amount != template.net_pay):
            raise ValueError("payroll_unconfirmed")
        previous = db.execute("""SELECT p.*,s.revision FROM periods p LEFT JOIN statements s
                                 USING(household,payday) WHERE household=? ORDER BY payday DESC LIMIT 1""",
                              (self.household,)).fetchone()
        start = _day(template.payday)
        if previous:
            if (not previous["revision"] or start != previous["next_payday"]
                    or template.opening_reserves or self._has_adjustments(db)):
                raise ValueError("prior_period_unreconciled")
            carry = db.execute("""SELECT fund,sum(amount) FROM ledger_entries
                                  WHERE household=? AND payday=? AND kind!='goal'
                                  GROUP BY fund HAVING sum(amount)>0 ORDER BY fund""",
                               (self.household, previous["payday"]))
            template = replace(template, opening_reserves=tuple(Line(k, v) for k, v in carry))
        db.execute("INSERT INTO periods VALUES (?,?,?,?,?,?)",
                   (self.household, start, _day(template.next_payday), payroll_id,
                    integer(template.adjustments), _utc(now)))
        db.executemany("INSERT INTO allocations VALUES (?,?,?,?,?)", (
            (self.household, start, kind, line.key, integer(line.amount))
            for kind in ("protected", "opening_reserves", "essentials", "allowances")
            for line in getattr(template, kind)
        ))
        period, _ = self._period(db, entries, start, template.as_of)
        calculate(period)
        return self._advance(db, state, now, actor, "open", start)

    def _period(self, db, entries, start, as_of):
        row = db.execute("SELECT * FROM periods WHERE household=? AND payday=?",
                         (self.household, start)).fetchone()
        if not row:
            raise ValueError("unknown_period")
        allocations = {}
        for item in db.execute("SELECT * FROM allocations WHERE household=? AND payday=? ORDER BY fund",
                               (self.household, start)):
            allocations.setdefault(item["kind"], []).append(Line(item["fund"], item["amount"]))
        template = PayPeriod(
            payday=date.fromisoformat(start), next_payday=date.fromisoformat(row["next_payday"]),
            as_of=as_of, currency=self.scope[3], net_pay=None, adjustments=row["adjustments"],
            **{k: tuple(v) for k, v in allocations.items()},
        )
        pending = {p["pending_id"]: p for p in db.execute(
            "SELECT * FROM pending_entries WHERE household=?", (self.household,))}
        matches = dict(db.execute("SELECT pending_id,entry_id FROM matches WHERE household=?", (self.household,)))
        return reconcile(template, row["payroll_id"], entries, pending, matches,
                         mapped=self.scope[1].startswith("ynab-live:"))

    def _has_adjustments(self, db):
        return bool(db.execute("SELECT 1 FROM adjustments WHERE household=? LIMIT 1", (self.household,)).fetchone())

    def _current(self, db, state, start, as_of, *, closing_period=False):
        if db.execute("SELECT 1 FROM statements WHERE household=? AND payday=?", (self.household, start)).fetchone():
            raise ValueError("period_closed")
        entries = load_entries(db, self.household)
        period, evidence = self._period(db, entries, start, as_of)
        if closing_period and as_of >= period.next_payday:
            # Reconcile the final day of the old period without reviving its dashboard.
            period = replace(period, as_of=period.next_payday - timedelta(days=1))
        period = replace(period, stale=bool(state["stale"]), incomplete=self._has_adjustments(db))
        return period, evidence

    def snapshot(self, payday: date, as_of: date) -> Snapshot:
        with self._session() as (db, state):
            period, _ = self._current(db, state, _day(payday), as_of)
            return Snapshot(state["revision"], state["checkpoint"], state["last_success"], period, calculate(period))

    def current_snapshot(self, as_of: date) -> Snapshot | None:
        """Select and read the only open period in the same transaction."""
        with self._session() as (db, state):
            row = db.execute("""SELECT p.payday FROM periods p LEFT JOIN statements s
                                USING(household,payday) WHERE household=? AND p.payday<=?
                                AND s.revision IS NULL ORDER BY p.payday DESC LIMIT 1""",
                             (self.household, _day(as_of))).fetchone()
            if not row:
                return None
            period, _ = self._current(db, state, row["payday"], as_of)
            return Snapshot(state["revision"], state["checkpoint"], state["last_success"], period, calculate(period))

    def match(self, pending_id: str, entry_id: str, *, actor: str, revision: int, now: datetime):
        """A trusted caller explicitly selects a posted entry, never an amount-only auto-match."""
        with self._session(write=True) as (db, state):
            self._check(state, revision)
            item = db.execute("SELECT * FROM pending_entries WHERE household=? AND pending_id=?",
                              (self.household, pending_id)).fetchone()
            entries = load_entries(db, self.household)
            posted = entries.get(entry_id)
            if (state["stale"] or not item or not posted or posted.kind != "expense"
                    or -posted.amount != item["amount"] or _day(posted.posted) < item["purchased"]):
                raise ValueError("invalid_match")
            if db.execute("SELECT 1 FROM statements WHERE household=? AND payday=?",
                          (self.household, item["payday"])).fetchone():
                raise ValueError("period_closed")
            try:
                db.execute("INSERT INTO matches VALUES (?,?,?)", (self.household, pending_id, entry_id))
            except sqlite3.IntegrityError:
                raise ValueError("already_matched") from None
            updated = self._advance(db, state, now, actor, "match", pending_id)
            self._check_periods(db, entries, updated)
            return updated

    def prepare_pending(self, payday: date, as_of: date, amount: int, label: str, *,
                        actor: str, revision: int, now: datetime) -> Review:
        if (not 0 < integer(amount) < 2**53 or len(identifier(label)) > 80
                or any(ord(c) < 32 or ord(c) == 127 for c in label)):
            raise ValueError("invalid_purchase")
        return self._prepare(payday, as_of, actor, revision, now, "add_pending",
                             {"amount": amount, "label": label})

    def prepare_close(self, payday: date, as_of: date, sweep: int, goals: Lines, *,
                      actor: str, revision: int, now: datetime) -> Review:
        if (integer(sweep) < 0 or type(goals) is not tuple
                or any(type(g) is not Line or g.amount <= 0 for g in goals)
                or len({g.key for g in goals}) != len(goals) or sum(g.amount for g in goals) != sweep):
            raise ValueError("invalid_split")
        return self._prepare(payday, as_of, actor, revision, now, "close",
                             {"sweep": sweep, "goals": {g.key: g.amount for g in goals}})

    @staticmethod
    def _quote(period, operation, details):
        result = calculate(period)
        if result.remainder is None:
            raise ValueError("review_required")
        if operation == "add_pending":
            after = preview_purchase(period, Expense("preview", details["amount"], pending=True))
            return result, after.remainder
        if operation != "close" or any(e.pending for e in period.expenses):
            raise ValueError("unreconciled")
        if result.remainder < 0 or details["sweep"] > result.remainder:
            raise ValueError("insufficient_surplus")
        return result, result.remainder - details["sweep"]

    def _prepare(self, payday, as_of, actor, revision, now, operation, details):
        start = _day(payday)
        with self._session(write=True) as (db, state):
            self._check(state, revision)
            period, _ = self._current(db, state, start, as_of, closing_period=operation == "close")
            result, after = self._quote(period, operation, details)
            review = Review(uuid4().hex, operation, revision, start, _day(as_of),
                            _utc(now + timedelta(minutes=5)), result.remainder, after,
                            period.currency, canonical(details))
            db.execute("INSERT INTO proposals VALUES (?,?,?,?)",
                       (self.household, review.proposal_id, identifier(actor), canonical(asdict(review))))
            return review

    def confirm(self, review: Review, *, actor: str, now: datetime) -> dict:
        """Apply a reviewed change once. Only a trusted approval surface may call this."""
        with self._session(write=True) as (db, state):
            row = db.execute("""SELECT p.actor,p.review,r.result FROM proposals p LEFT JOIN receipts r
                                USING(household,proposal_id) WHERE household=? AND proposal_id=?""",
                             (self.household, review.proposal_id)).fetchone()
            if not row or row["actor"] != actor or row["review"] != canonical(asdict(review)):
                raise PermissionError("access_denied")
            if row["result"]:
                return json.loads(row["result"])
            if _utc(now) >= review.expires_at:
                raise ValueError("proposal_expired")
            self._check(state, review.revision)
            period, evidence = self._current(db, state, review.payday, date.fromisoformat(review.as_of),
                                             closing_period=review.operation == "close")
            details = json.loads(review.details)
            result, after = self._quote(period, review.operation, details)
            if (result.remainder, after) != (review.before, review.after):
                raise ValueError("revision_changed")
            revision = self._advance(db, state, now, actor, review.operation, review.proposal_id)
            if review.operation == "add_pending":
                db.execute("INSERT INTO pending_entries VALUES (?,?,?,?,?,?)",
                           (self.household, review.proposal_id, review.payday, review.as_of,
                            details["label"], details["amount"]))
                actual, _ = self._current(db, state, review.payday, period.as_of)
                if calculate(actual).remainder != after:
                    raise ValueError("review_required")
            else:
                self._close(db, period, result, revision, evidence, details)
            receipt = dict(version=1, receipt_id=review.proposal_id, revision=revision,
                           kind=review.operation, status="applied", currency=period.currency, remainder=after)
            db.execute("INSERT INTO receipts VALUES (?,?,?)",
                       (self.household, review.proposal_id, canonical(receipt)))
            return receipt

    def _close(self, db, period, result, revision, evidence, details):
        start = _day(period.payday)
        facts = dict(asdict(period), payday=start, next_payday=_day(period.next_payday), as_of=_day(period.as_of))
        snapshot = canonical(dict(period=facts, result=asdict(result), allocation=details, revision=revision))
        db.execute("INSERT INTO statements VALUES (?,?,?,?,?)",
                   (self.household, start, revision, snapshot, evidence))
        # Unused protected money carries independently of any discretionary sweep.
        # Prefix new holds so the next period can reuse the original allocation IDs.
        movements = [("goal", key, amount) for key, amount in details["goals"].items()]
        uses = {}
        for kind, initial, remaining, prefix in (
            ("opening", period.opening_reserves, result.remaining_reserves, ""),
            ("protected", period.protected, result.remaining_holds, "carry:"),
        ):
            balances = {line.key: line.amount for line in remaining}
            for line in initial:
                movements.append((kind, prefix + line.key, line.amount))
                used = balances[line.key] - line.amount
                if used:
                    key = prefix + line.key
                    uses[key] = uses.get(key, 0) + used
        movements.extend(("used", key, amount) for key, amount in uses.items())
        db.executemany("INSERT INTO ledger_entries VALUES (?,?,?,?,?)",
                       ((self.household, start, *m) for m in movements))

    def statement(self, payday: date) -> dict:
        with self._session() as (db, _):
            row = db.execute("SELECT snapshot FROM statements WHERE household=? AND payday=?",
                             (self.household, _day(payday))).fetchone()
            if not row:
                raise ValueError("statement_unavailable")
            return json.loads(row["snapshot"])

    def adjustments(self, payday: date) -> list[dict]:
        with self._session() as (db, _):
            return [dict(r) for r in db.execute(
                """SELECT a.revision,a.revised_remainder,e.occurred_at,e.reference AS checkpoint
                   FROM adjustments a JOIN audit_events e USING(household,revision)
                   WHERE household=? AND payday=? ORDER BY revision""", (self.household, _day(payday)))]

    def goal_balances(self) -> dict[str, int]:
        with self._session() as (db, _):
            return dict(db.execute("""SELECT fund,sum(amount) FROM ledger_entries
                                      WHERE household=? AND kind='goal' GROUP BY fund""", (self.household,)))

    def recovery_copy(self, destination: Path, *, now: datetime):
        """Make an offline SQLite copy. Drop outstanding approvals and require refresh."""
        with TemporaryDirectory(dir=destination.parent) as directory:
            staged = Path(directory) / "finance.sqlite3"
            with closing(sqlite3.connect(self.path)) as source, closing(sqlite3.connect(staged)) as target:
                source.backup(target)
            self._invalidate_copy(staged, now)
            # Publish only the sanitized, committed image without replacing an existing file.
            if os.name == "nt":
                staged.rename(destination)  # Windows rename fails if the destination exists.
            else:
                os.link(staged, destination)

    def _invalidate_copy(self, staged, now):
        with transaction(staged, write=True) as db:
            state = self._state(db)
            if (db.execute("PRAGMA integrity_check").fetchone()[0] != "ok"
                    or db.execute("PRAGMA foreign_key_check").fetchone()):
                raise ValueError("invalid_backup")
            db.execute("""DELETE FROM proposals WHERE household=? AND proposal_id NOT IN
                          (SELECT proposal_id FROM receipts WHERE household=?)""", (self.household, self.household))
            db.execute("UPDATE source_state SET stale=1 WHERE household=?", (self.household,))
            self._advance(db, state, now, "recovery", "restore", "")

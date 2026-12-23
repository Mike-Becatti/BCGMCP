"""SQLite storage for a single private synthetic ledger."""
from __future__ import annotations

from contextlib import closing, contextmanager
from datetime import date
from pathlib import Path
import sqlite3

from ..integrations.finance.calculation import Line
from .reconcile import Entry, active_entries


MIGRATIONS = ("001_ledger.sql", "002_reviews.sql", "003_deferred.sql")
APPLICATION_ID = 0x42434746


@contextmanager
def transaction(path: Path, *, write: bool = False):
    with closing(sqlite3.connect(path, isolation_level=None, timeout=10)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        try:
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise


def migrate(db):
    version = db.execute("PRAGMA user_version").fetchone()[0]
    app_id = db.execute("PRAGMA application_id").fetchone()[0]
    if version == 0:
        if app_id or db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
            raise ValueError("unexpected_database")
        db.execute(f"PRAGMA application_id = {APPLICATION_ID}")
    elif app_id != APPLICATION_ID or not 1 <= version <= len(MIGRATIONS):
        raise ValueError("unsupported_database")
    for index, filename in enumerate(MIGRATIONS[version:], start=version + 1):
        # executescript commits implicitly, which would break the migration lock.
        sql = Path(__file__).with_name("migrations").joinpath(filename).read_text(encoding="utf-8")
        statement = ""
        for line in sql.splitlines(keepends=True):
            statement += line
            if sqlite3.complete_statement(statement):
                db.execute(statement)
                statement = ""
        if statement.strip():
            raise ValueError("incomplete_migration")
        db.execute(f"PRAGMA user_version = {index}")


def store_entry(db, household, entry):
    db.execute("""
        INSERT INTO imported_entries VALUES (?,?,?,?,?,?,?,?)
        ON CONFLICT(household,entry_id) DO UPDATE SET
            posted=excluded.posted, kind=excluded.kind, amount=excluded.amount,
            parent_id=excluded.parent_id, original_id=excluded.original_id, deleted=excluded.deleted
    """, (household, entry.key, entry.posted.isoformat(), entry.kind, entry.amount,
          entry.parent, entry.original, entry.deleted))
    db.execute("DELETE FROM funding_shares WHERE household=? AND entry_id=?", (household, entry.key))
    db.executemany("INSERT INTO funding_shares VALUES (?,?,?,?,?)", (
        (household, entry.key, kind, line.key, line.amount)
        for kind in ("coverage", "forecast_use") for line in getattr(entry, kind)
    ))


def load_entries(db, household):
    shares = {}
    for row in db.execute("SELECT * FROM funding_shares WHERE household=? ORDER BY fund", (household,)):
        shares.setdefault((row["entry_id"], row["kind"]), []).append(Line(row["fund"], row["amount"]))
    entries = {}
    for row in db.execute("SELECT * FROM imported_entries WHERE household=?", (household,)):
        key = row["entry_id"]
        entries[key] = Entry(
            key, date.fromisoformat(row["posted"]), row["kind"], row["amount"],
            row["parent_id"], row["original_id"], tuple(shares.get((key, "coverage"), ())),
            tuple(shares.get((key, "forecast_use"), ())), bool(row["deleted"]),
        )
    return active_entries(entries)

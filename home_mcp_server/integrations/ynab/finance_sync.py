"""Opt-in owner-only refresh worker. Never imported by a family process."""
from __future__ import annotations

import argparse
from contextlib import closing
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import signal
import sqlite3
from threading import Event
from uuid import UUID

from ...finance.ledger import Ledger
from ...finance.reconcile import digest
from .client import UpstreamError
from .finance_import import FinanceImporter, LiveRules
from .finance_policy import Policy
from .finance_reads import AuthorizationFailed, LiveFinanceClient, RateLimited, _key, _unique_object, require_live
from .scope import locked_plan_id


@dataclass(frozen=True, repr=False)
class Config:
    rules: LiveRules
    interval_minutes: int

    @property
    def binding(self):
        r = self.rules
        return digest((r.household, r.source, r.plan, "USD"))


def _owner():
    if os.environ.get("HOME_MCP_PROFILE") != "owner":
        raise PermissionError("Owner profile required.")


def _ids(values):
    if type(values) is not list or len(values) > 1000:
        raise ValueError
    ids = frozenset(_key(value) for value in values)
    if len(ids) != len(values):
        raise ValueError
    return ids


def _mapping(values):
    if type(values) is not dict or len(values) > 1000:
        raise ValueError
    for key, label in values.items():
        _key(key)
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}", label) or label != label.strip():
            raise ValueError
    return tuple(sorted(values.items()))


def _read_config(path: Path):
    _owner()
    if not path.exists():
        return None
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
            raise ValueError
        obj = json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=_unique_object)
        if obj == {"mode": "off"}:
            return None
        if (type(obj) is not dict or obj["plan"] != locked_plan_id()
                or obj["plan"].lower() in ("last-used", "default")
                or date.fromisoformat(obj["since"]).isoformat() != obj["since"]):
            raise ValueError
        return obj
    except (KeyError, ValueError, OSError, TypeError, AttributeError, RecursionError):
        raise ValueError("Invalid private configuration or plan lock.") from None


def load_config(path: Path) -> Config | None:
    obj = _read_config(path)
    if obj is None:
        return None
    return parse_config(obj)


def parse_config(obj) -> Config:
    try:
        fields = {"mode", "household", "plan", "since", "accounts", "expense_categories", "payroll",
                  "payroll_payees", "coverage", "forecasts", "interval_minutes"}
        policy = None
        if "policy" in obj:
            fields.add("policy")
            policy = Policy.parse(obj["policy"])
        if type(obj) is not dict or set(obj) != fields or obj["mode"] != "read-only":
            raise ValueError
        minutes = obj["interval_minutes"]
        household = UUID(obj["household"])
        since = date.fromisoformat(obj["since"])
        plan = obj["plan"]
        if type(minutes) is not int or not 5 <= minutes <= 1440 or household.int == 0:
            raise ValueError
        rules = LiveRules(str(household), plan, since, _ids(obj["accounts"]), _ids(obj["expense_categories"]),
                          _ids(obj["payroll"]), _ids(obj["payroll_payees"]), _mapping(obj["coverage"]),
                          _mapping(obj["forecasts"]), policy)
        return Config(rules, minutes)
    except (ValueError, OSError, TypeError, AttributeError, RecursionError):
        raise ValueError("Invalid private sync configuration or plan lock.") from None


def _private_directory(directory):
    if (directory is None or not directory.is_absolute() or not directory.is_dir() or directory.is_symlink()
            or directory.resolve().is_relative_to(Path(__file__).resolve().parents[3])):
        raise ValueError("A dedicated private directory outside the repository is required.")


def export_selection(path: Path, directory: Path):
    config = _read_config(path)
    if config is None:
        return "disabled"
    if set(config) != {"mode", "plan", "since", "accounts"} or config["mode"] != "selection":
        raise ValueError("A private selection configuration is required.")
    _private_directory(directory)
    target = directory / "finance-selection.json"
    if os.path.lexists(target):
        raise FileExistsError
    accounts = _ids(config["accounts"])
    def check_selection():
        if _read_config(path) != config:
            raise PermissionError

    client = LiveFinanceClient(config["plan"], check_config=check_selection)
    report = client.selection(date.fromisoformat(config["since"]), accounts)
    if client.plan != config["plan"]:
        raise PermissionError
    with target.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, sort_keys=True)
    return "selection_saved"


@dataclass(frozen=True)
class Outcome:
    status: str
    wait_seconds: int


def utcnow():
    return datetime.now(timezone.utc)


class SyncWorker:
    """A separate control database serializes fetches without locking dashboard reads."""

    def __init__(self, path: Path, directory: Path, config: Config, *, clock=utcnow):
        self.path, self.directory, self.config = path, directory, config
        self.clock = clock
        self._check()
        _private_directory(directory)
        self.db_path = directory / "finance-sync.sqlite3"
        ledger_path = directory / "finance.sqlite3"
        if self.db_path.is_symlink() or ledger_path.is_symlink():
            raise ValueError("Invalid storage.")
        rules = config.rules
        self.ledger = Ledger(ledger_path, household=rules.household, plan=rules.plan, source=rules.source)
        self.importer = None
        self.full_at = None
        self.last_run = None

    def _check(self):
        require_live(self.config.rules.plan)
        if load_config(self.path) != self.config:
            raise PermissionError("Finance sync configuration changed.")

    def _refresh(self, now, generation):
        # After restart, another worker's publication, or an hour, rebuild the entire selected window.
        full = (self.importer is None or self.last_run != generation or self.full_at is None
                or now - self.full_at >= timedelta(hours=1) or self.ledger.needs_full_refresh)
        if full:
            reader = LiveFinanceClient(self.config.rules.plan, check_config=self._check)
            self.importer = FinanceImporter(reader, self.ledger, self.config.rules)
        self.importer.refresh(now=now, full=full)
        if full:
            self.full_at = now
        self.last_run = generation + 1

    def tick(self, *, resume=False) -> Outcome:
        self._check()
        with closing(sqlite3.connect(self.db_path, isolation_level=None, timeout=0)) as db:
            try:
                db.execute("BEGIN IMMEDIATE")
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc).lower():
                    raise
                return Outcome("busy", 30)
            db.execute("""CREATE TABLE IF NOT EXISTS schedule(
                id INTEGER PRIMARY KEY CHECK(id=1), binding TEXT NOT NULL,
                generation INTEGER NOT NULL, due INTEGER NOT NULL, failures INTEGER NOT NULL, status TEXT NOT NULL)""")
            db.execute("INSERT OR IGNORE INTO schedule VALUES (1,?,0,0,0,'ready')", (self.config.binding,))
            binding, generation, due, failures, previous = db.execute(
                "SELECT binding,generation,due,failures,status FROM schedule WHERE id=1").fetchone()
            if binding != self.config.binding:
                raise PermissionError("Unexpected synchronization scope.")
            now = self.clock()
            if previous == "authorization_required" and not resume:
                return Outcome(previous, 0)
            if now.timestamp() < due:
                return Outcome("waiting", max(1, due - int(now.timestamp())))
            interval = self.config.interval_minutes * 60
            try:
                self._refresh(now, generation)
                status, delay, failures = "synced", interval, 0
            except AuthorizationFailed:
                status, delay = "authorization_required", 0
            except RateLimited:
                status, delay = "rate_limited", max(3600, interval)
            except UpstreamError:
                status = "refresh_failed"
                delay = max(interval, min(3600, interval * 2 ** min(failures, 6)))
            except (ValueError, PermissionError, sqlite3.Error, OverflowError):
                self.importer = None
                self.ledger.mark_stale(now=now)
                raise
            if status != "synced":
                self.importer = None
                failures += 1
            due = int(self.clock().timestamp()) + delay
            db.execute("UPDATE schedule SET generation=?,due=?,failures=?,status=? WHERE id=1",
                       (generation + 1, due, failures, status))
            db.commit()
            return Outcome(status, delay)

    def run(self, stop: Event, *, resume=False, report=print):
        while not stop.is_set():
            result = self.tick(resume=resume)
            resume = False
            if result.status not in ("waiting", "busy"):
                report(result.status)
            if result.status == "authorization_required":
                return 1
            # Recheck the switch while idle and on every network publication.
            if stop.wait(min(30, result.wait_seconds)):
                break
        return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("selection", "check", "once", "run"))
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--directory", type=Path)
    parser.add_argument("--resume", action="store_true", help="Resume after owner review of an authorization failure.")
    parser.add_argument("--show-scope-digest", action="store_true", help="Print the pilot binding during offline check.")
    args = parser.parse_args()
    if os.name == "posix":
        os.umask(0o077)
    try:
        if args.operation == "selection":
            print(export_selection(args.config, args.directory))
            return 0
        config = load_config(args.config)
        if config is None:
            print("disabled")
            return 0
        if args.operation == "check":
            print(config.binding if args.show_scope_digest else "configuration_valid")
            return 0
        if args.directory is None:
            raise ValueError
        worker = SyncWorker(args.config, args.directory, config)
        if args.operation == "once":
            result = worker.tick(resume=args.resume)
            print(result.status)
            return 0 if result.status == "synced" else 1
        stop = Event()
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, lambda *_: stop.set())
        return worker.run(stop, resume=args.resume, report=lambda status: print(status, flush=True))
    except (OSError, ValueError, UpstreamError, sqlite3.Error, OverflowError):
        print("sync_unavailable")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

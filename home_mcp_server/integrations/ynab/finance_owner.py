"""Manual, owner-only YNAB projection. No ledger, network listener or provider writes."""
from __future__ import annotations

import argparse
from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
import sys
from tempfile import NamedTemporaryFile
from zoneinfo import ZoneInfo

from ...finance.broker import _safe_numbers, read_snapshot
from ...finance.contract import DASHBOARD, EXPLAIN
from ...finance.ledger import Snapshot
from ...finance.reconcile import active_entries, digest, integer, reconcile
from ..finance.calculation import PayPeriod, calculate
from .client import UpstreamError
from .finance_import import read_image
from .finance_reads import LiveFinanceClient, _date, _unique_object, require_live
from .finance_replay import rehearsal_config
from .finance_sync import _owner, _private_directory, _read_config, utcnow

PILOT = "owner-read-only"
SETTINGS = "owner-pilot.json"
CURRENT = "current.json"


def _private(folder):
    _owner()
    _private_directory(folder)
    files = [folder, *(folder / name for name in (SETTINGS, CURRENT, "refresh.sqlite3"))]
    for path in files:
        if path.is_symlink() or (path.exists() and path != folder and not path.is_file()):
            raise PermissionError
        if os.name != "nt" and path.exists():
            stat = path.stat()
            if stat.st_uid != os.getuid() or stat.st_mode & 0o077:
                raise PermissionError
    if os.name == "nt":
        _windows_acl(folder)


def _windows_acl(folder):
    # Check the directory and its files, including inherited access. No provider
    # settings are passed to the child process. Paths never form part of code.
    import subprocess
    system = Path(os.environ["SystemRoot"])
    shell = system / "System32/WindowsPowerShell/v1.0/powershell.exe"
    script = """
    $ErrorActionPreference = 'Stop'
    $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $folder = Get-Item -Force -LiteralPath $env:PILOT_FOLDER
    foreach ($f in @($folder) + @(Get-ChildItem -Force -LiteralPath $folder.FullName)) {
        if ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) { exit 1 }
        $acl = Get-Acl -LiteralPath $f.FullName
        if ($acl.GetOwner([System.Security.Principal.SecurityIdentifier]) -ne $sid) { exit 1 }
        foreach ($rule in $acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])) {
            if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference -ne $sid) { exit 1 }
        }
    }
    exit 0
    """
    try:
        checked = subprocess.run(
            [str(shell), "-NoProfile", "-NonInteractive", "-Command", script],
            env={"SystemRoot": str(system), "PILOT_FOLDER": str(folder)},
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW, timeout=20)
    except subprocess.SubprocessError:
        raise PermissionError from None
    if checked.returncode:
        raise PermissionError


def _settings(folder):
    _private(folder)
    raw = _read_config(folder / SETTINGS)
    if not raw or raw["mode"] != PILOT:
        raise PermissionError
    return raw


def validate(raw):
    if raw.get("mode") != PILOT:
        raise ValueError
    source = dict(raw, mode="rehearsal")
    options = source.pop("period")
    if (type(options) is not dict or set(options) != {
            "payday", "next_payday", "opening_confirmed", "prior_reconciled", "max_age_minutes"}
            or type(options["opening_confirmed"]) is not bool or type(options["prior_reconciled"]) is not bool
            or not 1 <= integer(options["max_age_minutes"]) <= 1440):
        raise ValueError
    config, lines = rehearsal_config(source)
    start, end = _date(options["payday"]), _date(options["next_payday"])
    deposits = [d for d in config.rules.policy.deposits if start <= d.posted < end]
    if len(deposits) != 1 or deposits[0].posted != start or not deposits[0].confirmed:
        raise ValueError("verify_payday")
    holds = {v.key for v in lines["protected"]}
    for reserve in lines["opening_reserves"]:
        if not reserve.key.startswith("carry:") or reserve.key[6:] not in holds:
            raise ValueError("invalid_opening")
    if not options["opening_confirmed"] and lines["opening_reserves"]:
        raise ValueError("unconfirmed_opening")
    template = PayPeriod(payday=start, next_payday=end, as_of=start, net_pay=None, **lines,
                         incomplete=not (options["opening_confirmed"] and options["prior_reconciled"]))
    return config, deposits[0], template


def project_today(raw, image, batch, now, revision):
    config, deposit, template = validate(raw)
    if (digest((batch.household, batch.source, batch.plan, batch.currency)) != config.binding
            or batch.previous is not None or image.transactions.knowledge != batch.checkpoint):
        raise ValueError("scope_mismatch")
    today = now.astimezone(ZoneInfo("America/New_York")).date()
    if not template.payday <= today < template.next_payday:
        raise ValueError("outside_period")
    entries = active_entries({e.key: e for e in batch.entries if e.posted <= today})
    payment = entries.get(deposit.key)
    if not payment or payment.kind != "payroll" or payment.amount != deposit.amount:
        raise ValueError("verify_payroll")
    period, _ = reconcile(replace(template, as_of=today), deposit.key, entries, {}, {}, mapped=True)
    result = calculate(period)
    moment = now.astimezone(timezone.utc).isoformat(timespec="microseconds")
    snapshot = Snapshot(revision, batch.checkpoint, moment, period, result)
    data = {name: read_snapshot(snapshot, name, {}, stale=False) for name in (DASHBOARD, EXPLAIN)}
    reviews = [e for e in entries.values() if period.payday <= e.posted and e.kind == "unclassified"]
    # The policy emits a zero marker when the underlying expense is already counted.
    # Resolve it in memory without retaining the transaction key.
    marked = {e.key for e in reviews if e.key.startswith("review:")}
    counted = {"review:" + digest(e.key): e.amount for e in entries.values()
               if marked and e.kind == "expense" and e.posted >= period.payday}
    review = sorted((e.posted.isoformat(), counted.get(e.key, e.amount)) for e in reviews)
    scheduled = sum(1 for s in image.schedules.rows if s.account_id in config.rules.accounts
                    and today <= s.next_due < period.next_payday)
    summary = dict(data, review=review, scheduled=scheduled, posted_count=len(period.expenses),
                   estimates={line.key: line.amount for line in result.remaining_estimates},
                   checkpoint=batch.checkpoint, binding=digest(raw))
    if not _safe_numbers(summary):
        raise ValueError
    return summary


def _publish(folder, payload):
    with NamedTemporaryFile(mode="w", dir=folder, encoding="utf-8", delete=False) as stream:
        json.dump(payload, stream, allow_nan=False)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(stream.name, folder / CURRENT)


def _cached(folder):
    return json.loads((folder / CURRENT).read_text(encoding="utf-8"), object_pairs_hook=_unique_object)


def refresh(folder, *, clock=utcnow):
    raw = _settings(folder)
    config, _, template = validate(raw)
    plan = config.rules.plan

    def check():
        require_live(plan)
        if _read_config(folder / SETTINGS) != raw:
            raise PermissionError

    check()
    now = clock()
    today = now.astimezone(ZoneInfo("America/New_York")).date()
    if not template.payday <= today < template.next_payday:
        raise ValueError("outside_period")
    # One local control lock. A crash or failed manual refresh invalidates the
    # previous dashboard before any network access. Never schedule retries.
    with closing(sqlite3.connect(folder / "refresh.sqlite3", timeout=0, isolation_level=None)) as lock:
        lock.execute("BEGIN IMMEDIATE")
        previous = _cached(folder) if (folder / CURRENT).exists() else {}
        if previous and previous["binding"] != digest(raw):
            raise ValueError("new_directory_required")
        marker = dict(binding=digest(raw), revision=previous.get("revision", 0) + 1,
                      checkpoint=previous.get("checkpoint", -1))
        _publish(folder, marker)
        client = LiveFinanceClient(plan, check_config=check)
        image, batch = read_image(client, config.rules)
        if batch.checkpoint < marker["checkpoint"]:
            raise ValueError("regressed_import")
        data = project_today(raw, image, batch, now, marker["revision"])
        if clock().astimezone(ZoneInfo("America/New_York")).date() != today:
            raise ValueError("date_changed")
        _private(folder)
        check()
        _publish(folder, dict(data, revision=marker["revision"]))
        return data


def load_view(folder, *, clock=utcnow):
    raw = _settings(folder)
    validate(raw)
    data = _cached(folder)
    if (data["binding"] != digest(raw) or DASHBOARD not in data
            or any(data[name]["revision"] != data["revision"] for name in (DASHBOARD, EXPLAIN))
            or data[DASHBOARD]["next_payday"] != raw["period"]["next_payday"]
            or data[EXPLAIN]["payday"] != raw["period"]["payday"]):
        raise PermissionError
    now = clock()
    last = datetime.fromisoformat(data[EXPLAIN]["last_success"])
    today = now.astimezone(ZoneInfo("America/New_York")).date()
    if (not timedelta(0) <= now - last < timedelta(minutes=raw["period"]["max_age_minutes"])
            or data[DASHBOARD]["as_of"] != today.isoformat()):
        raise ValueError("stale_input")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "once", "show", "stdio"))
    parser.add_argument("--directory", type=Path, required=True)
    args = parser.parse_args()
    if os.name == "posix":
        os.umask(0o077)
    try:
        folder = args.directory
        if args.action == "check":
            validate(_settings(folder))
            print("configuration_valid")
        elif args.action == "once":
            data = refresh(folder)
            print("refreshed", data[DASHBOARD]["status"])
        elif args.action == "show":
            from ...finance.owner_view import render
            raw = _settings(folder)
            data = load_view(folder)
            if digest(raw) != data["binding"]:
                raise PermissionError
            _publish_report(folder, data["revision"], render(data, raw))
            print("report_saved")
        else:
            import asyncio
            from ...finance.owner_view import serve
            asyncio.run(serve(lambda: load_view(folder)))
        return 0
    except (ValueError, KeyError, OSError, UpstreamError, TypeError, OverflowError, RecursionError,
            sqlite3.Error, ImportError):
        print("owner_pilot_unavailable", file=sys.stderr)
        return 1


def _publish_report(folder, revision, html):
    # Historical exports are immutable, dated and never include a spending recommendation.
    target = folder / f"Paycheck-{integer(revision)}.private.html"
    with target.open("x", encoding="utf-8") as stream:
        stream.write(html)


if __name__ == "__main__":
    raise SystemExit(main())

"""Offline finance-only backup and restore. Never replace a running ledger."""
from __future__ import annotations

import argparse
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

from .ledger import Ledger
from .reconcile import digest
from .storage import APPLICATION_ID, MIGRATIONS, migrate

FORMAT = b"BCG-finance-backup-v1\0"
MAX_BYTES = 128 * 1024 * 1024


@dataclass(frozen=True)
class Inventory:
    scope_digest: str
    revision: int
    checkpoint: int | None
    image_sha256: str


def _schema(db):
    return db.execute("""SELECT type,name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'
                         ORDER BY type,name""").fetchall()


def inspect_snapshot(path: Path) -> Inventory:
    """Inspect a standalone image, never an active WAL database."""
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        with closing(sqlite3.connect(":memory:")) as reference:
            migrate(reference)
            if (db.execute("PRAGMA application_id").fetchone()[0] != APPLICATION_ID or
                    db.execute("PRAGMA user_version").fetchone()[0] != len(MIGRATIONS) or
                    _schema(db) != _schema(reference) or
                    db.execute("PRAGMA integrity_check").fetchall() != [("ok",)] or
                    db.execute("PRAGMA foreign_key_check").fetchone()):
                raise ValueError("invalid_finance_image")
        rows = db.execute("SELECT household,source,plan,currency,revision,checkpoint FROM source_state").fetchall()
        if len(rows) != 1:
            raise ValueError("invalid_scope")
        row = rows[0]
        count, latest = db.execute("SELECT count(*),coalesce(max(revision),0) FROM audit_events").fetchone()
        if count != latest or latest != row[4]:
            raise ValueError("invalid_history")
        return Inventory(digest(row[:4]), row[4], row[5], hashlib.sha256(path.read_bytes()).hexdigest())


def _fresh_target(path):
    if any(os.path.lexists(str(path) + suffix) for suffix in ("", "-journal", "-wal", "-shm")):
        raise FileExistsError("destination_in_use")


def _publish(staged, path):
    staged.chmod(0o600)
    with staged.open("r+b") as stream:
        os.fsync(stream.fileno())
    _fresh_target(path)
    if os.name == "nt":
        staged.rename(path)  # Fails if the destination appeared during staging.
    else:
        os.link(staged, path)


def _cipher(key):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if type(key) is not bytes or len(key) != 32:
        raise ValueError("invalid_backup_key")
    return AESGCM(key)


def backup(source: Path, destination: Path, key: bytes) -> Inventory:
    """Read through SQLite so committed WAL pages are included in the envelope."""
    cipher = _cipher(key)
    _fresh_target(destination)
    if not source.is_file() or source.is_symlink() or source.stat().st_size > MAX_BYTES:
        raise ValueError("invalid_source")
    with TemporaryDirectory(dir=source.parent) as directory:
        image = Path(directory) / "snapshot"
        with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True)) as src, \
                closing(sqlite3.connect(image)) as target:
            src.backup(target)
            target.execute("PRAGMA journal_mode=DELETE")
        if image.stat().st_size > MAX_BYTES:
            raise ValueError("image_too_large")
        inventory = inspect_snapshot(image)
        nonce = os.urandom(12)
        with TemporaryDirectory(dir=destination.parent) as output:
            sealed = Path(output) / "sealed"
            sealed.write_bytes(FORMAT + nonce + cipher.encrypt(nonce, image.read_bytes(), FORMAT))
            _publish(sealed, destination)
        return inventory


def restore(archive: Path, destination: Path, key: bytes, expected: Inventory, *, now: datetime) -> Inventory:
    """Authenticate first. Require an independent scope, revision and watermark record."""
    from cryptography.exceptions import InvalidTag
    _fresh_target(destination)
    if not archive.is_file() or archive.is_symlink() or archive.stat().st_size > MAX_BYTES + len(FORMAT) + 28:
        raise ValueError("invalid_archive")
    raw = archive.read_bytes()
    if not raw.startswith(FORMAT) or len(raw) <= len(FORMAT) + 28:
        raise ValueError("invalid_archive")
    payload = raw[len(FORMAT):]
    try:
        data = _cipher(key).decrypt(payload[:12], payload[12:], FORMAT)
    except InvalidTag:
        raise ValueError("invalid_archive") from None
    with TemporaryDirectory(dir=destination.parent) as directory:
        image = Path(directory) / "verified"
        image.write_bytes(data)
        if inspect_snapshot(image) != expected:
            raise ValueError("inventory_mismatch")
        with closing(sqlite3.connect(image)) as db:
            household, source, plan, currency = db.execute(
                "SELECT household,source,plan,currency FROM source_state").fetchone()
        staged = Path(directory) / "restored"
        ledger = Ledger(image, household=household, source=source, plan=plan, currency=currency)
        ledger.recovery_copy(staged, now=now)
        actual = inspect_snapshot(staged)
        if (actual.scope_digest != expected.scope_digest or actual.revision != expected.revision + 1
                or actual.checkpoint != expected.checkpoint):
            raise ValueError("invalid_recovery")
        _publish(staged, destination)
        return actual


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("backup", "restore"))
    parser.add_argument("source", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--key-file", type=Path, required=True)
    parser.add_argument("--inventory-file", type=Path, required=True,
                        help="Private inventory, separate from archive storage. Backup creates it exclusively.")
    args = parser.parse_args()
    try:
        archive = args.destination if args.operation == "backup" else args.source
        live = args.source if args.operation == "backup" else args.destination
        if (live.resolve().is_relative_to(archive.parent.resolve()) or args.inventory_file.is_symlink()
                or args.key_file.is_symlink() or not args.key_file.is_file() or args.key_file.stat().st_size != 32
                or args.key_file.resolve().is_relative_to(archive.parent.resolve())
                or args.inventory_file.resolve().is_relative_to(archive.parent.resolve())
                or (os.name == "posix" and args.key_file.stat().st_mode & 0o077)):
            raise ValueError("invalid_storage")
        key = args.key_file.read_bytes()
        if args.operation == "backup":
            _fresh_target(args.inventory_file)
            record = backup(args.source, args.destination, key)
            with TemporaryDirectory(dir=args.inventory_file.parent) as folder:
                staged = Path(folder) / "inventory"
                staged.write_text(json.dumps(vars(record)), encoding="utf-8")
                _publish(staged, args.inventory_file)
        else:
            record = Inventory(**json.loads(args.inventory_file.read_text(encoding="utf-8")))
            restore(args.source, args.destination, key, record, now=datetime.now(timezone.utc))
    except (OSError, ValueError, TypeError, sqlite3.Error, ImportError):
        raise SystemExit("Finance recovery failed. Preserve the original and verify the private inputs.") from None
    print("Finance backup sealed." if args.operation == "backup" else "Restored offline. Full refresh required.")


if __name__ == "__main__":
    main()

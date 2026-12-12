from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile


FORMAT_VERSION = 2
DATABASES = {
    "family_pwa": "family-pwa.sqlite3",
    "canonical_security": "security.sqlite3",
    "email_delivery": "delivery.sqlite3",
}


def _key(path: Path) -> bytes:
    try:
        value = path.read_bytes().strip()
    except OSError as exc:
        raise SystemExit("Backup HMAC key file is unavailable.") from exc
    if len(value) < 32:
        raise SystemExit("Backup HMAC key must contain at least 32 bytes.")
    return value


def _inside(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _protect(path: Path, mode: int) -> None:
    try:
        path.chmod(mode)
    except OSError as exc:
        raise SystemExit(f"Unable to set owner-only permissions on {path.name}.") from exc


def _snapshot(source: Path, destination: Path) -> None:
    if not source.is_file():
        raise SystemExit(f"Required database does not exist: {source}")
    with closing(sqlite3.connect(f"file:{source}?mode=ro", uri=True)) as source_db, closing(
        sqlite3.connect(destination)
    ) as backup_db:
        source_db.backup(backup_db)
        check = backup_db.execute("PRAGMA integrity_check").fetchone()
        if check is None or check[0] != "ok":
            raise SystemExit(f"Backup integrity check failed for {source.name}.")
        backup_db.commit()
    _protect(destination, 0o600)


def _canonical_json(value: object) -> bytes:
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode(
        "utf-8"
    )


def main() -> None:
    sources = {
        "family_pwa": Path(os.getenv("HOME_PWA_DATABASE", "/data/family-pwa.sqlite3")),
        "canonical_security": Path(
            os.getenv("HOME_MCP_SECURITY_DATABASE", "/security/security.sqlite3")
        ),
        "email_delivery": Path(
            os.getenv("HOME_MCP_SECURITY_DELIVERY_DATABASE", "/delivery/delivery.sqlite3")
        ),
    }
    destination = Path(os.getenv("HOME_PWA_BACKUP_DIR", "/backups"))
    key_path_value = os.getenv("HOME_PWA_BACKUP_HMAC_KEY_FILE")
    if not key_path_value:
        raise SystemExit("HOME_PWA_BACKUP_HMAC_KEY_FILE is required.")
    key_path = Path(key_path_value)
    retention = int(os.getenv("HOME_PWA_BACKUP_RETENTION", "14"))
    if retention < 2:
        raise SystemExit("Backup retention must be at least 2.")
    destination.mkdir(parents=True, exist_ok=True)
    _protect(destination, 0o700)
    if _inside(key_path, destination):
        raise SystemExit("Backup HMAC key must be stored outside backup storage.")
    signing_key = _key(key_path)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    final = destination / f"recovery-{timestamp}"
    temporary = Path(tempfile.mkdtemp(prefix=".recovery-", dir=destination))
    try:
        _protect(temporary, 0o700)
        files: dict[str, dict[str, object]] = {}
        for name, filename in DATABASES.items():
            target = temporary / filename
            _snapshot(sources[name], target)
            files[name] = {
                "file": filename,
                "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
                "size": target.stat().st_size,
            }
        manifest_value = {
            "format_version": FORMAT_VERSION,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "files": files,
        }
        manifest_bytes = _canonical_json(manifest_value)
        manifest = temporary / "manifest.json"
        signature = temporary / "manifest.hmac"
        manifest.write_bytes(manifest_bytes)
        signature.write_text(
            hmac.new(signing_key, manifest_bytes, hashlib.sha256).hexdigest() + "\n",
            encoding="ascii",
        )
        _protect(manifest, 0o600)
        _protect(signature, 0o600)
        temporary.replace(final)
    except BaseException:
        if temporary.exists():
            shutil.rmtree(temporary)
        raise

    recovery_sets = sorted(destination.glob("recovery-*"), reverse=True)
    for old in recovery_sets[retention:]:
        if old.is_dir():
            shutil.rmtree(old)
    print(f"Created signed recovery set {final.name}.")


if __name__ == "__main__":
    main()

from __future__ import annotations

import argparse
from contextlib import closing
import hashlib
import hmac
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile

from home_mcp_server.security.restore_sanitize import sanitize_restored_security_state

from .backup import DATABASES, FORMAT_VERSION, _key, _protect
from .publication import (
    deterministic_generation,
    publish_or_resume_generation,
    read_publication_key,
)


def _verify_database(path: Path) -> None:
    # Authenticated backup snapshots are immutable and may retain WAL mode in
    # their header. Avoid creating -wal/-shm files on the read-only backup mount.
    with closing(sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)) as database:
        check = database.execute("PRAGMA integrity_check").fetchone()
        if check is None or check[0] != "ok":
            raise SystemExit(f"Backup integrity check failed for {path.name}.")


def _crash_drill_hook():
    boundary = os.getenv("HOME_PWA_TEST_CRASH_BOUNDARY", "").strip()
    if not boundary:
        return None
    if (
        os.getenv("HOME_PWA_ENV", "").strip().casefold() != "test"
        or os.getenv("HOME_PWA_CRASH_DRILL_ENABLED", "").strip() != "1"
    ):
        raise SystemExit("Restore crash injection is restricted to the explicit test drill.")

    def hook(point: str) -> None:
        if point == boundary:
            os._exit(97)

    return hook


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Verify and restore a coordinated Family PWA recovery set."
    )
    parser.add_argument("recovery_set", type=Path)
    parser.add_argument("pwa_destination", type=Path)
    parser.add_argument("security_destination", type=Path)
    parser.add_argument("delivery_destination", type=Path)
    parser.add_argument(
        "--reason",
        required=True,
        help="Bounded auditable reason recorded in both restored security databases.",
    )
    parser.add_argument(
        "--hmac-key-file",
        type=Path,
        default=(
            Path(os.environ["HOME_PWA_BACKUP_HMAC_KEY_FILE"])
            if os.getenv("HOME_PWA_BACKUP_HMAC_KEY_FILE")
            else None
        ),
    )
    parser.add_argument(
        "--activation-marker",
        type=Path,
        default=(
            Path(os.environ["HOME_PWA_ACTIVATION_MARKER"])
            if os.getenv("HOME_PWA_ACTIVATION_MARKER")
            else None
        ),
    )
    parser.add_argument(
        "--context-key-file",
        type=Path,
        default=(
            Path(os.environ["HOME_MCP_SECURITY_CONTEXT_KEY_FILE"])
            if os.getenv("HOME_MCP_SECURITY_CONTEXT_KEY_FILE")
            else None
        ),
    )
    parser.add_argument(
        "--delivery-key-file",
        type=Path,
        default=(
            Path(os.environ["HOME_MCP_SECURITY_DELIVERY_KEY_FILE"])
            if os.getenv("HOME_MCP_SECURITY_DELIVERY_KEY_FILE")
            else None
        ),
    )
    parser.add_argument(
        "--generation",
        help="Optional deterministic 32-character generation override for a recovery drill.",
    )
    args = parser.parse_args()
    if args.hmac_key_file is None:
        raise SystemExit("HOME_PWA_BACKUP_HMAC_KEY_FILE or --hmac-key-file is required.")
    if args.activation_marker is None:
        raise SystemExit("HOME_PWA_ACTIVATION_MARKER or --activation-marker is required.")
    if args.context_key_file is None or args.delivery_key_file is None:
        raise SystemExit("Restore requires canonical context and delivery key files.")
    destinations = {
        "family_pwa": args.pwa_destination,
        "canonical_security": args.security_destination,
        "email_delivery": args.delivery_destination,
    }
    if any(not path.is_absolute() for path in (*destinations.values(), args.activation_marker)):
        raise SystemExit("Restore destinations and activation marker must be absolute paths.")

    manifest_path = args.recovery_set / "manifest.json"
    signature_path = args.recovery_set / "manifest.hmac"
    try:
        manifest_bytes = manifest_path.read_bytes()
        expected_signature = signature_path.read_text(encoding="ascii").strip()
        manifest = json.loads(manifest_bytes)
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise SystemExit("Recovery manifest or signature is missing or invalid.") from exc
    actual_signature = hmac.new(
        _key(args.hmac_key_file), manifest_bytes, hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(actual_signature, expected_signature):
        raise SystemExit("Recovery manifest authentication failed.")
    if manifest.get("format_version") != FORMAT_VERSION:
        raise SystemExit("Unsupported recovery-set format version.")
    files = manifest.get("files")
    if not isinstance(files, dict) or set(files) != set(DATABASES):
        raise SystemExit("Recovery manifest does not contain the required database set.")

    sources: dict[str, Path] = {}
    for name, expected_filename in DATABASES.items():
        entry = files.get(name)
        if not isinstance(entry, dict) or entry.get("file") != expected_filename:
            raise SystemExit("Recovery manifest contains an invalid database entry.")
        source = args.recovery_set / expected_filename
        try:
            digest = hashlib.sha256(source.read_bytes()).hexdigest()
            size = source.stat().st_size
        except OSError as exc:
            raise SystemExit(f"Recovery database is missing: {expected_filename}") from exc
        if digest != entry.get("sha256") or size != entry.get("size"):
            raise SystemExit(f"Recovery database authentication failed: {expected_filename}")
        _verify_database(source)
        sources[name] = source

    context_key = read_publication_key(args.context_key_file, "Canonical context")
    delivery_key = read_publication_key(args.delivery_key_file, "Delivery")
    generation = args.generation or deterministic_generation(manifest_bytes, args.reason)
    manifest_digest = hashlib.sha256(manifest_bytes).hexdigest()
    stage_directory = Path(tempfile.mkdtemp(prefix="home-pwa-restore-stage-"))
    try:
        staged_sources: dict[str, Path] = {}
        for name, source in sources.items():
            staged_source = stage_directory / DATABASES[name]
            shutil.copyfile(source, staged_source)
            _protect(staged_source, 0o600)
            _verify_database(staged_source)
            staged_sources[name] = staged_source
        sanitize_restored_security_state(
            staged_sources["canonical_security"],
            staged_sources["email_delivery"],
            reason=args.reason,
        )
        _verify_database(staged_sources["canonical_security"])
        _verify_database(staged_sources["email_delivery"])
        publication = publish_or_resume_generation(
            staged_sources=staged_sources,
            base_paths=destinations,
            marker_path=args.activation_marker,
            context_key=context_key,
            delivery_key=delivery_key,
            recovery_manifest_sha256=manifest_digest,
            recovery_manifest_hmac_sha256=expected_signature,
            reason=args.reason,
            generation=generation,
            boundary_hook=_crash_drill_hook(),
        )
    finally:
        shutil.rmtree(stage_directory, ignore_errors=True)
    print(
        "Activated verified and sanitized database generation "
        f"{publication.generation}."
    )


if __name__ == "__main__":
    main()

"""Offline sanitation for staged canonical-security restores."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
from uuid import UUID, uuid4

from .models import require_aware


@dataclass(frozen=True, slots=True)
class RestoreSanitationResult:
    marker: UUID
    revoked_sessions: int
    invalidated_challenges: int
    cancelled_legacy_deliveries: int
    cancelled_deliveries: int


def sanitize_restored_security_state(
    canonical_database: Path,
    delivery_database: Path,
    *,
    reason: str,
    now: datetime | None = None,
    marker: UUID | None = None,
) -> RestoreSanitationResult:
    """Sanitize staged databases atomically before they are published or started.

    Both files must be offline, on the same filesystem/directory, and use SQLite's
    rollback journal. A single attached-database transaction and super-journal
    provide an all-or-nothing publication boundary.
    """
    selected_now = now or datetime.now(timezone.utc)
    require_aware(selected_now, "now")
    selected_reason = _validate_reason(reason)
    selected_marker = marker or uuid4()
    canonical = canonical_database.resolve()
    delivery = delivery_database.resolve()
    if not canonical.is_absolute() or not delivery.is_absolute() or canonical == delivery:
        raise ValueError("Restore databases must be distinct absolute paths.")
    if canonical.parent != delivery.parent:
        raise ValueError("Restore databases must share one staged directory.")
    if not canonical.is_file() or not delivery.is_file():
        raise ValueError("Restore databases must already exist.")

    _migrate_database(canonical, Path(__file__).with_name("migrations"), "security_schema_versions")
    _migrate_database(
        delivery,
        Path(__file__).with_name("delivery_migrations"),
        "delivery_schema_versions",
    )

    now_text = selected_now.astimezone(timezone.utc).isoformat()
    marker_text = str(selected_marker)
    metadata = json.dumps(
        {"restore_marker": marker_text, "reason": selected_reason},
        separators=(",", ":"),
        sort_keys=True,
    )
    connection = sqlite3.connect(canonical, timeout=10, isolation_level=None)
    try:
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        main_journal = connection.execute("PRAGMA main.journal_mode=DELETE").fetchone()[0]
        connection.execute("ATTACH DATABASE ? AS delivery", (str(delivery),))
        delivery_journal = connection.execute(
            "PRAGMA delivery.journal_mode=DELETE"
        ).fetchone()[0]
        if main_journal.casefold() != "delete" or delivery_journal.casefold() != "delete":
            raise ValueError("Restore sanitation requires rollback-journal SQLite databases.")
        if connection.execute("PRAGMA main.user_version").fetchone()[0] != 8:
            raise ValueError("Canonical restore database is not at schema version 8.")
        if connection.execute("PRAGMA delivery.user_version").fetchone()[0] != 1:
            raise ValueError("Delivery restore database is not at schema version 1.")

        connection.execute("BEGIN IMMEDIATE")
        try:
            revoked_sessions = connection.execute(
                """
                UPDATE sessions SET revoked_at=?,revocation_reason='restored_state_sanitized'
                WHERE revoked_at IS NULL
                """,
                (now_text,),
            ).rowcount
            invalidated_challenges = connection.execute(
                """
                UPDATE login_challenges SET invalidated_at=?
                WHERE consumed_at IS NULL AND invalidated_at IS NULL
                """,
                (now_text,),
            ).rowcount
            cancelled_legacy = connection.execute(
                """
                UPDATE email_delivery_outbox
                SET state='cancelled',claim_token_hash=NULL,completed_at=?,updated_at=?,
                    record_version=record_version+1
                WHERE state IN ('pending','claimed','executing')
                """,
                (now_text, now_text),
            ).rowcount
            cancelled_deliveries = connection.execute(
                """
                UPDATE delivery.email_deliveries
                SET state='cancelled',claim_token_hash=NULL,completed_at=?,updated_at=?,
                    record_version=record_version+1
                WHERE state IN ('pending','claimed','executing')
                """,
                (now_text, now_text),
            ).rowcount
            connection.execute(
                "UPDATE mutation_proposals SET state=CASE WHEN state='executing' "
                "THEN 'ambiguous_after_dispatch' ELSE 'failed_before_effect' END, "
                "updated_at=?,record_version=record_version+1 "
                "WHERE state IN ('proposed','confirmed','claimed','executing')",
                (now_text,),
            )
            connection.execute(
                "UPDATE prepared_mutation_plans SET ciphertext=NULL,receipt_nonce=NULL,receipt_ciphertext=NULL"
            )
            connection.execute(
                """
                INSERT INTO restore_sanitizations(
                    marker,reason,sanitized_at,revoked_session_count,
                    invalidated_challenge_count,cancelled_legacy_delivery_count
                ) VALUES(?,?,?,?,?,?)
                """,
                (
                    marker_text, selected_reason, now_text, revoked_sessions,
                    invalidated_challenges, cancelled_legacy,
                ),
            )
            connection.execute(
                """
                INSERT INTO delivery.delivery_restore_sanitizations(
                    marker,reason,sanitized_at,cancelled_delivery_count
                ) VALUES(?,?,?,?)
                """,
                (marker_text, selected_reason, now_text, cancelled_deliveries),
            )
            purge_after = (selected_now + timedelta(days=30)).astimezone(timezone.utc).isoformat()
            for household in connection.execute(
                "SELECT id,policy_version FROM households"
            ).fetchall():
                connection.execute(
                    """
                    INSERT INTO audit_events(
                        id,household_id,principal_id,session_id,startup_profile,trace_id,
                        event_type,decision_code,policy_version,redacted_metadata_json,
                        created_at,purge_after
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        str(uuid4()), household["id"], None, None, "family", marker_text,
                        "security.restore_sanitized", "security.restore_sanitized",
                        household["policy_version"], metadata, now_text, purge_after,
                    ),
                )
            connection.commit()
        except Exception:
            connection.rollback()
            raise
    finally:
        connection.close()
    return RestoreSanitationResult(
        selected_marker,
        revoked_sessions,
        invalidated_challenges,
        cancelled_legacy,
        cancelled_deliveries,
    )


def _migrate_database(path: Path, migrations_dir: Path, marker_table: str) -> None:
    migrations = {
        int(item.name.split("_", 1)[0]): item
        for item in migrations_dir.glob("[0-9][0-9][0-9][0-9]_*.sql")
    }
    if not migrations or set(migrations) != set(range(1, max(migrations) + 1)):
        raise ValueError("Restore migration chain is incomplete.")
    connection = sqlite3.connect(path, timeout=10, isolation_level=None)
    try:
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (marker_table,)
        ).fetchone()
        if version == 0 and table is None:
            raise ValueError("Restore database is not an initialized security database.")
        latest = max(migrations)
        if version > latest:
            raise ValueError("Restore database schema is newer than this binary.")
        for target in range(version + 1, latest + 1):
            connection.executescript(migrations[target].read_text(encoding="utf-8"))
            if connection.execute("PRAGMA user_version").fetchone()[0] != target:
                raise ValueError(f"Restore migration {target} did not set its version.")
    finally:
        connection.close()


def _validate_reason(value: str) -> str:
    reason = " ".join(value.split())
    if not 1 <= len(reason) <= 200 or any(ord(character) < 32 for character in reason):
        raise ValueError("Restore reason must be 1-200 printable characters.")
    return reason


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Sanitize offline staged Home MCP security databases before restore."
    )
    parser.add_argument("--canonical-database", required=True, type=Path)
    parser.add_argument("--delivery-database", required=True, type=Path)
    parser.add_argument("--reason", required=True)
    arguments = parser.parse_args()
    result = sanitize_restored_security_state(
        arguments.canonical_database,
        arguments.delivery_database,
        reason=arguments.reason,
    )
    print(json.dumps({"restore_marker": str(result.marker)}, sort_keys=True))


if __name__ == "__main__":
    main()

"""Purpose-specific store for outbound login-code delivery.

The delivery worker receives this database and a delivery-only key.  It never
opens the canonical identity database and never receives the context/session key.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import sqlite3
import stat
import threading
from typing import Iterator, Mapping
from uuid import UUID, uuid4

from .email_codes import EmailDeliveryLease, EmailDeliveryState
from .migration_lock import migration_file_lock
from .models import require_aware


def _iso(value: datetime) -> str:
    require_aware(value, "datetime")
    return value.astimezone(timezone.utc).isoformat()


def _datetime(value: str) -> datetime:
    result = datetime.fromisoformat(value)
    require_aware(result, "stored datetime")
    return result


@dataclass(frozen=True, slots=True)
class EmailDeliveryOutcome:
    delivery_id: UUID
    challenge_id: UUID
    state: EmailDeliveryState
    completed_at: datetime


class DeliveryRecipientDirectory:
    """Worker-only mapping from pseudonymous recipient refs to approved emails."""

    def __init__(self, recipients: tuple[str, ...], key: bytes) -> None:
        normalized = tuple(item.strip().casefold() for item in recipients)
        if not normalized or any("@" not in item for item in normalized):
            raise ValueError("Delivery recipients must be non-empty email addresses.")
        if len(set(normalized)) != len(normalized):
            raise ValueError("Delivery recipients must be unique.")
        self.recipients = frozenset(normalized)
        self._by_ref = {
            _recipient_ref(key, recipient): recipient for recipient in normalized
        }

    def resolve(self, recipient_ref: bytes) -> str | None:
        return self._by_ref.get(bytes(recipient_ref))


def load_delivery_recipient_directory(path: Path, key: bytes) -> DeliveryRecipientDirectory:
    if not path.is_absolute() or not path.is_file():
        raise ValueError("Delivery recipients file must be an absolute regular file.")
    if path.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
        raise ValueError("Delivery recipients file must be mounted read-only.")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError("Delivery recipients file is missing or invalid.") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("recipients"), list):
        raise ValueError("Delivery recipients file requires a recipients list.")
    if not all(isinstance(item, str) for item in payload["recipients"]):
        raise ValueError("Delivery recipients must be strings.")
    return DeliveryRecipientDirectory(tuple(payload["recipients"]), key)


def load_delivery_key(path: Path) -> bytes:
    if not path.is_absolute() or not path.is_file():
        raise ValueError("Delivery key file must be an absolute regular file.")
    if path.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
        raise ValueError("Delivery key file must be mounted read-only.")
    try:
        key = path.read_bytes().strip()
    except OSError as exc:
        raise ValueError("Delivery key file is unavailable.") from exc
    if len(key) < 32:
        raise ValueError("Delivery key must contain at least 32 bytes.")
    return key


class SqliteEmailDeliveryStore:
    """Narrow delivery queue with a cryptographic domain separate from identity."""

    def __init__(
        self,
        path: Path,
        key: bytes,
        *,
        recipients: DeliveryRecipientDirectory | None = None,
    ) -> None:
        if not path.is_absolute():
            raise ValueError("HOME_MCP_SECURITY_DELIVERY_DATABASE must be absolute.")
        if len(key) < 32:
            raise ValueError("Delivery key must contain at least 32 bytes.")
        self.path = path
        self._key = bytes(key)
        self._recipients = recipients
        self._lock = threading.RLock()
        path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    @classmethod
    def initialize_database(cls, path: Path, key: bytes) -> None:
        """Migrate the delivery schema without loading worker-only recipients."""
        cls(path, key)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        try:
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA busy_timeout = 10000")
            yield connection
        finally:
            connection.close()

    def _initialize(self) -> None:
        with migration_file_lock(self.path), self._connect() as connection:
            canonical_tables = connection.execute(
                """
                SELECT name FROM sqlite_master
                WHERE type='table' AND name IN ('principals','sessions','mutation_proposals')
                """
            ).fetchall()
            if canonical_tables:
                raise ValueError("Delivery database cannot be a canonical security database.")
            schema_exists = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='delivery_schema_versions'"
            ).fetchone()
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            existing_tables = connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
            if version == 0 and (schema_exists is not None or existing_tables):
                raise ValueError("Delivery database has an incomplete schema version.")
            migrations = {
                int(path.name.split("_", 1)[0]): path
                for path in Path(__file__).with_name("delivery_migrations").glob("[0-9][0-9][0-9][0-9]_*.sql")
            }
            if not migrations or set(migrations) != set(range(1, max(migrations) + 1)):
                raise ValueError("Delivery migrations are incomplete.")
            latest = max(migrations)
            if version > latest:
                raise ValueError(f"Unsupported delivery database version: {version}")
            for target in range(version + 1, latest + 1):
                connection.executescript(migrations[target].read_text(encoding="utf-8"))
                if connection.execute("PRAGMA user_version").fetchone()[0] != target:
                    raise ValueError(f"Delivery migration {target} did not set its version.")
            self._validate_schema(connection, latest)

    @staticmethod
    def _validate_schema(connection: sqlite3.Connection, latest: int) -> None:
        expected_tables = {
            "delivery_schema_versions",
            "email_deliveries",
            "delivery_restore_sanitizations",
        }
        actual_tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
        if not expected_tables.issubset(actual_tables):
            raise ValueError("Delivery database schema is incomplete.")
        versions = [
            row[0]
            for row in connection.execute(
                "SELECT version FROM delivery_schema_versions ORDER BY version"
            )
        ]
        if versions != list(range(1, latest + 1)):
            raise ValueError("Delivery migration history is incomplete.")
        if connection.execute("PRAGMA foreign_key_check").fetchall():
            raise ValueError("Delivery database violates foreign keys.")
        integrity = connection.execute("PRAGMA quick_check").fetchone()
        if integrity is None or integrity[0] != "ok":
            raise ValueError("Delivery database failed integrity validation.")

    def code_for(self, challenge_id: UUID) -> str:
        digest = self._mac(b"otp-v1\0" + challenge_id.bytes)
        return f"{int.from_bytes(digest[:8], 'big') % 1_000_000:06d}"

    def enqueue(
        self,
        challenge_id: UUID,
        recipient: str,
        *,
        expires_at: datetime,
        now: datetime,
    ) -> UUID:
        require_aware(now, "now")
        require_aware(expires_at, "expires_at")
        delivery_id = uuid4()
        recipient_ref = _recipient_ref(self._key, recipient.strip().casefold())
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    INSERT INTO email_deliveries(
                        id,challenge_id,recipient_ref,state,attempt_count,created_at,
                        updated_at,expires_at,record_version
                    ) VALUES(?,?,?,?,0,?,?,?,1)
                    """,
                    (
                        str(delivery_id), str(challenge_id), recipient_ref,
                        EmailDeliveryState.PENDING.value, _iso(now), _iso(now),
                        _iso(expires_at),
                    ),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return delivery_id

    def state_for_challenge(self, challenge_id: UUID) -> EmailDeliveryState | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT state FROM email_deliveries WHERE challenge_id=?",
                (str(challenge_id),),
            ).fetchone()
        return EmailDeliveryState(row["state"]) if row is not None else None

    def claim(
        self,
        *,
        now: datetime,
        stale_after: timedelta = timedelta(minutes=2),
    ) -> EmailDeliveryLease | None:
        require_aware(now, "now")
        if self._recipients is None:
            raise RuntimeError("Delivery claims require a worker recipient directory.")
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    """
                    DELETE FROM email_deliveries
                    WHERE outcome_acknowledged_at IS NOT NULL
                      AND completed_at IS NOT NULL AND completed_at<=?
                    """,
                    (_iso(now - timedelta(days=30)),),
                )
                self._reconcile_stale(connection, now, now - stale_after)
                row = connection.execute(
                    """
                    SELECT * FROM email_deliveries
                    WHERE state=? AND attempt_count=0 AND expires_at>?
                    ORDER BY created_at,id LIMIT 1
                    """,
                    (EmailDeliveryState.PENDING.value, _iso(now)),
                ).fetchone()
                if row is None:
                    connection.commit()
                    return None
                recipient = self._recipients.resolve(row["recipient_ref"])
                if recipient is None:
                    self._finish_row(
                        connection, row["id"], EmailDeliveryState.FAILED_BEFORE_EFFECT, now
                    )
                    connection.commit()
                    return None
                claim_token = secrets.token_urlsafe(32)
                claim_hash = self._mac(b"claim-v1\0" + claim_token.encode("ascii"))
                changed = connection.execute(
                    """
                    UPDATE email_deliveries
                    SET state=?,attempt_count=1,claim_token_hash=?,claimed_at=?,updated_at=?,
                        record_version=record_version+1
                    WHERE id=? AND state=? AND attempt_count=0
                    """,
                    (
                        EmailDeliveryState.CLAIMED.value, claim_hash, _iso(now), _iso(now),
                        row["id"], EmailDeliveryState.PENDING.value,
                    ),
                ).rowcount
                if changed != 1:
                    raise RuntimeError("Email delivery claim failed.")
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        delivery_id = UUID(row["id"])
        challenge_id = UUID(row["challenge_id"])
        idempotency_key = "home-mcp-login-" + hmac.new(
            self._key, b"idempotency-v1\0" + delivery_id.bytes, hashlib.sha256
        ).hexdigest()
        return EmailDeliveryLease(
            delivery_id,
            challenge_id,
            claim_token,
            recipient,
            self.code_for(challenge_id),
            _datetime(row["expires_at"]),
            idempotency_key,
        )

    def mark_executing(self, lease: EmailDeliveryLease, *, now: datetime) -> None:
        claim_hash = self._mac(b"claim-v1\0" + lease.claim_token.encode("ascii"))
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            changed = connection.execute(
                """
                UPDATE email_deliveries
                SET state=?,executing_at=?,updated_at=?,record_version=record_version+1
                WHERE id=? AND challenge_id=? AND state=? AND claim_token_hash=?
                """,
                (
                    EmailDeliveryState.EXECUTING.value, _iso(now), _iso(now),
                    str(lease.delivery_id), str(lease.challenge_id),
                    EmailDeliveryState.CLAIMED.value, claim_hash,
                ),
            ).rowcount
            if changed != 1:
                connection.rollback()
                raise RuntimeError("Email delivery is not claimable for execution.")
            connection.commit()

    def finish(
        self,
        lease: EmailDeliveryLease,
        state: EmailDeliveryState,
        *,
        now: datetime,
    ) -> None:
        if state not in {
            EmailDeliveryState.SUCCEEDED,
            EmailDeliveryState.FAILED_BEFORE_EFFECT,
            EmailDeliveryState.AMBIGUOUS_AFTER_DISPATCH,
        }:
            raise ValueError("Email delivery outcome is not terminal.")
        claim_hash = self._mac(b"claim-v1\0" + lease.claim_token.encode("ascii"))
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT id FROM email_deliveries
                WHERE id=? AND challenge_id=? AND state=? AND claim_token_hash=?
                """,
                (
                    str(lease.delivery_id), str(lease.challenge_id),
                    EmailDeliveryState.EXECUTING.value, claim_hash,
                ),
            ).fetchone()
            if row is None:
                connection.rollback()
                raise RuntimeError("Email delivery outcome is not recordable.")
            self._finish_row(connection, str(lease.delivery_id), state, now)
            connection.commit()

    def unacknowledged_outcomes(self, *, limit: int = 100) -> tuple[EmailDeliveryOutcome, ...]:
        if not 1 <= limit <= 1000:
            raise ValueError("Outcome batch limit is invalid.")
        terminal = tuple(
            state.value
            for state in (
                EmailDeliveryState.SUCCEEDED,
                EmailDeliveryState.FAILED_BEFORE_EFFECT,
                EmailDeliveryState.AMBIGUOUS_AFTER_DISPATCH,
                EmailDeliveryState.EXPIRED,
                EmailDeliveryState.CANCELLED,
            )
        )
        placeholders = ",".join("?" for _ in terminal)
        with self._connect() as connection:
            rows = connection.execute(
                f"""
                SELECT id,challenge_id,state,completed_at,updated_at
                FROM email_deliveries
                WHERE outcome_acknowledged_at IS NULL AND state IN ({placeholders})
                ORDER BY COALESCE(completed_at,updated_at),id LIMIT ?
                """,
                (*terminal, limit),
            ).fetchall()
        return tuple(
            EmailDeliveryOutcome(
                UUID(row["id"]), UUID(row["challenge_id"]),
                EmailDeliveryState(row["state"]),
                _datetime(row["completed_at"] or row["updated_at"]),
            )
            for row in rows
        )

    def acknowledge_outcome(
        self,
        outcome: EmailDeliveryOutcome,
        *,
        now: datetime,
    ) -> None:
        with self._lock, self._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            changed = connection.execute(
                """
                UPDATE email_deliveries SET outcome_acknowledged_at=?,updated_at=?,
                    record_version=record_version+1
                WHERE id=? AND challenge_id=? AND state=?
                  AND outcome_acknowledged_at IS NULL
                """,
                (
                    _iso(now), _iso(now), str(outcome.delivery_id),
                    str(outcome.challenge_id), outcome.state.value,
                ),
            ).rowcount
            if changed not in {0, 1}:
                connection.rollback()
                raise RuntimeError("Email delivery outcome acknowledgement failed.")
            connection.commit()

    def _reconcile_stale(
        self,
        connection: sqlite3.Connection,
        now: datetime,
        stale_before: datetime,
    ) -> None:
        rows = connection.execute(
            """
            SELECT id,state FROM email_deliveries
            WHERE (state=? AND expires_at<=?)
               OR (state IN (?,?) AND updated_at<=?)
            """,
            (
                EmailDeliveryState.PENDING.value, _iso(now),
                EmailDeliveryState.CLAIMED.value, EmailDeliveryState.EXECUTING.value,
                _iso(stale_before),
            ),
        ).fetchall()
        for row in rows:
            state = (
                EmailDeliveryState.EXPIRED
                if row["state"] == EmailDeliveryState.PENDING.value
                else EmailDeliveryState.FAILED_BEFORE_EFFECT
                if row["state"] == EmailDeliveryState.CLAIMED.value
                else EmailDeliveryState.AMBIGUOUS_AFTER_DISPATCH
            )
            self._finish_row(connection, row["id"], state, now)

    @staticmethod
    def _finish_row(
        connection: sqlite3.Connection,
        delivery_id: str,
        state: EmailDeliveryState,
        now: datetime,
    ) -> None:
        connection.execute(
            """
            UPDATE email_deliveries
            SET state=?,claim_token_hash=NULL,completed_at=?,updated_at=?,
                record_version=record_version+1
            WHERE id=?
            """,
            (state.value, _iso(now), _iso(now), delivery_id),
        )

    def _mac(self, value: bytes) -> bytes:
        return hmac.new(self._key, b"bcgmcp-delivery-v1\0" + value, hashlib.sha256).digest()


def _recipient_ref(key: bytes, recipient: str) -> bytes:
    return hmac.new(
        key,
        b"bcgmcp-delivery-recipient-v1\0" + recipient.encode("utf-8"),
        hashlib.sha256,
    ).digest()

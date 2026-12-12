from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Iterator
import uuid


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


@dataclass(frozen=True)
class PendingAction:
    id: str
    conversation_id: str
    principal_id: str
    tool_name: str
    arguments: dict[str, Any]
    arguments_sha256: str
    call_id: str
    continuation: dict[str, Any]
    status: str
    expires_at: str


class Database:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.initialize()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        try:
            yield connection
            connection.commit()
        finally:
            connection.close()

    def initialize(self) -> None:
        with self._lock, self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:
                existing = {
                    row[0]
                    for row in db.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name IN "
                        "('conversations','messages','pending_actions')"
                    )
                }
                if existing:
                    raise RuntimeError("Unversioned Family PWA database requires an explicit migration.")
            elif version not in {2, 3}:
                raise RuntimeError(f"Unsupported Family PWA database schema version: {version}")
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS conversations (
                    id TEXT PRIMARY KEY,
                    principal_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS messages (
                    id TEXT PRIMARY KEY,
                    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
                    role TEXT NOT NULL CHECK (role IN ('user', 'assistant')),
                    content TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS messages_conversation_created
                    ON messages(conversation_id, created_at);
                CREATE TABLE IF NOT EXISTS pending_actions (
                    id TEXT PRIMARY KEY,
                    conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
                    principal_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    arguments_json TEXT NOT NULL,
                    arguments_sha256 TEXT NOT NULL,
                    call_id TEXT NOT NULL,
                    continuation_json TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN (
                        'pending', 'submitted', 'executed', 'rejected', 'expired', 'failed', 'ambiguous'
                    )),
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    submitted_at TEXT,
                    resolved_at TEXT,
                    result_json TEXT
                );
                """
            )
            db.execute("""CREATE TABLE IF NOT EXISTS task_action_ui (
                proposal_id TEXT PRIMARY KEY,
                principal_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                intent_json TEXT NOT NULL,
                preview_json TEXT NOT NULL,
                local_state TEXT NOT NULL CHECK(local_state IN (
                    'pending','submitted','succeeded','failed_before_effect',
                    'ambiguous_after_dispatch','cancelled','expired'
                )),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )""")
            db.execute("PRAGMA user_version=3")
            db.execute(
                """UPDATE pending_actions
                   SET status='ambiguous', resolved_at=?,
                       result_json=?
                   WHERE status='submitted'""",
                (utc_now(), canonical_json({"reason": "interrupted_after_submission"})),
            )
            db.execute("UPDATE task_action_ui SET local_state='ambiguous_after_dispatch',updated_at=? WHERE local_state='submitted'", (utc_now(),))

    def check(self) -> None:
        with self._lock, self.connect() as db:
            row = db.execute("PRAGMA quick_check").fetchone()
            if row is None or row[0] != "ok":
                raise RuntimeError("Database integrity check failed.")

    def create_conversation(self, principal_id: str, first_message: str) -> str:
        conversation_id = str(uuid.uuid4())
        now = utc_now()
        title = " ".join(first_message.strip().split())[:80] or "New conversation"
        with self._lock, self.connect() as db:
            db.execute(
                "INSERT INTO conversations(id,principal_id,title,created_at,updated_at) VALUES(?,?,?,?,?)",
                (conversation_id, principal_id, title, now, now),
            )
        return conversation_id

    def require_conversation(self, conversation_id: str, principal_id: str) -> None:
        with self._lock, self.connect() as db:
            row = db.execute(
                "SELECT 1 FROM conversations WHERE id=? AND principal_id=?",
                (conversation_id, principal_id),
            ).fetchone()
        if row is None:
            raise KeyError("Conversation not found.")

    def add_message(self, conversation_id: str, role: str, content: str) -> None:
        now = utc_now()
        with self._lock, self.connect() as db:
            db.execute(
                "INSERT INTO messages(id,conversation_id,role,content,created_at) VALUES(?,?,?,?,?)",
                (str(uuid.uuid4()), conversation_id, role, content, now),
            )
            db.execute("UPDATE conversations SET updated_at=? WHERE id=?", (now, conversation_id))

    def messages(self, conversation_id: str, principal_id: str) -> list[dict[str, str]]:
        self.require_conversation(conversation_id, principal_id)
        with self._lock, self.connect() as db:
            rows = db.execute(
                "SELECT role,content,created_at FROM messages WHERE conversation_id=? ORDER BY created_at,id",
                (conversation_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def create_pending_action(
        self,
        *,
        action_id: str,
        conversation_id: str,
        principal_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        call_id: str,
        continuation: dict[str, Any],
        expires_at: str,
    ) -> PendingAction:
        arguments_json = canonical_json(arguments)
        digest = hashlib.sha256(arguments_json.encode("utf-8")).hexdigest()
        now = utc_now()
        with self._lock, self.connect() as db:
            db.execute(
                """INSERT INTO pending_actions(
                    id,conversation_id,principal_id,tool_name,arguments_json,arguments_sha256,
                    call_id,continuation_json,status,expires_at,created_at
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    action_id,
                    conversation_id,
                    principal_id,
                    tool_name,
                    arguments_json,
                    digest,
                    call_id,
                    canonical_json(continuation),
                    "pending",
                    expires_at,
                    now,
                ),
            )
        return self.pending_action(action_id, principal_id)

    def pending_action(self, action_id: str, principal_id: str) -> PendingAction:
        with self._lock, self.connect() as db:
            row = db.execute(
                "SELECT * FROM pending_actions WHERE id=? AND principal_id=?",
                (action_id, principal_id),
            ).fetchone()
        if row is None:
            raise KeyError("Pending action not found.")
        return PendingAction(
            id=row["id"],
            conversation_id=row["conversation_id"],
            principal_id=row["principal_id"],
            tool_name=row["tool_name"],
            arguments=json.loads(row["arguments_json"]),
            arguments_sha256=row["arguments_sha256"],
            call_id=row["call_id"],
            continuation=json.loads(row["continuation_json"]),
            status=row["status"],
            expires_at=row["expires_at"],
        )

    def submit_action(self, action_id: str, principal_id: str) -> PendingAction:
        with self._lock, self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT status FROM pending_actions WHERE id=? AND principal_id=?",
                (action_id, principal_id),
            ).fetchone()
            if row is None:
                raise KeyError("Pending action not found.")
            if row["status"] != "pending":
                raise RuntimeError(f"Action cannot execute from state: {row['status']}")
            changed = db.execute(
                """UPDATE pending_actions SET status='submitted',submitted_at=?
                   WHERE id=? AND principal_id=? AND status='pending'""",
                (utc_now(), action_id, principal_id),
            ).rowcount
            if changed != 1:
                raise RuntimeError("Action was claimed by another request.")
        return self.pending_action(action_id, principal_id)

    def finish_submission(self, action_id: str, status: str, result: Any = None) -> None:
        if status not in {"executed", "failed", "ambiguous"}:
            raise ValueError("Invalid execution result state.")
        with self._lock, self.connect() as db:
            changed = db.execute(
                """UPDATE pending_actions SET status=?,resolved_at=?,result_json=?
                   WHERE id=? AND status='submitted'""",
                (status, utc_now(), canonical_json(result) if result is not None else None, action_id),
            ).rowcount
        if changed != 1:
            raise RuntimeError("Submitted action could not be finalized.")

    def resolve_pending(self, action_id: str, status: str, result: Any = None) -> None:
        if status not in {"rejected", "expired"}:
            raise ValueError("Invalid pending action resolution state.")
        with self._lock, self.connect() as db:
            changed = db.execute(
                """UPDATE pending_actions SET status=?,resolved_at=?,result_json=?
                   WHERE id=? AND status='pending'""",
                (status, utc_now(), canonical_json(result) if result is not None else None, action_id),
            ).rowcount
        if changed != 1:
            raise RuntimeError("Pending action was already claimed or resolved.")

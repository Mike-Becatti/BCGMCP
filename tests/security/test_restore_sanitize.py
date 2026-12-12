from __future__ import annotations

import asyncio
from contextlib import closing
from datetime import timedelta
from pathlib import Path
import sqlite3
import tempfile
import unittest
from uuid import uuid4

from home_mcp_server.security import (
    DeliveryRecipientDirectory,
    EmailDeliveryState,
    SqliteEmailDeliveryStore,
    sanitize_restored_security_state,
)
from home_mcp_server.security.email_codes import SyntheticEmailCodeDelivery
from home_mcp_server.security.email_worker import CanonicalEmailDeliveryWorker

from .helpers import NOW
from .test_durable_security import make_config, make_store
from .test_email_outbox import DELIVERY_KEY


INGRESS_HASH = b"r" * 32


class RestoreSanitationTests(unittest.TestCase):
    def test_restore_revokes_sessions_codes_and_nonterminal_delivery_state(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            canonical_path = root / "security.sqlite3"
            delivery_path = root / "delivery.sqlite3"
            config = make_config()
            member = config.members[0]
            canonical = make_store(canonical_path, config)
            delivery = SqliteEmailDeliveryStore(delivery_path, DELIVERY_KEY)
            worker_delivery = SqliteEmailDeliveryStore(
                delivery_path,
                DELIVERY_KEY,
                recipients=DeliveryRecipientDirectory((member.login,), DELIVERY_KEY),
            )
            provider = SyntheticEmailCodeDelivery(frozenset({member.login}))
            worker = CanonicalEmailDeliveryWorker(
                worker_delivery,
                provider,
                concurrency=1,
                poll_seconds=1,
                stale_after=timedelta(minutes=2),
                clock=lambda: NOW,
            )

            first_id, first_expiry, first_code, recipient = canonical.begin_email_challenge(
                member.login,
                "restore-fixture",
                now=NOW,
                code_factory=delivery.code_for,
                ingress_principal_id=member.principal_id,
                ingress_subject_hash=INGRESS_HASH,
            )
            self.assertEqual(recipient, member.login)
            delivery.enqueue(
                first_id, recipient, expires_at=first_expiry, now=NOW
            )
            self.assertEqual(
                asyncio.run(worker.process_once()), (EmailDeliveryState.SUCCEEDED,)
            )
            first_outcome = delivery.unacknowledged_outcomes()[0]
            canonical.record_email_delivery_outcome(
                first_outcome.delivery_id,
                first_outcome.challenge_id,
                first_outcome.state,
                now=NOW,
            )
            delivery.acknowledge_outcome(first_outcome, now=NOW)
            token, _ = canonical.complete_email_challenge(
                first_id,
                first_code,
                delivery_state=EmailDeliveryState.SUCCEEDED,
                ingress_subject_hash=INGRESS_HASH,
                now=NOW + timedelta(seconds=1),
            )

            second_now = NOW + timedelta(minutes=2)
            second_id, second_expiry, second_code, recipient = canonical.begin_email_challenge(
                member.login,
                "restore-fixture",
                now=second_now,
                code_factory=delivery.code_for,
                ingress_principal_id=member.principal_id,
                ingress_subject_hash=INGRESS_HASH,
            )
            delivery.enqueue(
                second_id, recipient, expires_at=second_expiry, now=second_now
            )
            second_worker = CanonicalEmailDeliveryWorker(
                worker_delivery,
                provider,
                concurrency=1,
                poll_seconds=1,
                stale_after=timedelta(minutes=2),
                clock=lambda: second_now,
            )
            self.assertEqual(
                asyncio.run(second_worker.process_once()), (EmailDeliveryState.SUCCEEDED,)
            )
            with closing(sqlite3.connect(canonical_path)) as connection:
                connection.execute(
                    """
                    INSERT INTO email_delivery_outbox(
                        id,challenge_id,state,attempt_count,created_at,updated_at,
                        expires_at,record_version
                    ) VALUES(?,?,?,0,?,?,?,1)
                    """,
                    (
                        str(uuid4()), str(second_id), EmailDeliveryState.PENDING.value,
                        second_now.isoformat(), second_now.isoformat(),
                        second_expiry.isoformat(),
                    ),
                )
                connection.commit()

            pending_id = uuid4()
            claimed_id = uuid4()
            executing_id = uuid4()
            for offset, challenge_id in enumerate((pending_id, claimed_id, executing_id), start=1):
                delivery.enqueue(
                    challenge_id,
                    member.login,
                    expires_at=second_now + timedelta(minutes=10),
                    now=second_now + timedelta(seconds=offset),
                )
            claimed = worker_delivery.claim(now=second_now + timedelta(seconds=10))
            self.assertEqual(claimed.challenge_id, pending_id)
            executing = worker_delivery.claim(now=second_now + timedelta(seconds=11))
            self.assertEqual(executing.challenge_id, claimed_id)
            worker_delivery.mark_executing(
                executing, now=second_now + timedelta(seconds=11)
            )

            result = sanitize_restored_security_state(
                canonical_path,
                delivery_path,
                reason="staged restore test",
                now=NOW + timedelta(minutes=3),
            )
            self.assertEqual(result.revoked_sessions, 1)
            self.assertEqual(result.cancelled_legacy_deliveries, 1)
            self.assertEqual(result.cancelled_deliveries, 3)

            with self.assertRaises(PermissionError):
                canonical.context_for_session_token(
                    token,
                    ingress_subject_hash=INGRESS_HASH,
                    now=NOW + timedelta(minutes=4),
                )
            with self.assertRaises(PermissionError):
                canonical.complete_email_challenge(
                    second_id,
                    second_code,
                    delivery_state=EmailDeliveryState.SUCCEEDED,
                    ingress_subject_hash=INGRESS_HASH,
                    now=NOW + timedelta(minutes=4),
                )

            with closing(sqlite3.connect(canonical_path)) as connection:
                session = connection.execute(
                    "SELECT revoked_at,revocation_reason FROM sessions"
                ).fetchone()
                challenge = connection.execute(
                    "SELECT invalidated_at FROM login_challenges WHERE id=?",
                    (str(second_id),),
                ).fetchone()
                marker = connection.execute(
                    "SELECT reason FROM restore_sanitizations WHERE marker=?",
                    (str(result.marker),),
                ).fetchone()
                audit = connection.execute(
                    """
                    SELECT trace_id,redacted_metadata_json FROM audit_events
                    WHERE event_type='security.restore_sanitized'
                    """
                ).fetchone()
                legacy_state = connection.execute(
                    "SELECT state FROM email_delivery_outbox WHERE challenge_id=?",
                    (str(second_id),),
                ).fetchone()[0]
            self.assertIsNotNone(session[0])
            self.assertEqual(session[1], "restored_state_sanitized")
            self.assertIsNotNone(challenge[0])
            self.assertEqual(marker[0], "staged restore test")
            self.assertEqual(audit[0], str(result.marker))
            self.assertNotIn(token, audit[1])
            self.assertEqual(legacy_state, EmailDeliveryState.CANCELLED.value)

            with closing(sqlite3.connect(delivery_path)) as connection:
                states = dict(
                    connection.execute(
                        "SELECT challenge_id,state FROM email_deliveries"
                    ).fetchall()
                )
                delivery_marker = connection.execute(
                    "SELECT reason FROM delivery_restore_sanitizations WHERE marker=?",
                    (str(result.marker),),
                ).fetchone()
            self.assertEqual(states[str(second_id)], EmailDeliveryState.SUCCEEDED.value)
            for challenge_id in (pending_id, claimed_id, executing_id):
                self.assertEqual(states[str(challenge_id)], EmailDeliveryState.CANCELLED.value)
            self.assertEqual(delivery_marker[0], "staged restore test")

    def test_restore_transaction_rolls_back_both_databases_on_marker_conflict(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            canonical_path = root / "security.sqlite3"
            delivery_path = root / "delivery.sqlite3"
            config = make_config()
            canonical = make_store(canonical_path, config)
            delivery = SqliteEmailDeliveryStore(delivery_path, DELIVERY_KEY)
            canonical.context_for_login(config.members[0].login, now=NOW)
            pending_challenge = uuid4()
            delivery.enqueue(
                pending_challenge,
                config.members[0].login,
                expires_at=NOW + timedelta(minutes=10),
                now=NOW,
            )
            marker = uuid4()
            with closing(sqlite3.connect(delivery_path)) as connection:
                connection.execute(
                    """
                    INSERT INTO delivery_restore_sanitizations(
                        marker,reason,sanitized_at,cancelled_delivery_count
                    ) VALUES(?,?,?,0)
                    """,
                    (str(marker), "existing marker", NOW.isoformat()),
                )
                connection.commit()

            with self.assertRaises(sqlite3.IntegrityError):
                sanitize_restored_security_state(
                    canonical_path,
                    delivery_path,
                    reason="must roll back",
                    now=NOW + timedelta(minutes=1),
                    marker=marker,
                )

            with closing(sqlite3.connect(canonical_path)) as connection:
                self.assertIsNone(
                    connection.execute("SELECT revoked_at FROM sessions").fetchone()[0]
                )
                self.assertEqual(
                    connection.execute(
                        "SELECT COUNT(*) FROM restore_sanitizations WHERE marker=?",
                        (str(marker),),
                    ).fetchone()[0],
                    0,
                )
            with closing(sqlite3.connect(delivery_path)) as connection:
                self.assertEqual(
                    connection.execute(
                        "SELECT state FROM email_deliveries WHERE challenge_id=?",
                        (str(pending_challenge),),
                    ).fetchone()[0],
                    EmailDeliveryState.PENDING.value,
                )

    def test_restore_accepts_the_complete_canonical_migration_chain(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            canonical_path = root / "security.sqlite3"
            delivery_path = root / "delivery.sqlite3"
            config = make_config()
            make_store(canonical_path, config)
            SqliteEmailDeliveryStore(delivery_path, DELIVERY_KEY)

            result = sanitize_restored_security_state(
                canonical_path,
                delivery_path,
                reason="fully migrated staged restore",
                now=NOW,
            )
            with closing(sqlite3.connect(canonical_path)) as connection:
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 8)
                self.assertEqual(
                    connection.execute(
                        "SELECT COUNT(*) FROM restore_sanitizations WHERE marker=?",
                        (str(result.marker),),
                    ).fetchone()[0],
                    1,
                )


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import asyncio
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import threading
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch
from uuid import UUID

from home_mcp_server.security import (
    DeliveryRecipientDirectory,
    ContextEnvelopeError,
    EmailDeliveryFailure,
    EmailDeliveryState,
    HmacContextEnvelopeCodec,
    PolicyEngine,
    PolicySecurityKernel,
    SqliteEmailDeliveryStore,
    StartupProfile,
)
from home_mcp_server.security.delivery_reconciler import CanonicalDeliveryOutcomeReconciler
from home_mcp_server.security.email_worker import (
    CanonicalEmailDeliveryWorker,
    create_email_delivery_worker,
)
from home_mcp_server.security.factories import (
    CanonicalPwaSecurityGateway,
    DISPATCHER_AUDIENCE,
    DurableContextVerifier,
)
from home_mcp_server.security.ingress import (
    HmacIngressAssertionCodec,
    IngressKeyRing,
    IngressRequestVerifier,
    SqliteIngressReplayStore,
)
from home_mcp_server.security.sqlite_store import SqliteSecurityStore

from .test_durable_security import KEY, assert_authentication_denied, make_config, make_store


DELIVERY_KEY = b"delivery-domain-test-key-000000000000000000000000"
INGRESS_SIGNING_KEY = b"ingress-signing-test-key-000000000000000000000"
INGRESS_BINDING_KEY = b"ingress-binding-test-key-000000000000000000000"


class ScenarioProvider:
    production_ready = True

    def __init__(self, failure: EmailDeliveryFailure | Exception | None = None) -> None:
        self.failure = failure
        self.calls: list[dict[str, object]] = []

    async def send_code(
        self,
        recipient: str,
        code: str,
        *,
        expires_at: datetime,
        idempotency_key: str,
    ) -> None:
        self.calls.append(
            {
                "recipient": recipient,
                "code": code,
                "expires_at": expires_at,
                "idempotency_key": idempotency_key,
            }
        )
        if self.failure is not None:
            raise self.failure


class EmailOutboxTests(unittest.TestCase):
    def test_cached_ingress_identity_cannot_outlive_assertion_expiry(self):
        with tempfile.TemporaryDirectory() as directory:
            _, _, _, _, gateway, make_request = self._scenario(Path(directory))
            request = make_request()
            verified = gateway.verify_ingress(request)
            with patch(
                "home_mcp_server.security.factories.datetime", wraps=datetime
            ) as clock:
                clock.now.return_value = verified.expires_at
                with self.assertRaises(Exception) as raised:
                    gateway.verify_ingress(request)
            self.assertEqual(getattr(raised.exception, "status_code", 401), 401)
            self.assertIn("expired", str(raised.exception))

    def _scenario(self, root: Path):
        config = make_config()
        canonical_path = root / "security.sqlite3"
        delivery_path = root / "delivery.sqlite3"
        canonical = make_store(canonical_path, config)
        delivery = SqliteEmailDeliveryStore(delivery_path, DELIVERY_KEY)
        worker_delivery = SqliteEmailDeliveryStore(
            delivery_path,
            DELIVERY_KEY,
            recipients=DeliveryRecipientDirectory(
                tuple(member.login for member in config.members if member.active),
                DELIVERY_KEY,
            ),
        )
        ingress_codec = HmacIngressAssertionCodec(
            IngressKeyRing(
                "test-key",
                {"test-key": INGRESS_SIGNING_KEY},
                INGRESS_BINDING_KEY,
            ),
            deployment_id="test-deployment",
            issuer="test-ingress-proxy",
            origin="tailscale-sidecar",
        )
        gateway = CanonicalPwaSecurityGateway(
            config,
            canonical,
            HmacContextEnvelopeCodec(KEY),
            PolicySecurityKernel(config.descriptors, PolicyEngine(config.policy)),
            delivery,
            IngressRequestVerifier(
                ingress_codec,
                SqliteIngressReplayStore(canonical_path),
            ),
            context_ttl=timedelta(minutes=5),
        )

        def request(
            *,
            method: str = "POST",
            path: str = "/api/auth/request-code",
            cookies: dict[str, str] | None = None,
            subject: str | None = None,
            login: str | None = None,
            include_assertion: bool = True,
        ) -> SimpleNamespace:
            now = datetime.now(timezone.utc)
            assertion = ingress_codec.mint(
                method=method,
                path=path,
                raw_query=b"",
                host="family.test",
                tailscale_subject=subject or config.members[0].tailscale_subject,
                tailscale_login=login or config.members[0].tailscale_login,
                tailscale_name="Admin's device",
                now=now,
            )
            headers = {
                "host": "family.test",
                "Tailscale-User-Login": "forged-legacy-header@example.com",
            }
            if include_assertion:
                headers["X-BCGMCP-Ingress-Assertion"] = assertion
            return SimpleNamespace(
                method=method,
                url=SimpleNamespace(path=path),
                scope={"query_string": b""},
                headers=headers,
                cookies=cookies or {},
                client=SimpleNamespace(host="127.0.0.1"),
            )

        return config, canonical, delivery, worker_delivery, gateway, request

    @staticmethod
    def _http_contract(receipt) -> tuple[int, dict[str, str]]:
        return 200, {
            "challenge_id": receipt.challenge_id,
            "expires_at": receipt.expires_at.isoformat(),
        }

    def test_registered_and_unregistered_requests_have_identical_contract_and_separate_db(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config, _, _, _, gateway, request = self._scenario(root)
            registered = asyncio.run(gateway.begin_login(request(), config.members[0].login))
            unregistered = asyncio.run(gateway.begin_login(request(), "unknown@example.com"))

            self.assertEqual(self._http_contract(registered)[0], 200)
            self.assertEqual(
                set(self._http_contract(registered)[1]),
                set(self._http_contract(unregistered)[1]),
            )
            with closing(sqlite3.connect(root / "security.sqlite3")) as canonical:
                self.assertIsNone(
                    canonical.execute(
                        "SELECT name FROM sqlite_master WHERE name='email_deliveries'"
                    ).fetchone()
                )
            with closing(sqlite3.connect(root / "delivery.sqlite3")) as delivery:
                self.assertEqual(
                    delivery.execute("SELECT COUNT(*) FROM email_deliveries").fetchone()[0],
                    1,
                )
                columns = {
                    row[1] for row in delivery.execute("PRAGMA table_info(email_deliveries)")
                }
                canonical_tables = delivery.execute(
                    """
                    SELECT name FROM sqlite_master WHERE name IN (
                        'principals','memberships','sessions','mutation_proposals','audit_events'
                    )
                    """
                ).fetchall()
            self.assertFalse(
                {"recipient", "email", "code", "api_key", "session_token"} & columns
            )
            self.assertEqual(canonical_tables, [])

    def test_provider_outcomes_are_reconciled_without_worker_canonical_access(self):
        scenarios = (
            (None, EmailDeliveryState.SUCCEEDED, False),
            (
                EmailDeliveryFailure(ambiguous_after_dispatch=True),
                EmailDeliveryState.AMBIGUOUS_AFTER_DISPATCH,
                True,
            ),
            (
                EmailDeliveryFailure(ambiguous_after_dispatch=False),
                EmailDeliveryState.FAILED_BEFORE_EFFECT,
                True,
            ),
        )
        for failure, expected_state, invalidated in scenarios:
            with self.subTest(state=expected_state), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                config, canonical, delivery, worker_delivery, gateway, request = self._scenario(root)
                receipt = asyncio.run(gateway.begin_login(request(), config.members[0].login))
                provider = ScenarioProvider(failure)
                now = datetime.now(timezone.utc)
                worker = CanonicalEmailDeliveryWorker(
                    worker_delivery,
                    provider,
                    concurrency=1,
                    poll_seconds=1,
                    stale_after=timedelta(minutes=2),
                    clock=lambda: now,
                )
                self.assertEqual(provider.calls, [])
                self.assertEqual(asyncio.run(worker.process_once()), (expected_state,))
                self.assertEqual(asyncio.run(worker.process_once()), ())
                self.assertEqual(len(provider.calls), 1)
                reconciler = CanonicalDeliveryOutcomeReconciler(
                    canonical, delivery, clock=lambda: now
                )
                self.assertEqual(reconciler.process_once(), 1)
                self.assertEqual(reconciler.process_once(), 0)

                with closing(sqlite3.connect(root / "security.sqlite3")) as connection:
                    challenge = connection.execute(
                        "SELECT invalidated_at FROM login_challenges WHERE id=?",
                        (receipt.challenge_id,),
                    ).fetchone()
                    audit = connection.execute(
                        """
                        SELECT principal_id,redacted_metadata_json FROM audit_events
                        WHERE event_type LIKE 'authentication.delivery_%'
                        ORDER BY created_at DESC LIMIT 1
                        """
                    ).fetchone()
                self.assertEqual(challenge[0] is not None, invalidated)
                self.assertEqual(audit, (None, "{}"))
                self.assertFalse(hasattr(worker, "_canonical"))

    def test_successful_delivery_is_required_before_session_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config, canonical, delivery, worker_delivery, gateway, request = self._scenario(root)
            receipt = asyncio.run(gateway.begin_login(request(), config.members[0].login))
            code = worker_delivery.code_for(UUID(receipt.challenge_id))
            with self.assertRaises(PermissionError):
                asyncio.run(
                    gateway.complete_login(
                        request(path="/api/auth/verify-code"), receipt.challenge_id, code
                    )
                )

            provider = ScenarioProvider()
            worker = CanonicalEmailDeliveryWorker(
                worker_delivery,
                provider,
                concurrency=1,
                poll_seconds=1,
                stale_after=timedelta(minutes=2),
            )
            self.assertEqual(
                asyncio.run(worker.process_once()), (EmailDeliveryState.SUCCEEDED,)
            )
            with self.assertRaises(PermissionError):
                canonical.complete_email_challenge(
                    UUID(receipt.challenge_id),
                    code,
                    delivery_state=EmailDeliveryState.SUCCEEDED,
                    ingress_subject_hash=b"x" * 32,
                    now=datetime.now(timezone.utc),
                )
            session = asyncio.run(
                gateway.complete_login(
                    request(path="/api/auth/verify-code"), receipt.challenge_id, code
                )
            )
            self.assertTrue(session.token)
            self.assertEqual(delivery.unacknowledged_outcomes(), ())
            with closing(sqlite3.connect(canonical.path)) as connection:
                self.assertEqual(connection.execute("SELECT COUNT(*) FROM sessions").fetchone()[0], 1)

    def test_stale_claim_and_execution_are_terminal_and_never_retried(self):
        for executing in (False, True):
            with self.subTest(executing=executing), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                config, _, delivery, worker_delivery, gateway, request = self._scenario(root)
                asyncio.run(gateway.begin_login(request(), config.members[0].login))
                now = datetime.now(timezone.utc)
                lease = worker_delivery.claim(now=now)
                self.assertIsNotNone(lease)
                if executing:
                    worker_delivery.mark_executing(lease, now=now)
                self.assertIsNone(
                    worker_delivery.claim(
                        now=now + timedelta(minutes=3),
                        stale_after=timedelta(minutes=2),
                    )
                )
                outcome = delivery.unacknowledged_outcomes()[0]
                self.assertIs(
                    outcome.state,
                    EmailDeliveryState.AMBIGUOUS_AFTER_DISPATCH
                    if executing
                    else EmailDeliveryState.FAILED_BEFORE_EFFECT,
                )

    def test_concurrent_workers_claim_once_and_crypto_domains_do_not_cross(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config, canonical, delivery, first, gateway, request = self._scenario(root)
            asyncio.run(gateway.begin_login(request(), config.members[0].login))
            second = SqliteEmailDeliveryStore(
                delivery.path,
                DELIVERY_KEY,
                recipients=DeliveryRecipientDirectory((config.members[0].login,), DELIVERY_KEY),
            )
            now = datetime.now(timezone.utc)
            results: list[object] = []
            failures: list[Exception] = []

            def claim(store: SqliteEmailDeliveryStore) -> None:
                try:
                    results.append(store.claim(now=now))
                except Exception as exc:  # pragma: no cover - diagnostic branch
                    failures.append(exc)

            threads = [threading.Thread(target=claim, args=(item,)) for item in (first, second)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual(failures, [])
            self.assertEqual(sum(item is not None for item in results), 1)

            context = canonical.context_for_login(config.members[0].login, now=now)
            forged = HmacContextEnvelopeCodec(DELIVERY_KEY).mint(
                context,
                audience=DISPATCHER_AUDIENCE,
                now=now,
                lifetime=timedelta(minutes=5),
            )
            with self.assertRaises(ContextEnvelopeError):
                DurableContextVerifier(HmacContextEnvelopeCodec(KEY), canonical).verify(
                    forged,
                    expected_profile=StartupProfile.FAMILY,
                    audience=DISPATCHER_AUDIENCE,
                    now=now,
                )
            with self.assertRaises(Exception):
                SqliteSecurityStore(
                    delivery.path,
                    config,
                    DELIVERY_KEY,
                    session_lifetime=timedelta(days=30),
                    idle_lifetime=timedelta(days=7),
                )

    def test_worker_factory_rejects_canonical_authority_and_uses_only_delivery_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            delivery_key = root / "delivery.key"
            recipients = root / "recipients.json"
            delivery_database = root / "delivery.sqlite3"
            delivery_key.write_bytes(DELIVERY_KEY)
            recipients.write_text(
                json.dumps({"recipients": ["admin@example.com"]}),
                encoding="utf-8",
            )
            delivery_key.chmod(stat.S_IREAD)
            recipients.chmod(stat.S_IREAD)
            worker_environment = {
                "HOME_MCP_SECURITY_DELIVERY_KEY_FILE": str(delivery_key),
                "HOME_MCP_SECURITY_DELIVERY_RECIPIENTS_FILE": str(recipients),
                "HOME_MCP_SECURITY_EMAIL_PROVIDER": (
                    "home_mcp_server.security.email_codes:create_synthetic_email_provider"
                ),
            }
            with patch.dict(
                os.environ,
                {**worker_environment, "HOME_MCP_SECURITY_DATABASE": str(root / "canonical.sqlite3")},
                clear=True,
            ):
                with self.assertRaisesRegex(ValueError, "canonical security authority"):
                    create_email_delivery_worker(
                        SimpleNamespace(
                            delivery_database=delivery_database,
                            environment="test",
                        )
                    )
            with patch.dict(os.environ, worker_environment, clear=True):
                worker = create_email_delivery_worker(
                    SimpleNamespace(
                        delivery_database=delivery_database,
                        environment="test",
                    )
                )
            self.assertEqual(worker._store.path, delivery_database)
            self.assertFalse(hasattr(worker, "_canonical"))

    def test_worker_process_starts_without_and_rejects_canonical_mount_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            delivery_key = root / "delivery.key"
            recipients = root / "recipients.json"
            delivery_database = root / "delivery.sqlite3"
            delivery_key.write_bytes(DELIVERY_KEY)
            recipients.write_text(
                json.dumps({"recipients": ["admin@example.com"]}), encoding="utf-8"
            )
            delivery_key.chmod(stat.S_IREAD)
            recipients.chmod(stat.S_IREAD)
            SqliteEmailDeliveryStore(delivery_database, DELIVERY_KEY)
            environment = os.environ.copy()
            for name in (
                "HOME_MCP_SECURITY_DATABASE",
                "HOME_MCP_SECURITY_CONTEXT_KEY_FILE",
                "HOME_MCP_SECURITY_POLICY_FILE",
            ):
                environment.pop(name, None)
            environment.update(
                {
                    "HOME_MCP_SECURITY_DELIVERY_DATABASE": str(delivery_database),
                    "HOME_MCP_SECURITY_DELIVERY_KEY_FILE": str(delivery_key),
                    "HOME_MCP_SECURITY_DELIVERY_RECIPIENTS_FILE": str(recipients),
                    "HOME_MCP_SECURITY_EMAIL_PROVIDER": (
                        "home_mcp_server.security.email_codes:create_synthetic_email_provider"
                    ),
                    "HOME_MCP_SECURITY_EMAIL_WORKER_ENVIRONMENT": "test",
                }
            )
            allowed = subprocess.run(
                [sys.executable, "-m", "home_mcp_server.security.email_worker", "--once"],
                cwd=Path(__file__).resolve().parents[2],
                env=environment,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(allowed.returncode, 0, allowed.stderr)

            environment["HOME_MCP_SECURITY_DATABASE"] = str(root / "canonical.sqlite3")
            denied = subprocess.run(
                [sys.executable, "-m", "home_mcp_server.security.email_worker", "--once"],
                cwd=Path(__file__).resolve().parents[2],
                env=environment,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertNotEqual(denied.returncode, 0)
            self.assertIn("canonical security authority", denied.stderr)
            self.assertNotIn(DELIVERY_KEY.decode("ascii"), denied.stderr)

    def test_delivery_worker_code_and_stolen_cookie_fail_without_same_ingress_subject(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config, canonical, _, worker_delivery, gateway, request = self._scenario(root)
            receipt = asyncio.run(
                gateway.begin_login(request(), config.members[0].login)
            )
            provider = ScenarioProvider()
            worker = CanonicalEmailDeliveryWorker(
                worker_delivery,
                provider,
                concurrency=1,
                poll_seconds=1,
                stale_after=timedelta(minutes=2),
            )
            self.assertEqual(
                asyncio.run(worker.process_once()), (EmailDeliveryState.SUCCEEDED,)
            )
            code = str(provider.calls[0]["code"])

            with assert_authentication_denied(self):
                asyncio.run(
                    gateway.complete_login(
                        request(
                            path="/api/auth/verify-code",
                            include_assertion=False,
                        ),
                        receipt.challenge_id,
                        code,
                    )
                )
            with assert_authentication_denied(self):
                asyncio.run(
                    gateway.complete_login(
                        request(
                            path="/api/auth/verify-code",
                            subject="ts-user-attacker",
                            login="attacker@tailnet.test",
                        ),
                        receipt.challenge_id,
                        code,
                    )
                )

            session = asyncio.run(
                gateway.complete_login(
                    request(path="/api/auth/verify-code"),
                    receipt.challenge_id,
                    code,
                )
            )
            with assert_authentication_denied(self):
                gateway.authenticate(
                    request(
                        method="GET",
                        path="/api/session",
                        cookies={"home_mcp_session": session.token},
                        include_assertion=False,
                    )
                )
            with assert_authentication_denied(self):
                gateway.authenticate(
                    request(
                        method="GET",
                        path="/api/session",
                        cookies={"home_mcp_session": session.token},
                        subject="ts-user-attacker",
                        login="attacker@tailnet.test",
                    )
                )
            with closing(sqlite3.connect(canonical.path)) as connection:
                audit = connection.execute(
                    """
                    SELECT principal_id,decision_code,redacted_metadata_json
                    FROM audit_events WHERE event_type='security.ingress_denied'
                    ORDER BY created_at
                    """
                ).fetchall()
            self.assertGreaterEqual(len(audit), 4)
            self.assertTrue(all(row[0] is None and row[2] == "{}" for row in audit))
            self.assertFalse(any(config.members[0].login in str(row) for row in audit))


if __name__ == "__main__":
    unittest.main()

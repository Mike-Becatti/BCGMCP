from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from home_mcp_server.security.agentmail_delivery import (
    AGENTMAIL_API_ORIGIN,
    LOGIN_SUBJECT,
    MAX_RESPONSE_BYTES,
    AgentMailDeliveryError,
    AgentMailEmailCodeDelivery,
    HttpResponse,
    create_agentmail_email_provider,
)
from home_mcp_server.security.email_worker import (
    _load_email_delivery_provider as _load_email_delivery,
)


SYNTHETIC_INBOX_ID = "login-sender@example.invalid"
API_KEY = b"am_test_only_secret_123456789"
ADMIN = "admin@example.invalid"
ADULT = "adult@example.invalid"
CODE = "482913"
EXPIRES = datetime(2026, 12, 11, 18, 10, tzinfo=timezone.utc)
IDEMPOTENCY_KEY = "home-mcp-login-test-delivery"


class FakeTransport:
    def __init__(self, response: HttpResponse | None = None, error: Exception | None = None) -> None:
        self.response = response or HttpResponse(
            200,
            {"Content-Type": "application/json"},
            b'{"message_id":"msg_test","thread_id":"thread_test"}',
        )
        self.error = error
        self.calls: list[dict] = []

    def post(self, url, *, headers, body, timeout_seconds, max_response_bytes):
        self.calls.append(
            {
                "url": url,
                "headers": dict(headers),
                "body": body,
                "timeout_seconds": timeout_seconds,
                "max_response_bytes": max_response_bytes,
            }
        )
        if self.error is not None:
            raise self.error
        return self.response


def provider(transport: FakeTransport) -> AgentMailEmailCodeDelivery:
    return AgentMailEmailCodeDelivery(
        api_key=API_KEY,
        inbox_id=SYNTHETIC_INBOX_ID,
        allowed_recipients=frozenset({ADMIN, ADULT}),
        timeout_seconds=7,
        transport=transport,
    )


class AgentMailHttpContractTests(unittest.TestCase):
    def test_configured_sender_remains_fixed_after_startup(self):
        transport = FakeTransport()
        delivery = provider(transport)
        with patch.dict(
            os.environ, {"HOME_MCP_AGENTMAIL_INBOX_ID": "replacement@example.invalid"}
        ):
            asyncio.run(
                delivery.send_code(
                    ADMIN, CODE, expires_at=EXPIRES,
                    idempotency_key=IDEMPOTENCY_KEY,
                )
            )
        self.assertIn("/login-sender%40example.invalid/", transport.calls[0]["url"])

    def test_success_uses_fixed_endpoint_body_auth_timeout_and_idempotency(self):
        transport = FakeTransport()
        delivery = provider(transport)
        asyncio.run(
            delivery.send_code(
                ADMIN.upper(), CODE, expires_at=EXPIRES,
                idempotency_key=IDEMPOTENCY_KEY,
            )
        )
        asyncio.run(
            delivery.send_code(
                ADMIN, CODE, expires_at=EXPIRES,
                idempotency_key=IDEMPOTENCY_KEY,
            )
        )

        self.assertEqual(len(transport.calls), 2)
        first, second = transport.calls
        self.assertEqual(
            first["url"],
            f"{AGENTMAIL_API_ORIGIN}/v0/inboxes/login-sender%40example.invalid/messages/send",
        )
        self.assertEqual(first["headers"]["Authorization"], "Bearer " + API_KEY.decode())
        self.assertEqual(first["headers"]["Content-Type"], "application/json")
        self.assertEqual(first["timeout_seconds"], 7)
        self.assertEqual(first["max_response_bytes"], MAX_RESPONSE_BYTES)
        payload = json.loads(first["body"])
        self.assertEqual(set(payload), {"to", "subject", "text"})
        self.assertEqual(payload["to"], ADMIN)
        self.assertEqual(payload["subject"], LOGIN_SUBJECT)
        self.assertIn(CODE, payload["text"])
        self.assertEqual(first["headers"]["Idempotency-Key"], IDEMPOTENCY_KEY)
        self.assertEqual(
            first["headers"]["Idempotency-Key"],
            second["headers"]["Idempotency-Key"],
        )

    def test_recipient_substitution_is_rejected_before_http(self):
        transport = FakeTransport()
        delivery = provider(transport)
        with self.assertRaises(AgentMailDeliveryError):
            asyncio.run(
                delivery.send_code(
                    "attacker@example.com", CODE, expires_at=EXPIRES,
                    idempotency_key=IDEMPOTENCY_KEY,
                )
            )
        self.assertEqual(transport.calls, [])

    def test_auth_failure_rate_limit_and_redirect_are_generic_and_not_retried(self):
        for status in (401, 403, 429, 302):
            with self.subTest(status=status):
                response_body = f"provider leaked {API_KEY.decode()} {CODE}".encode()
                transport = FakeTransport(HttpResponse(status, {"Retry-After": "60"}, response_body))
                delivery = provider(transport)
                with self.assertRaises(AgentMailDeliveryError) as raised:
                    asyncio.run(
                        delivery.send_code(
                            ADMIN, CODE, expires_at=EXPIRES,
                            idempotency_key=IDEMPOTENCY_KEY,
                        )
                    )
                rendered = str(raised.exception) + repr(raised.exception)
                self.assertNotIn(API_KEY.decode(), rendered)
                self.assertNotIn(CODE, rendered)
                self.assertNotIn("provider leaked", rendered)
                self.assertFalse(raised.exception.ambiguous_after_dispatch)
                self.assertEqual(len(transport.calls), 1)

    def test_timeout_is_generic_and_not_retried(self):
        transport = FakeTransport(error=TimeoutError(f"timeout {API_KEY.decode()} {CODE}"))
        delivery = provider(transport)
        with self.assertRaises(AgentMailDeliveryError) as raised:
            asyncio.run(
                delivery.send_code(
                    ADMIN, CODE, expires_at=EXPIRES,
                    idempotency_key=IDEMPOTENCY_KEY,
                )
            )
        rendered = str(raised.exception) + repr(raised.exception)
        self.assertNotIn(API_KEY.decode(), rendered)
        self.assertNotIn(CODE, rendered)
        self.assertIsNone(raised.exception.__cause__)
        self.assertTrue(raised.exception.ambiguous_after_dispatch)
        self.assertEqual(len(transport.calls), 1)

    def test_malformed_and_oversized_responses_fail_closed(self):
        responses = (
            HttpResponse(200, {}, b"not-json"),
            HttpResponse(200, {}, b"{}"),
            HttpResponse(200, {}, b"x" * (MAX_RESPONSE_BYTES + 1)),
        )
        for response in responses:
            with self.subTest(size=len(response.body)):
                transport = FakeTransport(response)
                with self.assertRaises(AgentMailDeliveryError) as raised:
                    asyncio.run(
                        provider(transport).send_code(
                            ADMIN, CODE, expires_at=EXPIRES,
                            idempotency_key=IDEMPOTENCY_KEY,
                        )
                    )
                self.assertTrue(raised.exception.ambiguous_after_dispatch)
                self.assertEqual(len(transport.calls), 1)

    def test_server_error_is_conservatively_ambiguous(self):
        for status in (409, 503):
            with self.subTest(status=status):
                transport = FakeTransport(
                    HttpResponse(status, {}, b'{"code":"uncertain"}')
                )
                with self.assertRaises(AgentMailDeliveryError) as raised:
                    asyncio.run(
                        provider(transport).send_code(
                            ADMIN, CODE, expires_at=EXPIRES,
                            idempotency_key=IDEMPOTENCY_KEY,
                        )
                    )
                self.assertTrue(raised.exception.ambiguous_after_dispatch)
                self.assertEqual(len(transport.calls), 1)

    def test_factory_requires_fixed_inbox_and_read_only_key_file(self):
        with tempfile.TemporaryDirectory() as directory:
            key_path = Path(directory) / "agentmail.key"
            key_path.write_bytes(API_KEY)
            settings = object()
            base = {
                "HOME_MCP_AGENTMAIL_INBOX_ID": SYNTHETIC_INBOX_ID,
                "HOME_MCP_AGENTMAIL_API_KEY_FILE": str(key_path),
                "HOME_MCP_AGENTMAIL_TIMEOUT_SECONDS": "8",
            }
            with patch.dict(os.environ, base, clear=True):
                with self.assertRaisesRegex(ValueError, "read-only"):
                    create_agentmail_email_provider(
                        settings,
                        allowed_recipients=frozenset({ADMIN, ADULT}),
                    )
            key_path.chmod(stat.S_IREAD)
            try:
                with patch.dict(os.environ, base, clear=True):
                    configured = create_agentmail_email_provider(
                        settings,
                        allowed_recipients=frozenset({ADMIN, ADULT}),
                    )
                self.assertTrue(configured.production_ready)
                with patch.dict(
                    os.environ,
                    {
                        **base,
                        "HOME_MCP_SECURITY_EMAIL_PROVIDER": (
                            "home_mcp_server.security.agentmail_delivery:"
                            "create_agentmail_email_provider"
                        ),
                    },
                    clear=True,
                ):
                    loaded = _load_email_delivery(
                        SimpleNamespace(environment="production"),
                        frozenset({ADMIN, ADULT}),
                    )
                self.assertIsInstance(loaded, AgentMailEmailCodeDelivery)
                with patch.dict(
                    os.environ,
                    {**base, "HOME_MCP_AGENTMAIL_INBOX_ID": "invalid/inbox"},
                    clear=True,
                ):
                    with self.assertRaisesRegex(ValueError, "inbox ID is invalid"):
                        create_agentmail_email_provider(
                            settings,
                            allowed_recipients=frozenset({ADMIN, ADULT}),
                        )
            finally:
                key_path.chmod(stat.S_IREAD | stat.S_IWRITE)


if __name__ == "__main__":
    unittest.main()

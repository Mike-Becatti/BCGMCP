from __future__ import annotations

import base64
from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import stat
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from home_mcp_server.security.ingress import (
    HmacIngressAssertionCodec,
    INGRESS_ASSERTION_HEADER,
    IngressAssertionError,
    IngressKeyRing,
    IngressRequestVerifier,
    SqliteIngressReplayStore,
    create_ingress_proxy_signer,
    create_synthetic_ingress_test_adapter,
    load_ingress_key_ring,
    normalize_host,
    normalize_identity,
    normalize_path,
)

from .test_durable_security import make_config, make_store


SIGNING_OLD = b"old-ingress-signing-key-material-000000000000000"
SIGNING_NEW = b"new-ingress-signing-key-material-000000000000000"
BINDING_KEY = b"stable-ingress-binding-key-material-0000000000000"
NOW = datetime(2026, 12, 11, 18, 0, tzinfo=timezone.utc)


def codec(*, active: str = "new", include_old: bool = True) -> HmacIngressAssertionCodec:
    keys = {"new": SIGNING_NEW}
    if include_old:
        keys["old"] = SIGNING_OLD
    return HmacIngressAssertionCodec(
        IngressKeyRing(active, keys, BINDING_KEY),
        deployment_id="home-prod-1",
        issuer="home-tailnet-ingress",
        origin="tailscale-sidecar",
    )


def request(assertion: str | None, *, method: str = "POST", path: str = "/api/auth/request-code", query: bytes = b"a=1", host: str = "Family.Example:443"):
    headers = {
        "host": host,
        "Tailscale-User-Login": "forged@example.com",
        "Tailscale-User-Name": "Forged User",
    }
    if assertion is not None:
        headers[INGRESS_ASSERTION_HEADER] = assertion
    return SimpleNamespace(
        method=method,
        url=SimpleNamespace(path=path),
        scope={"query_string": query},
        headers=headers,
    )


class TrustedIngressTests(unittest.TestCase):
    def _assertion(self, selected: HmacIngressAssertionCodec | None = None, **overrides) -> str:
        values = {
            "method": "POST",
            "path": "/api/auth/request-code",
            "raw_query": b"a=1",
            "host": "Family.Example:443",
            "tailscale_subject": "user:0123456789abcdef",
            "tailscale_login": "Admin@Tailnet.Example",
            "tailscale_name": "Ren\u00e9 Example",
            "now": NOW,
        }
        values.update(overrides)
        return (selected or codec()).mint(**values)

    def test_exact_request_binding_replay_and_raw_headers_are_not_authority(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "security.sqlite3"
            make_store(path, make_config())
            selected = codec()
            verifier = IngressRequestVerifier(selected, SqliteIngressReplayStore(path))
            assertion = self._assertion(selected)
            claims, subject_hash = verifier.verify_request(request(assertion), now=NOW)
            self.assertEqual(claims.method, "POST")
            self.assertEqual(claims.path, "/api/auth/request-code")
            self.assertEqual(claims.raw_query, b"a=1")
            self.assertEqual(claims.host, "family.example:443")
            self.assertEqual(claims.tailscale_login, "admin@tailnet.example")
            self.assertEqual(len(subject_hash), 32)
            with self.assertRaisesRegex(IngressAssertionError, "replayed"):
                verifier.verify_request(request(assertion), now=NOW)
            with self.assertRaisesRegex(IngressAssertionError, "missing"):
                verifier.verify_request(request(None), now=NOW)

    def test_method_path_query_host_audience_origin_time_and_signature_fail_closed(self):
        selected = codec()
        assertion = self._assertion(selected)
        cases = (
            ({"expected_method": "GET", "expected_path": "/api/auth/request-code", "expected_raw_query": b"a=1", "expected_host": "family.example:443"}, "wrong_method"),
            ({"expected_method": "POST", "expected_path": "/api/auth/verify-code", "expected_raw_query": b"a=1", "expected_host": "family.example:443"}, "wrong_path"),
            ({"expected_method": "POST", "expected_path": "/api/auth/request-code", "expected_raw_query": b"a=2", "expected_host": "family.example:443"}, "wrong_query"),
            ({"expected_method": "POST", "expected_path": "/api/auth/request-code", "expected_raw_query": b"a=1", "expected_host": "other.example"}, "wrong_host"),
        )
        for expected, reason in cases:
            with self.subTest(reason=reason), self.assertRaisesRegex(IngressAssertionError, reason):
                selected.verify(assertion, now=NOW, **expected)

    def test_expiration_is_strict_and_independent_of_future_issue_skew(self):
        selected = codec()
        assertion = self._assertion(selected)
        binding = {
            "expected_method": "POST",
            "expected_path": "/api/auth/request-code",
            "expected_raw_query": b"a=1",
            "expected_host": "family.example:443",
        }
        selected.verify(
            assertion, now=NOW + timedelta(seconds=15, microseconds=-1), **binding
        )
        for elapsed in (
            timedelta(seconds=15),
            timedelta(seconds=15, microseconds=1),
            timedelta(seconds=30),
            timedelta(seconds=45),
        ):
            with self.subTest(elapsed=elapsed), self.assertRaisesRegex(
                IngressAssertionError, "expired"
            ):
                selected.verify(assertion, now=NOW + elapsed, **binding)

        at_skew = self._assertion(selected, now=NOW + timedelta(seconds=30))
        selected.verify(at_skew, now=NOW, **binding)
        beyond_skew = self._assertion(selected, now=NOW + timedelta(seconds=31))
        with self.assertRaisesRegex(IngressAssertionError, "not_yet_valid"):
            selected.verify(beyond_skew, now=NOW, **binding)
        with self.assertRaisesRegex(IngressAssertionError, "expired"):
            selected.verify(at_skew, now=NOW + timedelta(seconds=45), **binding)

    def test_other_invalid_time_and_signature_claims_fail_closed(self):
        selected = codec()
        assertion = self._assertion(selected)

        stale = self._assertion(selected, now=NOW - timedelta(minutes=2))
        with self.assertRaisesRegex(IngressAssertionError, "expired"):
            selected.verify(
                stale,
                expected_method="POST",
                expected_path="/api/auth/request-code",
                expected_raw_query=b"a=1",
                expected_host="family.example:443",
                now=NOW,
            )
        future = self._assertion(selected, now=NOW + timedelta(minutes=2))
        with self.assertRaisesRegex(IngressAssertionError, "not_yet_valid"):
            selected.verify(
                future,
                expected_method="POST",
                expected_path="/api/auth/request-code",
                expected_raw_query=b"a=1",
                expected_host="family.example:443",
                now=NOW,
            )
        prefix, signature = assertion.rsplit(".", 1)
        original_mac = base64.urlsafe_b64decode(signature + "=")
        forged_mac = bytes([original_mac[0] ^ 1]) + original_mac[1:]
        self.assertNotEqual(forged_mac, original_mac)
        forged = prefix + "." + base64.urlsafe_b64encode(forged_mac).rstrip(b"=").decode("ascii")
        with self.assertRaisesRegex(IngressAssertionError, "invalid"):
            selected.verify(
                forged,
                expected_method="POST",
                expected_path="/api/auth/request-code",
                expected_raw_query=b"a=1",
                expected_host="family.example:443",
                now=NOW,
            )

        wrong_audience = self._resign(assertion, {"aud": "other-service"}, SIGNING_NEW)
        with self.assertRaisesRegex(IngressAssertionError, "wrong_audience"):
            selected.verify(
                wrong_audience,
                expected_method="POST",
                expected_path="/api/auth/request-code",
                expected_raw_query=b"a=1",
                expected_host="family.example:443",
                now=NOW,
            )
        wrong_origin = self._resign(assertion, {"origin": "other-proxy"}, SIGNING_NEW)
        with self.assertRaisesRegex(IngressAssertionError, "wrong_origin"):
            selected.verify(
                wrong_origin,
                expected_method="POST",
                expected_path="/api/auth/request-code",
                expected_raw_query=b"a=1",
                expected_host="family.example:443",
                now=NOW,
            )

    def test_key_rotation_normalization_and_rfc2047_rejection(self):
        old_signer = codec(active="old")
        assertion = self._assertion(old_signer)
        claims = codec(active="new", include_old=True).verify(
            assertion,
            expected_method="POST",
            expected_path="/api/auth/request-code",
            expected_raw_query=b"a=1",
            expected_host="family.example:443",
            now=NOW,
        )
        self.assertEqual(claims.key_id, "old")
        with self.assertRaisesRegex(IngressAssertionError, "invalid"):
            codec(active="new", include_old=False).verify(
                assertion,
                expected_method="POST",
                expected_path="/api/auth/request-code",
                expected_raw_query=b"a=1",
                expected_host="family.example:443",
                now=NOW,
            )
        self.assertEqual(normalize_path("/caf%C3%A9"), "/caf\u00e9")
        self.assertEqual(normalize_host("B\u00dcCHER.example"), "xn--bcher-kva.example")
        self.assertEqual(normalize_identity("  ADMIN@Example.COM ", "login").casefold(), "admin@example.com")
        with self.assertRaises(ValueError):
            normalize_identity("=?UTF-8?B?VXNlcg==?=", "name")

    def test_replay_store_unavailable_and_health_endpoint_have_no_bypass(self):
        selected = codec()
        assertion = self._assertion(
            selected,
            method="GET",
            path="/healthz",
            raw_query=b"",
            host="family.example",
        )
        with tempfile.TemporaryDirectory() as directory:
            unavailable = Path(directory) / "uninitialized.sqlite3"
            verifier = IngressRequestVerifier(selected, SqliteIngressReplayStore(unavailable))
            with self.assertRaisesRegex(IngressAssertionError, "replay_unavailable"):
                verifier.verify_request(
                    request(
                        assertion,
                        method="GET",
                        path="/healthz",
                        query=b"",
                        host="family.example",
                    ),
                    now=NOW,
                )
            with self.assertRaisesRegex(IngressAssertionError, "missing"):
                verifier.verify_request(
                    request(None, method="GET", path="/healthz", query=b"", host="family.example"),
                    now=NOW,
                )

    def test_assertion_issued_before_restore_marker_is_denied(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "security.sqlite3"
            make_store(path, make_config())
            assertion = self._assertion()
            with closing(sqlite3.connect(path)) as connection:
                connection.execute(
                    """
                    INSERT INTO restore_sanitizations(
                        marker,reason,sanitized_at,revoked_session_count,
                        invalidated_challenge_count,cancelled_legacy_delivery_count
                    ) VALUES(?,?,?,0,0,0)
                    """,
                    (
                        str(uuid4()),
                        "test restore",
                        (NOW + timedelta(seconds=1)).isoformat(),
                    ),
                )
                connection.commit()
            verifier = IngressRequestVerifier(codec(), SqliteIngressReplayStore(path))
            with self.assertRaisesRegex(IngressAssertionError, "predates_restore"):
                verifier.verify_request(request(assertion), now=NOW + timedelta(seconds=2))

    def test_factory_keyring_permissions_header_type_and_synthetic_production_denial(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "ingress-keys.json"
            encode = lambda value: base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")
            path.write_text(
                json.dumps(
                    {
                        "active_key_id": "new",
                        "binding_key": encode(BINDING_KEY),
                        "keys": {"new": encode(SIGNING_NEW)},
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "read-only"):
                load_ingress_key_ring(path)
            path.chmod(stat.S_IREAD)
            environment = {
                "HOME_MCP_SECURITY_INGRESS_KEYRING_FILE": str(path),
                "HOME_MCP_SECURITY_DEPLOYMENT_ID": "home-prod-1",
                "HOME_MCP_SECURITY_INGRESS_ISSUER": "home-tailnet-ingress",
                "HOME_MCP_SECURITY_INGRESS_ORIGIN": "tailscale-sidecar",
            }
            with patch.dict(os.environ, environment, clear=True):
                signer = create_ingress_proxy_signer(SimpleNamespace(environment="production"))
                header, envelope = signer.sign_request(
                    method="GET",
                    path="/api/session",
                    raw_query=b"",
                    host="family.example",
                    tailscale_subject="user:1",
                    tailscale_login="admin@tailnet.example",
                    tailscale_name="Admin",
                    now=NOW,
                )
                self.assertEqual(header, INGRESS_ASSERTION_HEADER)
                self.assertIsInstance(envelope, str)
                with self.assertRaisesRegex(ValueError, "forbidden in production"):
                    create_synthetic_ingress_test_adapter(
                        SimpleNamespace(environment="production")
                    )
                self.assertIsNotNone(
                    create_synthetic_ingress_test_adapter(
                        SimpleNamespace(environment="test")
                    )
                )

    @staticmethod
    def _resign(envelope: str, changes: dict[str, str], key: bytes) -> str:
        version, key_id, encoded, _ = envelope.split(".")
        payload = json.loads(
            base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)).decode("utf-8")
        )
        payload.update(changes)
        encoded = base64.urlsafe_b64encode(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        ).rstrip(b"=").decode("ascii")
        signing_input = f"{version}.{key_id}.{encoded}".encode("ascii")
        signature = hmac.new(
            key,
            b"bcgmcp-trusted-ingress-signature-v1\0" + signing_input,
            hashlib.sha256,
        ).digest()
        encoded_signature = base64.urlsafe_b64encode(signature).rstrip(b"=").decode("ascii")
        return f"{version}.{key_id}.{encoded}.{encoded_signature}"


if __name__ == "__main__":
    unittest.main()

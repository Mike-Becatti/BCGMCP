"""Fresh, one-request assertions issued by the trusted Tailscale ingress proxy."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import base64
import hashlib
import hmac
import json
from pathlib import Path
import re
import sqlite3
import stat
from types import MappingProxyType
from typing import Any, Mapping
import unicodedata
from urllib.parse import unquote, urlsplit
from uuid import UUID, uuid4

from .models import StartupProfile, require_aware


INGRESS_ASSERTION_HEADER = "X-BCGMCP-Ingress-Assertion"
INGRESS_AUDIENCE = "home-family-pwa"
INGRESS_VERSION = "v1"
INGRESS_ALGORITHM = "HMAC-SHA-256"
DEFAULT_ASSERTION_LIFETIME = timedelta(seconds=15)
MAX_ASSERTION_LIFETIME = timedelta(seconds=30)
MAX_CLOCK_SKEW = timedelta(seconds=30)
_KEY_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_RFC2047 = re.compile(r"=\?[^?\s]+\?[bBqQ]\?[^?]*\?=")


class IngressAssertionError(PermissionError):
    def __init__(self, reason: str = "invalid") -> None:
        super().__init__(f"ingress.{reason}")
        self.reason = reason


@dataclass(frozen=True, slots=True, repr=False)
class IngressKeyRing:
    active_key_id: str
    signing_keys: Mapping[str, bytes]
    binding_key: bytes

    def __post_init__(self) -> None:
        if not _KEY_ID.fullmatch(self.active_key_id):
            raise ValueError("Ingress active key ID is invalid.")
        selected = {key_id: bytes(key) for key_id, key in self.signing_keys.items()}
        if (
            not selected
            or self.active_key_id not in selected
            or any(not _KEY_ID.fullmatch(key_id) or len(key) < 32 for key_id, key in selected.items())
            or len(self.binding_key) < 32
            or len(set(selected.values())) != len(selected)
            or bytes(self.binding_key) in set(selected.values())
        ):
            raise ValueError("Ingress key ring is invalid.")
        object.__setattr__(self, "signing_keys", MappingProxyType(selected))
        object.__setattr__(self, "binding_key", bytes(self.binding_key))


@dataclass(frozen=True, slots=True, repr=False)
class IngressAssertionClaims:
    method: str
    path: str
    raw_query: bytes
    host: str
    tailscale_subject: str
    tailscale_login: str
    tailscale_name: str
    issued_at: datetime
    expires_at: datetime
    nonce: str
    request_id: UUID
    audience: str
    issuer: str
    origin: str
    deployment_id: str
    profile: StartupProfile
    key_id: str

    def __repr__(self) -> str:
        return (
            "IngressAssertionClaims(method=<redacted>, path=<redacted>, "
            "raw_query=<redacted>, host=<redacted>, tailscale_subject=<redacted>, "
            "tailscale_login=<redacted>, tailscale_name=<redacted>, "
            f"issued_at={self.issued_at!r}, expires_at={self.expires_at!r}, "
            "nonce=<redacted>, request_id=<redacted>, audience=<redacted>, "
            "issuer=<redacted>, origin=<redacted>, deployment_id=<redacted>, "
            "profile=<redacted>, key_id=<redacted>)"
        )


@dataclass(frozen=True, slots=True, repr=False)
class VerifiedIngressIdentity:
    principal_id: UUID
    canonical_login: str
    tailscale_subject: str
    tailscale_login: str
    tailscale_name: str
    subject_hash: bytes
    request_id: UUID
    method: str
    path: str
    raw_query: bytes
    host: str
    expires_at: datetime

    def __repr__(self) -> str:
        return (
            "VerifiedIngressIdentity(principal_id=<redacted>, canonical_login=<redacted>, "
            "tailscale_subject=<redacted>, tailscale_login=<redacted>, "
            "tailscale_name=<redacted>, subject_hash=<redacted>, request_id=<redacted>, "
            "method=<redacted>, path=<redacted>, raw_query=<redacted>, "
            "host=<redacted>, expires_at=<redacted>)"
        )


class HmacIngressAssertionCodec:
    """Canonical JSON / base64url envelope using a rotatable HMAC key ring."""

    production_ready = True

    def __init__(
        self,
        key_ring: IngressKeyRing,
        *,
        deployment_id: str,
        issuer: str,
        origin: str,
        profile: StartupProfile = StartupProfile.FAMILY,
    ) -> None:
        self._keys = key_ring
        self.deployment_id = _required_label(deployment_id, "deployment")
        self.issuer = _required_label(issuer, "issuer")
        self.origin = _required_label(origin, "origin")
        self.profile = profile

    def mint(
        self,
        *,
        method: str,
        path: str,
        raw_query: bytes = b"",
        host: str,
        tailscale_subject: str,
        tailscale_login: str,
        tailscale_name: str,
        now: datetime,
        lifetime: timedelta = DEFAULT_ASSERTION_LIFETIME,
        nonce: str | None = None,
        request_id: UUID | None = None,
    ) -> str:
        require_aware(now, "now")
        if not timedelta(0) < lifetime <= MAX_ASSERTION_LIFETIME:
            raise ValueError("Ingress assertion lifetime is invalid.")
        query = normalize_raw_query(raw_query)
        payload = {
            "aud": INGRESS_AUDIENCE,
            "deployment": self.deployment_id,
            "exp": int((now + lifetime).timestamp()),
            "host": normalize_host(host),
            "iat": int(now.timestamp()),
            "iss": self.issuer,
            "login": normalize_identity(tailscale_login, "login").casefold(),
            "method": normalize_method(method),
            "name": normalize_identity(tailscale_name, "name"),
            "nonce": nonce or _b64url(uuid4().bytes + uuid4().bytes),
            "origin": self.origin,
            "path": normalize_path(path),
            "profile": self.profile.value,
            "query": _b64url(query),
            "request_id": str(request_id or uuid4()),
            "subject": normalize_identity(tailscale_subject, "subject"),
        }
        if not 20 <= len(payload["nonce"]) <= 128 or not payload["nonce"].isascii():
            raise ValueError("Ingress assertion nonce is invalid.")
        encoded = _b64url(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        key_id = self._keys.active_key_id
        signing_input = f"{INGRESS_VERSION}.{key_id}.{encoded}".encode("ascii")
        signature = _b64url(self._signature(key_id, signing_input))
        return f"{INGRESS_VERSION}.{key_id}.{encoded}.{signature}"

    def verify(
        self,
        envelope: str,
        *,
        expected_method: str,
        expected_path: str,
        expected_raw_query: bytes,
        expected_host: str,
        now: datetime,
    ) -> IngressAssertionClaims:
        require_aware(now, "now")
        if not isinstance(envelope, str) or not envelope.strip():
            raise IngressAssertionError("missing")
        parts = envelope.split(".")
        if len(parts) != 4 or parts[0] != INGRESS_VERSION or not _KEY_ID.fullmatch(parts[1]):
            raise IngressAssertionError("invalid")
        key_id = parts[1]
        signing_input = f"{parts[0]}.{key_id}.{parts[2]}".encode("ascii")
        try:
            supplied = _unb64url(parts[3])
            expected = self._signature(key_id, signing_input)
        except (KeyError, ValueError, UnicodeError):
            raise IngressAssertionError("invalid") from None
        if not hmac.compare_digest(expected, supplied):
            raise IngressAssertionError("invalid")
        try:
            payload = json.loads(_unb64url(parts[2]).decode("utf-8"))
            required = {
                "aud", "deployment", "exp", "host", "iat", "iss", "login",
                "method", "name", "nonce", "origin", "path", "profile", "query",
                "request_id", "subject",
            }
            if not isinstance(payload, dict) or set(payload) != required:
                raise ValueError
            if type(payload["iat"]) is not int or type(payload["exp"]) is not int:
                raise ValueError
            if not all(
                isinstance(payload[name], str)
                for name in required - {"iat", "exp"}
            ):
                raise ValueError
            claims = IngressAssertionClaims(
                normalize_method(payload["method"]),
                normalize_path(payload["path"]),
                normalize_raw_query(_unb64url(payload["query"])),
                normalize_host(payload["host"]),
                normalize_identity(payload["subject"], "subject"),
                normalize_identity(payload["login"], "login").casefold(),
                normalize_identity(payload["name"], "name"),
                datetime.fromtimestamp(int(payload["iat"]), timezone.utc),
                datetime.fromtimestamp(int(payload["exp"]), timezone.utc),
                str(payload["nonce"]),
                UUID(str(payload["request_id"])),
                str(payload["aud"]),
                str(payload["iss"]),
                str(payload["origin"]),
                str(payload["deployment"]),
                StartupProfile(str(payload["profile"])),
                key_id,
            )
        except (KeyError, TypeError, ValueError, OverflowError, UnicodeError):
            raise IngressAssertionError("invalid") from None
        expected_binding = (
            normalize_method(expected_method),
            normalize_path(expected_path),
            normalize_raw_query(expected_raw_query),
            normalize_host(expected_host),
        )
        if (claims.method, claims.path, claims.raw_query, claims.host) != expected_binding:
            reason = (
                "wrong_method" if claims.method != expected_binding[0]
                else "wrong_path" if claims.path != expected_binding[1]
                else "wrong_query" if claims.raw_query != expected_binding[2]
                else "wrong_host"
            )
            raise IngressAssertionError(reason)
        if claims.audience != INGRESS_AUDIENCE:
            raise IngressAssertionError("wrong_audience")
        if (
            claims.issuer != self.issuer
            or claims.origin != self.origin
            or claims.deployment_id != self.deployment_id
            or claims.profile is not self.profile
        ):
            raise IngressAssertionError("wrong_origin")
        if claims.expires_at <= claims.issued_at:
            raise IngressAssertionError("invalid")
        if claims.expires_at - claims.issued_at > MAX_ASSERTION_LIFETIME:
            raise IngressAssertionError("invalid")
        if claims.issued_at > now + MAX_CLOCK_SKEW:
            raise IngressAssertionError("not_yet_valid")
        if now >= claims.expires_at:
            raise IngressAssertionError("expired")
        if not 20 <= len(claims.nonce) <= 128 or not claims.nonce.isascii():
            raise IngressAssertionError("invalid")
        return claims

    def subject_hash(self, subject: str) -> bytes:
        return self._binding_mac(b"subject-v1\0" + normalize_identity(subject, "subject").encode("utf-8"))

    def nonce_hash(self, nonce: str) -> bytes:
        return self._binding_mac(b"nonce-v1\0" + nonce.encode("ascii"))

    def request_id_hash(self, request_id: UUID) -> bytes:
        return self._binding_mac(b"request-id-v1\0" + request_id.bytes)

    def _signature(self, key_id: str, value: bytes) -> bytes:
        return hmac.new(
            self._keys.signing_keys[key_id],
            b"bcgmcp-trusted-ingress-signature-v1\0" + value,
            hashlib.sha256,
        ).digest()

    def _binding_mac(self, value: bytes) -> bytes:
        return hmac.new(
            self._keys.binding_key,
            b"bcgmcp-trusted-ingress-binding-v1\0" + value,
            hashlib.sha256,
        ).digest()


class SqliteIngressReplayStore:
    def __init__(self, path: Path) -> None:
        if not path.is_absolute():
            raise ValueError("Canonical security database path must be absolute.")
        self.path = path

    def consume(
        self,
        claims: IngressAssertionClaims,
        codec: HmacIngressAssertionCodec,
        *,
        now: datetime,
    ) -> bytes:
        subject_hash = codec.subject_hash(claims.tailscale_subject)
        connection: sqlite3.Connection | None = None
        try:
            connection = sqlite3.connect(self.path, timeout=5, isolation_level=None)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA busy_timeout = 5000")
            connection.execute("BEGIN IMMEDIATE")
            restore_row = connection.execute(
                "SELECT MAX(sanitized_at) AS sanitized_at FROM restore_sanitizations"
            ).fetchone()
            if (
                restore_row is not None
                and restore_row["sanitized_at"] is not None
                and claims.issued_at
                <= datetime.fromisoformat(restore_row["sanitized_at"])
            ):
                connection.rollback()
                raise IngressAssertionError("predates_restore")
            connection.execute(
                "DELETE FROM ingress_assertion_nonces WHERE expires_at<?",
                ((now - MAX_CLOCK_SKEW).astimezone(timezone.utc).isoformat(),),
            )
            connection.execute(
                """
                INSERT INTO ingress_assertion_nonces(
                    nonce_hash,request_id_hash,subject_hash,issued_at,expires_at,consumed_at
                ) VALUES(?,?,?,?,?,?)
                """,
                (
                    codec.nonce_hash(claims.nonce),
                    codec.request_id_hash(claims.request_id),
                    subject_hash,
                    claims.issued_at.isoformat(),
                    claims.expires_at.isoformat(),
                    now.astimezone(timezone.utc).isoformat(),
                ),
            )
            connection.commit()
        except sqlite3.IntegrityError:
            if connection is not None and connection.in_transaction:
                connection.rollback()
            raise IngressAssertionError("replayed") from None
        except sqlite3.Error:
            if connection is not None and connection.in_transaction:
                connection.rollback()
            raise IngressAssertionError("replay_unavailable") from None
        finally:
            if connection is not None:
                connection.close()
        return subject_hash


class IngressRequestVerifier:
    production_ready = True

    def __init__(
        self,
        codec: HmacIngressAssertionCodec,
        replay_store: SqliteIngressReplayStore,
    ) -> None:
        self.codec = codec
        self.replay_store = replay_store

    def verify_request(self, request: Any, *, now: datetime) -> tuple[IngressAssertionClaims, bytes]:
        method, path, raw_query, host = request_binding(request)
        envelope = request.headers.get(INGRESS_ASSERTION_HEADER)
        claims = self.codec.verify(
            envelope,
            expected_method=method,
            expected_path=path,
            expected_raw_query=raw_query,
            expected_host=host,
            now=now,
        )
        return claims, self.replay_store.consume(claims, self.codec, now=now)


class IngressProxySigner:
    production_ready = True

    def __init__(self, codec: HmacIngressAssertionCodec) -> None:
        self.codec = codec

    def sign_request(
        self,
        *,
        method: str,
        path: str,
        raw_query: bytes,
        host: str,
        tailscale_subject: str,
        tailscale_login: str,
        tailscale_name: str,
        now: datetime,
    ) -> tuple[str, str]:
        return INGRESS_ASSERTION_HEADER, self.codec.mint(
            method=method,
            path=path,
            raw_query=raw_query,
            host=host,
            tailscale_subject=tailscale_subject,
            tailscale_login=tailscale_login,
            tailscale_name=tailscale_name,
            now=now,
        )


def create_ingress_proxy_signer(settings: Any) -> IngressProxySigner:
    del settings
    return IngressProxySigner(_codec_from_environment())


def create_pwa_ingress_verifier(
    settings: Any,
    *,
    database_path: Path,
) -> IngressRequestVerifier:
    del settings
    return IngressRequestVerifier(
        _codec_from_environment(), SqliteIngressReplayStore(database_path)
    )


def create_synthetic_ingress_test_adapter(settings: Any) -> IngressProxySigner:
    environment = str(getattr(settings, "environment", "production")).strip().casefold()
    if environment not in {"test", "development"}:
        raise ValueError("Synthetic ingress adapter is forbidden in production.")
    return IngressProxySigner(_codec_from_environment())


def load_ingress_key_ring(path: Path) -> IngressKeyRing:
    if not path.is_absolute() or not path.is_file():
        raise ValueError("Ingress key-ring file must be an absolute regular file.")
    if path.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH):
        raise ValueError("Ingress key-ring file must be mounted read-only.")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict) or set(payload) != {
            "active_key_id", "binding_key", "keys"
        }:
            raise ValueError
        keys = payload["keys"]
        if not isinstance(keys, dict) or not all(
            isinstance(key_id, str) and isinstance(value, str)
            for key_id, value in keys.items()
        ):
            raise ValueError
        return IngressKeyRing(
            str(payload["active_key_id"]),
            {key_id: _unb64url(value) for key_id, value in keys.items()},
            _unb64url(str(payload["binding_key"])),
        )
    except (OSError, json.JSONDecodeError, TypeError, ValueError, UnicodeError) as exc:
        raise ValueError("Ingress key-ring file is missing or invalid.") from exc


def _codec_from_environment() -> HmacIngressAssertionCodec:
    import os

    path_value = os.getenv("HOME_MCP_SECURITY_INGRESS_KEYRING_FILE", "").strip()
    deployment = os.getenv("HOME_MCP_SECURITY_DEPLOYMENT_ID", "").strip()
    issuer = os.getenv("HOME_MCP_SECURITY_INGRESS_ISSUER", "").strip()
    origin = os.getenv("HOME_MCP_SECURITY_INGRESS_ORIGIN", "").strip()
    if not path_value or not deployment or not issuer or not origin:
        raise ValueError("Trusted ingress key ring, deployment, issuer, and origin are required.")
    return HmacIngressAssertionCodec(
        load_ingress_key_ring(Path(path_value)),
        deployment_id=deployment,
        issuer=issuer,
        origin=origin,
    )


def request_binding(request: Any) -> tuple[str, str, bytes, str]:
    method = getattr(request, "method", None)
    url = getattr(request, "url", None)
    path = getattr(url, "path", None) if url is not None else None
    scope = getattr(request, "scope", None)
    query = scope.get("query_string", b"") if isinstance(scope, dict) else b""
    host = request.headers.get("host") if hasattr(request, "headers") else None
    try:
        return (
            normalize_method(method),
            normalize_path(path),
            normalize_raw_query(query),
            normalize_host(host),
        )
    except (TypeError, ValueError):
        raise IngressAssertionError("request_invalid") from None


def normalize_method(value: str) -> str:
    method = value.strip().upper()
    if not method or not method.isascii() or not method.isalpha() or len(method) > 16:
        raise ValueError("HTTP method is invalid.")
    return method


def normalize_path(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("HTTP path is invalid.")
    if re.search(r"%(?![0-9A-Fa-f]{2})", value):
        raise ValueError("HTTP path is invalid.")
    path = unicodedata.normalize("NFC", unquote(value, errors="strict"))
    if (
        not path.startswith("/")
        or "?" in path
        or "#" in path
        or "\\" in path
        or "//" in path
        or any(ord(character) < 32 for character in path)
        or any(segment in {".", ".."} for segment in path.split("/"))
    ):
        raise ValueError("HTTP path is invalid.")
    return path


def normalize_raw_query(value: bytes) -> bytes:
    if not isinstance(value, bytes) or len(value) > 4096 or any(byte < 32 for byte in value):
        raise ValueError("Raw query is invalid.")
    return bytes(value)


def normalize_host(value: str) -> str:
    if not isinstance(value, str) or not value.strip() or any(ord(c) < 32 for c in value):
        raise ValueError("HTTP host is invalid.")
    parsed = urlsplit("//" + value.strip())
    if parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
        raise ValueError("HTTP host is invalid.")
    hostname = parsed.hostname
    if hostname is None:
        raise ValueError("HTTP host is invalid.")
    try:
        normalized = hostname.encode("idna").decode("ascii").casefold()
        port = parsed.port
    except (UnicodeError, ValueError):
        raise ValueError("HTTP host is invalid.") from None
    if ":" in normalized:
        normalized = f"[{normalized}]"
    return normalized if port is None else f"{normalized}:{port}"


def normalize_identity(value: str, label: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"Tailscale {label} is invalid.")
    selected = unicodedata.normalize("NFC", value.strip())
    if (
        not selected
        or len(selected) > 256
        or any(ord(character) < 32 for character in selected)
        or _RFC2047.search(selected)
    ):
        raise ValueError(f"Tailscale {label} is invalid.")
    return selected


def _required_label(value: str, label: str) -> str:
    selected = value.strip()
    if not selected or len(selected) > 128 or not selected.isascii() or any(
        not (character.isalnum() or character in "._:-/") for character in selected
    ):
        raise ValueError(f"Ingress {label} is invalid.")
    return selected


def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _unb64url(value: str) -> bytes:
    if not isinstance(value, str) or not value.isascii():
        raise ValueError("Invalid base64url value.")
    return base64.b64decode(
        value + "=" * (-len(value) % 4),
        altchars=b"-_",
        validate=True,
    )

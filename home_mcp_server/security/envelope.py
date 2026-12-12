from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from typing import Any
from uuid import UUID

from .models import (
    MembershipRole,
    PrincipalType,
    RequestContext,
    StartupProfile,
    require_aware,
)


CONTEXT_ENVELOPE_TYPE = "BCGMCP-RequestContext"
CONTEXT_ENVELOPE_VERSION = 1


class ContextEnvelopeError(ValueError):
    pass


def _b64encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _b64decode(value: str) -> bytes:
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, UnicodeError) as exc:
        raise ContextEnvelopeError("context.invalid_encoding") from exc


def _timestamp(value: datetime) -> int:
    require_aware(value, "timestamp")
    return int(value.timestamp())


class HmacContextEnvelopeCodec:
    """Versioned, audience-bound request-context envelopes for local process hops."""

    def __init__(self, key: bytes) -> None:
        if len(key) < 32:
            raise ValueError("Context envelope key must contain at least 32 bytes.")
        self._key = bytes(key)

    def mint(
        self,
        context: RequestContext,
        *,
        audience: str,
        now: datetime,
        lifetime: timedelta,
    ) -> str:
        require_aware(now, "now")
        if not audience.strip() or not timedelta(0) < lifetime <= timedelta(minutes=15):
            raise ValueError("Envelope audience and a lifetime up to 15 minutes are required.")
        payload = {
            "typ": CONTEXT_ENVELOPE_TYPE,
            "v": CONTEXT_ENVELOPE_VERSION,
            "aud": audience,
            "iat": _timestamp(now),
            "exp": _timestamp(now + lifetime),
            "profile": context.startup_profile.value,
            "principal_id": str(context.principal_id),
            "principal_type": context.principal_type.value,
            "household_id": str(context.household_id),
            "membership_id": str(context.membership_id),
            "role": context.role.value,
            "session_id": str(context.session_id),
            "client_id": context.client_id,
            "device_id": context.device_id,
            "auth_time": _timestamp(context.authenticated_at),
            "session_exp": _timestamp(context.session_expires_at),
            "session_version": context.session_version,
            "membership_session_version": context.membership_session_version,
            "trace_id": context.trace_id,
            "policy_version": context.policy_version,
            "principal_active": context.principal_active,
            "membership_active": context.membership_active,
        }
        encoded = _b64encode(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        signature = _b64encode(hmac.new(self._key, encoded.encode("ascii"), hashlib.sha256).digest())
        return f"{encoded}.{signature}"

    def verify(
        self,
        envelope: str,
        *,
        expected_profile: StartupProfile,
        audience: str,
        now: datetime,
    ) -> RequestContext:
        require_aware(now, "now")
        try:
            encoded, supplied_signature = envelope.split(".", 1)
        except (AttributeError, ValueError) as exc:
            raise ContextEnvelopeError("context.invalid_format") from exc
        expected_signature = _b64encode(
            hmac.new(self._key, encoded.encode("ascii"), hashlib.sha256).digest()
        )
        if not hmac.compare_digest(supplied_signature, expected_signature):
            raise ContextEnvelopeError("context.invalid_signature")
        try:
            payload: Any = json.loads(_b64decode(encoded))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ContextEnvelopeError("context.invalid_payload") from exc
        if not isinstance(payload, dict):
            raise ContextEnvelopeError("context.invalid_payload")
        try:
            if payload["typ"] != CONTEXT_ENVELOPE_TYPE or payload["v"] != CONTEXT_ENVELOPE_VERSION:
                raise ContextEnvelopeError("context.unsupported_version")
            if payload["aud"] != audience:
                raise ContextEnvelopeError("context.invalid_audience")
            if payload["profile"] != expected_profile.value:
                raise ContextEnvelopeError("context.invalid_profile")
            now_value = _timestamp(now)
            if not int(payload["iat"]) <= now_value < int(payload["exp"]):
                raise ContextEnvelopeError("context.expired")
            context = RequestContext(
                startup_profile=StartupProfile(payload["profile"]),
                principal_id=UUID(payload["principal_id"]),
                principal_type=PrincipalType(payload["principal_type"]),
                household_id=UUID(payload["household_id"]),
                membership_id=UUID(payload["membership_id"]),
                role=MembershipRole(payload["role"]),
                session_id=UUID(payload["session_id"]),
                client_id=str(payload["client_id"]),
                device_id=payload.get("device_id"),
                authenticated_at=datetime.fromtimestamp(int(payload["auth_time"]), timezone.utc),
                session_expires_at=datetime.fromtimestamp(int(payload["session_exp"]), timezone.utc),
                session_version=int(payload["session_version"]),
                membership_session_version=int(payload["membership_session_version"]),
                trace_id=str(payload["trace_id"]),
                policy_version=int(payload["policy_version"]),
                principal_active=payload["principal_active"] is True,
                membership_active=payload["membership_active"] is True,
            )
        except ContextEnvelopeError:
            raise
        except (KeyError, TypeError, ValueError) as exc:
            raise ContextEnvelopeError("context.invalid_claims") from exc
        if now >= context.session_expires_at:
            raise ContextEnvelopeError("session.expired")
        return context

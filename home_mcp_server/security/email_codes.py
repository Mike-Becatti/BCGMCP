"""Provider-neutral delivery contracts for passwordless email authentication."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Any, Protocol
from uuid import UUID


@dataclass(frozen=True, slots=True)
class LoginChallengeReceipt:
    challenge_id: str
    expires_at: datetime


@dataclass(frozen=True, slots=True, repr=False)
class LoginSession:
    token: str
    expires_at: datetime

    def __repr__(self) -> str:
        return f"LoginSession(token=<redacted>, expires_at={self.expires_at!r})"


@dataclass(frozen=True, slots=True)
class SyntheticEmailDelivery:
    recipient: str
    code: str
    expires_at: datetime
    idempotency_key: str


class EmailDeliveryState(str, Enum):
    PENDING = "pending"
    CLAIMED = "claimed"
    EXECUTING = "executing"
    SUCCEEDED = "succeeded"
    FAILED_BEFORE_EFFECT = "failed_before_effect"
    AMBIGUOUS_AFTER_DISPATCH = "ambiguous_after_dispatch"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


class EmailDeliveryFailure(RuntimeError):
    """Redacted provider failure with conservative effect classification."""

    def __init__(self, *, ambiguous_after_dispatch: bool) -> None:
        super().__init__("Email-code delivery failed.")
        self.ambiguous_after_dispatch = ambiguous_after_dispatch


@dataclass(frozen=True, slots=True, repr=False)
class EmailDeliveryLease:
    delivery_id: UUID
    challenge_id: UUID
    claim_token: str
    recipient: str
    code: str
    expires_at: datetime
    idempotency_key: str

    def __repr__(self) -> str:
        return (
            "EmailDeliveryLease("
            f"delivery_id={self.delivery_id!r}, challenge_id={self.challenge_id!r}, "
            "claim_token=<redacted>, recipient=<redacted>, code=<redacted>, "
            f"expires_at={self.expires_at!r}, idempotency_key=<redacted>)"
        )


class EmailCodeDelivery(Protocol):
    production_ready: bool

    async def send_code(
        self,
        recipient: str,
        code: str,
        *,
        expires_at: datetime,
        idempotency_key: str,
    ) -> None: ...


class SyntheticEmailCodeDelivery:
    """In-memory delivery recorder that is forbidden in production."""

    production_ready = False

    def __init__(self, allowed_recipients: frozenset[str] | None = None) -> None:
        self.deliveries: list[SyntheticEmailDelivery] = []
        self._allowed_recipients = (
            frozenset(item.strip().casefold() for item in allowed_recipients)
            if allowed_recipients is not None
            else None
        )

    async def send_code(
        self,
        recipient: str,
        code: str,
        *,
        expires_at: datetime,
        idempotency_key: str,
    ) -> None:
        normalized = recipient.strip().casefold()
        if (
            self._allowed_recipients is not None
            and normalized not in self._allowed_recipients
        ):
            raise PermissionError("Synthetic recipient is not preapproved.")
        self.deliveries.append(
            SyntheticEmailDelivery(normalized, code, expires_at, idempotency_key)
        )

    def last_code_for(self, recipient: str) -> str:
        normalized = recipient.strip().casefold()
        for delivery in reversed(self.deliveries):
            if delivery.recipient == normalized:
                return delivery.code
        raise KeyError(recipient)


def create_synthetic_email_provider(
    settings: Any,
    *,
    allowed_recipients: frozenset[str],
) -> SyntheticEmailCodeDelivery:
    environment = str(getattr(settings, "environment", "production")).strip().casefold()
    if environment not in {"development", "test"}:
        raise ValueError("The synthetic email-code provider is forbidden in production.")
    return SyntheticEmailCodeDelivery(allowed_recipients)

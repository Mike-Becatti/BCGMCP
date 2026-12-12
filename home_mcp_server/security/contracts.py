from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol
from uuid import UUID

from .models import Action, RequestContext, ResourceRef, StartupProfile, require_aware


@dataclass(frozen=True, slots=True)
class SecretReference:
    provider: str
    opaque_id: str
    version: int
    owner_principal_id: UUID | None = None
    service_account_id: UUID | None = None

    def __post_init__(self) -> None:
        if not self.provider.strip() or not self.opaque_id.strip():
            raise ValueError("Secret reference fields must be non-empty.")
        if self.version < 1:
            raise ValueError("Secret reference version must be positive.")
        if self.owner_principal_id is not None and self.service_account_id is not None:
            raise ValueError("A secret has one principal or service-account owner, not both.")


class SecretValue:
    """A deliberately non-serializable, redacted secret container."""

    __slots__ = ("__value",)

    def __init__(self, value: bytes) -> None:
        if not value:
            raise ValueError("Secret value cannot be empty.")
        self.__value = bytes(value)

    def reveal(self) -> bytes:
        return self.__value

    def __repr__(self) -> str:
        return "SecretValue(<redacted>)"

    def __str__(self) -> str:
        return "<redacted>"


class SecretStore(Protocol):
    def resolve(self, reference: SecretReference) -> SecretValue: ...


class ContextVerifier(Protocol):
    def verify(
        self,
        envelope: str,
        *,
        expected_profile: StartupProfile,
        audience: str,
        now: datetime,
    ) -> RequestContext: ...


@dataclass(frozen=True, slots=True)
class SecurityAuditEvent:
    event_id: UUID
    created_at: datetime
    trace_id: str
    event_type: str
    startup_profile: StartupProfile
    principal_id: UUID | None
    session_id: UUID | None
    tool_name: str | None
    action: Action | None
    operation: str | None
    risk_class: str | None
    resource: ResourceRef | None
    decision_code: str | None
    policy_version: int
    proposal_id: UUID | None = None
    mutation_state: str | None = None
    outcome: str | None = None

    def __post_init__(self) -> None:
        require_aware(self.created_at, "created_at")
        if not self.trace_id.strip() or not self.event_type.strip():
            raise ValueError("trace_id and event_type must be non-empty.")
        if self.policy_version < 1:
            raise ValueError("policy_version must be positive.")


class AuditSink(Protocol):
    def append(self, event: SecurityAuditEvent) -> None: ...

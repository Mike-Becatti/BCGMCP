from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from types import MappingProxyType
from typing import Any, Mapping, Protocol
from uuid import UUID


class StartupProfile(str, Enum):
    OWNER = "owner"
    FAMILY = "family"


class Action(str, Enum):
    VIEW = "view"
    CREATE = "create"
    UPDATE = "update"
    DELETE = "delete"
    COMPLETE = "complete"
    CONTROL = "control"
    ADMINISTER = "administer"


class PrincipalType(str, Enum):
    HUMAN = "human"
    SERVICE = "service"


class SharingScope(str, Enum):
    PRIVATE = "private"
    HOUSEHOLD = "household"


class ResourceTargetKind(str, Enum):
    EXISTING = "existing"
    PLANNED_CREATE = "planned_create"


class MembershipRole(str, Enum):
    SUPER_ADMIN = "super_admin"
    HOUSEHOLD_MANAGER = "household_manager"
    ADULT_MEMBER = "adult_member"
    TEEN_MEMBER = "teen_member"
    CHILD_MEMBER = "child_member"
    GUEST = "guest"
    SERVICE_ACCOUNT = "service_account"


class TargetResolver(Protocol):
    def __call__(
        self,
        context: "RequestContext",
        arguments: Mapping[str, Any],
    ) -> "ResourceRef": ...


def require_aware(value: datetime, field_name: str) -> None:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware.")


def freeze_json(value: Any) -> Any:
    """Return an immutable representation of an already validated JSON value."""
    if isinstance(value, Mapping):
        return MappingProxyType({str(key): freeze_json(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(freeze_json(item) for item in value)
    return value


@dataclass(frozen=True, slots=True)
class RequestContext:
    startup_profile: StartupProfile
    principal_id: UUID
    principal_type: PrincipalType
    household_id: UUID
    membership_id: UUID
    role: MembershipRole
    session_id: UUID
    client_id: str
    device_id: str | None
    authenticated_at: datetime
    session_expires_at: datetime
    session_version: int
    membership_session_version: int
    trace_id: str
    policy_version: int
    principal_active: bool = True
    membership_active: bool = True

    def __post_init__(self) -> None:
        require_aware(self.authenticated_at, "authenticated_at")
        require_aware(self.session_expires_at, "session_expires_at")
        if not self.client_id.strip() or not self.trace_id.strip():
            raise ValueError("client_id and trace_id must be non-empty.")
        if self.session_version < 0 or self.membership_session_version < 0:
            raise ValueError("session versions cannot be negative.")
        if self.policy_version < 1:
            raise ValueError("policy_version must be positive.")
        if self.principal_type is PrincipalType.SERVICE and self.role is not MembershipRole.SERVICE_ACCOUNT:
            raise ValueError("Service principals require the service_account role.")
        if self.principal_type is PrincipalType.HUMAN and self.role is MembershipRole.SERVICE_ACCOUNT:
            raise ValueError("Human principals cannot use the service_account role.")


@dataclass(frozen=True, slots=True)
class ResourceRef:
    household_id: UUID
    resource_type: str
    resource_id: str
    owner_principal_id: UUID | None = None
    sensitivity: str = "household"
    collection_id: str | None = None
    sharing_scope: SharingScope = SharingScope.PRIVATE
    target_kind: ResourceTargetKind = ResourceTargetKind.EXISTING

    def __post_init__(self) -> None:
        if not self.resource_type.strip() or not self.resource_id.strip():
            raise ValueError("resource_type and resource_id must be non-empty.")
        if not self.sensitivity.strip():
            raise ValueError("sensitivity must be non-empty.")
        if self.collection_id is not None and not self.collection_id.strip():
            raise ValueError("collection_id must be non-empty when supplied.")
        if not isinstance(self.sharing_scope, SharingScope) or not isinstance(self.target_kind, ResourceTargetKind):
            raise ValueError("Resource scopes must use canonical enums.")


@dataclass(frozen=True, slots=True)
class ToolSecurityDescriptor:
    descriptor_id: str
    descriptor_version: int
    tool_name: str
    action: Action
    operation: str
    resource_type: str
    connector_audience: str
    target_resolver: TargetResolver
    risk_class: str = "standard"
    required_auth_freshness: timedelta | None = None
    annotations: Mapping[str, Any] = field(default_factory=dict)
    requires_prepared_mutation: bool = False

    def __post_init__(self) -> None:
        values = (
            self.descriptor_id,
            self.tool_name,
            self.operation,
            self.resource_type,
            self.connector_audience,
            self.risk_class,
        )
        if any(not value.strip() for value in values):
            raise ValueError("Descriptor string fields must be non-empty.")
        if self.descriptor_version < 1:
            raise ValueError("descriptor_version must be positive.")
        if self.required_auth_freshness is not None and self.required_auth_freshness <= timedelta(0):
            raise ValueError("required_auth_freshness must be positive.")
        if type(self.requires_prepared_mutation) is not bool:
            raise ValueError("requires_prepared_mutation must be boolean.")
        object.__setattr__(self, "annotations", freeze_json(self.annotations))


def validate_target_resource_id(descriptor: ToolSecurityDescriptor, resource: ResourceRef) -> None:
    import re

    if resource.target_kind is ResourceTargetKind.PLANNED_CREATE:
        prefix = f"new:{descriptor.operation}:"
        if (
            descriptor.action is not Action.CREATE
            or not resource.resource_id.startswith(prefix)
            or not re.fullmatch(r"[0-9a-f]{64}", resource.resource_id[len(prefix):])
        ):
            raise ValueError("Invalid planned-create target.")
    elif resource.resource_id.startswith("new:"):
        raise ValueError("Planned namespace cannot be an existing resource ID.")


@dataclass(frozen=True, slots=True)
class AuthorizationDecision:
    allowed: bool
    reason_code: str
    policy_version: int
    matched_rule_id: UUID | None = None
    operation: str | None = None
    risk_class: str | None = None

    def __post_init__(self) -> None:
        if not self.reason_code.strip():
            raise ValueError("reason_code must be non-empty.")
        if self.policy_version < 1:
            raise ValueError("policy_version must be positive.")


@dataclass(frozen=True, slots=True)
class AuthorizedToolCall:
    context: RequestContext
    descriptor: ToolSecurityDescriptor
    resource: ResourceRef
    arguments: Mapping[str, Any]
    decision: AuthorizationDecision

    def __post_init__(self) -> None:
        if not self.decision.allowed:
            raise ValueError("AuthorizedToolCall requires an allow decision.")
        object.__setattr__(self, "arguments", freeze_json(self.arguments))


@dataclass(frozen=True, slots=True)
class ToolAuthorizationResult:
    decision: AuthorizationDecision
    authorized_call: AuthorizedToolCall | None = None

    def __post_init__(self) -> None:
        if self.decision.allowed != (self.authorized_call is not None):
            raise ValueError("Allow decisions require an authorized call; denials cannot include one.")

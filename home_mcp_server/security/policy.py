from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Iterable
from uuid import UUID

from .models import (
    Action,
    AuthorizationDecision,
    MembershipRole,
    RequestContext,
    ResourceRef,
    StartupProfile,
    ToolSecurityDescriptor,
    require_aware,
    SharingScope,
    validate_target_resource_id,
)


class RuleEffect(str, Enum):
    ALLOW = "allow"
    DENY = "deny"


class OwnershipScope(str, Enum):
    ANY = "any"
    SELF = "self"
    SHARED = "shared"
    ASSIGNED = "assigned"


@dataclass(frozen=True, slots=True)
class PolicyRule:
    rule_id: UUID
    effect: RuleEffect
    action: Action
    operation: str
    resource_type: str
    principal_id: UUID | None = None
    role: MembershipRole | None = None
    resource_id: str | None = None
    expires_at: datetime | None = None
    collection_id: str | None = None
    ownership_scope: OwnershipScope = OwnershipScope.ANY

    def __post_init__(self) -> None:
        if (self.principal_id is None) == (self.role is None):
            raise ValueError("A policy rule must target exactly one principal or role.")
        if not self.resource_type.strip() or not self.operation.strip():
            raise ValueError("resource_type and operation must be non-empty.")
        if self.expires_at is not None:
            require_aware(self.expires_at, "expires_at")
        if not isinstance(self.ownership_scope, OwnershipScope):
            raise ValueError("ownership_scope must be a canonical OwnershipScope.")
        if self.collection_id is not None and not self.collection_id.strip():
            raise ValueError("collection_id must be non-empty when supplied.")

    def matches(self, context: RequestContext, resource: ResourceRef, action: Action, now: datetime) -> bool:
        if self.expires_at is not None and now >= self.expires_at:
            return False
        if self.principal_id is not None and self.principal_id != context.principal_id:
            return False
        if self.role is not None and self.role is not context.role:
            return False
        if self.action is not action or self.resource_type != resource.resource_type:
            return False
        if self.collection_id is not None and self.collection_id != resource.collection_id:
            return False
        if self.ownership_scope is OwnershipScope.SELF and (
            resource.owner_principal_id is None
            or resource.owner_principal_id != context.principal_id
        ):
            return False
        if self.ownership_scope is OwnershipScope.SHARED and resource.sharing_scope is not SharingScope.HOUSEHOLD:
            return False
        if self.ownership_scope is OwnershipScope.ASSIGNED and resource.owner_principal_id is None:
            return False
        return self.resource_id is None or self.resource_id == resource.resource_id


@dataclass(frozen=True, slots=True)
class PolicySnapshot:
    version: int
    rules: tuple[PolicyRule, ...] = ()

    def __post_init__(self) -> None:
        if self.version < 1:
            raise ValueError("Policy version must be positive.")
        if len({rule.rule_id for rule in self.rules}) != len(self.rules):
            raise ValueError("Policy rule IDs must be unique.")

    @classmethod
    def create(cls, version: int, rules: Iterable[PolicyRule]) -> "PolicySnapshot":
        return cls(version=version, rules=tuple(rules))


class DescriptorRegistry:
    def __init__(self, descriptors: Iterable[ToolSecurityDescriptor] = ()) -> None:
        self._by_name: dict[str, ToolSecurityDescriptor] = {}
        self._by_id: dict[str, ToolSecurityDescriptor] = {}
        for descriptor in descriptors:
            self.register(descriptor)

    def register(self, descriptor: ToolSecurityDescriptor) -> None:
        if descriptor.tool_name in self._by_name:
            raise ValueError(f"Duplicate security descriptor tool name: {descriptor.tool_name}")
        if descriptor.descriptor_id in self._by_id:
            raise ValueError(f"Duplicate security descriptor ID: {descriptor.descriptor_id}")
        self._by_name[descriptor.tool_name] = descriptor
        self._by_id[descriptor.descriptor_id] = descriptor

    def get(self, tool_name: str) -> ToolSecurityDescriptor | None:
        return self._by_name.get(tool_name)

    def require(self, tool_name: str) -> ToolSecurityDescriptor:
        descriptor = self.get(tool_name)
        if descriptor is None:
            raise KeyError(tool_name)
        return descriptor

    def list(self) -> tuple[ToolSecurityDescriptor, ...]:
        return tuple(self._by_name[name] for name in sorted(self._by_name))


class PolicyEngine:
    def __init__(self, snapshot: PolicySnapshot) -> None:
        self.snapshot = snapshot

    def deny(
        self,
        reason_code: str,
        descriptor: ToolSecurityDescriptor | None = None,
        rule_id: UUID | None = None,
    ) -> AuthorizationDecision:
        return AuthorizationDecision(
            False,
            reason_code,
            self.snapshot.version,
            rule_id,
            descriptor.operation if descriptor else None,
            descriptor.risk_class if descriptor else None,
        )

    def authorize(
        self,
        context: RequestContext,
        descriptor: ToolSecurityDescriptor,
        resource: ResourceRef,
        now: datetime,
    ) -> AuthorizationDecision:
        require_aware(now, "now")

        if self._profile_disables(context.startup_profile, descriptor):
            return self.deny("profile.connector_disabled", descriptor)
        if not context.principal_active:
            return self.deny("principal.inactive", descriptor)
        if not context.membership_active:
            return self.deny("membership.inactive", descriptor)
        if context.session_version != context.membership_session_version:
            return self.deny("session.revoked", descriptor)
        if now >= context.session_expires_at:
            return self.deny("session.expired", descriptor)
        if context.policy_version != self.snapshot.version:
            return self.deny("policy.version_stale", descriptor)
        if context.household_id != resource.household_id:
            return self.deny("resource.cross_household", descriptor)
        if descriptor.resource_type != resource.resource_type:
            return self.deny("tool.target_invalid", descriptor)
        try:
            validate_target_resource_id(descriptor, resource)
        except ValueError:
            return self.deny("tool.target_invalid", descriptor)
        if descriptor.required_auth_freshness is not None:
            if now - context.authenticated_at > descriptor.required_auth_freshness:
                return self.deny("authentication.freshness_required", descriptor)

        matching = [
            rule
            for rule in self.snapshot.rules
            if rule.operation == descriptor.operation
            and rule.matches(context, resource, descriptor.action, now)
        ]
        principal_rules = [rule for rule in matching if rule.principal_id is not None]
        role_rules = [rule for rule in matching if rule.role is not None]

        for rule in principal_rules:
            if rule.effect is RuleEffect.DENY:
                return self.deny("policy.explicit_deny", descriptor, rule.rule_id)
        for rule in role_rules:
            if rule.effect is RuleEffect.DENY:
                return self.deny("policy.role_deny", descriptor, rule.rule_id)
        for rule in principal_rules:
            if rule.effect is RuleEffect.ALLOW:
                return AuthorizationDecision(
                    True, "policy.explicit_allow", self.snapshot.version, rule.rule_id,
                    descriptor.operation, descriptor.risk_class,
                )
        for rule in role_rules:
            if rule.effect is RuleEffect.ALLOW:
                return AuthorizationDecision(
                    True, "policy.role_allow", self.snapshot.version, rule.rule_id,
                    descriptor.operation, descriptor.risk_class,
                )
        return self.deny("policy.no_matching_allow", descriptor)

    def batch_authorize(
        self,
        context: RequestContext,
        descriptor: ToolSecurityDescriptor,
        resources: Iterable[ResourceRef],
        now: datetime,
    ) -> tuple[AuthorizationDecision, ...]:
        return tuple(self.authorize(context, descriptor, resource, now) for resource in resources)

    @staticmethod
    def _profile_disables(profile: StartupProfile, descriptor: ToolSecurityDescriptor) -> bool:
        if profile is not StartupProfile.FAMILY:
            return False
        audience = descriptor.connector_audience.lower()
        return (
            descriptor.tool_name.lower().startswith("ynab_")
            or audience == "ynab"
            or audience.endswith(".ynab")
            or audience.endswith(":ynab")
        )

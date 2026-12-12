"""Synthetic production-shaped family factory used only by stdio integration tests."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID, uuid5, NAMESPACE_URL

from home_mcp_server.runtime import DISPATCHER_AUDIENCE, FamilySecurityDependencies
from home_mcp_server.security import (
    MembershipRole,
    PolicyEngine,
    PolicyRule,
    PolicySecurityKernel,
    PolicySnapshot,
    PrincipalType,
    RequestContext,
    RuleEffect,
    StartupProfile,
)


HOUSEHOLD_ID = UUID("00000000-0000-0000-0000-000000000101")
PRINCIPAL_ID = UUID("00000000-0000-0000-0000-000000000102")
MEMBERSHIP_ID = UUID("00000000-0000-0000-0000-000000000103")
SESSION_ID = UUID("00000000-0000-0000-0000-000000000104")


class Verifier:
    def verify(self, envelope, *, expected_profile, audience, now):
        if (
            envelope != "synthetic-context-envelope"
            or expected_profile is not StartupProfile.FAMILY
            or audience != DISPATCHER_AUDIENCE
        ):
            raise ValueError("invalid synthetic envelope")
        return RequestContext(
            startup_profile=StartupProfile.FAMILY,
            principal_id=PRINCIPAL_ID,
            principal_type=PrincipalType.HUMAN,
            household_id=HOUSEHOLD_ID,
            membership_id=MEMBERSHIP_ID,
            role=MembershipRole.ADULT_MEMBER,
            session_id=SESSION_ID,
            client_id="stdio-integration-test",
            device_id=None,
            authenticated_at=now - timedelta(minutes=1),
            session_expires_at=now + timedelta(minutes=30),
            session_version=1,
            membership_session_version=1,
            trace_id="synthetic-trace",
            policy_version=1,
        )


class Audit:
    def record_authorization(self, context, tool_name, result, *, now):
        return None

    def record_outcome(self, call, result, outcome, *, now):
        return None


class Proposals:
    def claim(self, evidence, call, *, now):
        raise AssertionError("Read-only stdio test must not claim a proposal")

    def mark_executing(self, lease, *, now):
        raise AssertionError("Read-only stdio test must not execute a proposal")

    def record_result(self, lease, result, *, now):
        raise AssertionError("Read-only stdio test must not finish a proposal")

    def mark_ambiguous_after_dispatch(self, lease, *, now):
        raise AssertionError("Read-only stdio test must not finish a proposal")

    def mark_failed_before_effect(self, lease, *, now):
        raise AssertionError("Read-only stdio test must not finish a proposal")


def create_family_security(*, expected_profile, registry, database_path: Path):
    if expected_profile is not StartupProfile.FAMILY or not database_path.is_absolute():
        raise ValueError("invalid synthetic factory inputs")
    rules = []
    for descriptor in registry.list():
        rules.append(
            PolicyRule(
                rule_id=uuid5(NAMESPACE_URL, descriptor.descriptor_id),
                effect=RuleEffect.ALLOW,
                action=descriptor.action,
                operation=descriptor.operation,
                resource_type=descriptor.resource_type,
                role=MembershipRole.ADULT_MEMBER,
            )
        )
    kernel = PolicySecurityKernel(registry, PolicyEngine(PolicySnapshot.create(1, rules)))
    return FamilySecurityDependencies(Verifier(), kernel, Audit(), Proposals())

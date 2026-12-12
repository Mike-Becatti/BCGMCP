from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Mapping
from uuid import UUID, uuid4

from home_mcp_server.security import (
    Action,
    MembershipRole,
    PrincipalType,
    RequestContext,
    ResourceRef,
    StartupProfile,
    ToolSecurityDescriptor,
)


NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
HOUSEHOLD_ID = uuid4()


def make_context(
    *,
    profile: StartupProfile = StartupProfile.FAMILY,
    principal_id: UUID | None = None,
    household_id: UUID = HOUSEHOLD_ID,
    role: MembershipRole = MembershipRole.ADULT_MEMBER,
    principal_type: PrincipalType = PrincipalType.HUMAN,
    policy_version: int = 1,
    authenticated_at: datetime = NOW,
    expires_at: datetime = NOW + timedelta(hours=1),
    session_version: int = 1,
    membership_session_version: int = 1,
    principal_active: bool = True,
    membership_active: bool = True,
) -> RequestContext:
    return RequestContext(
        startup_profile=profile,
        principal_id=principal_id or uuid4(),
        principal_type=principal_type,
        household_id=household_id,
        membership_id=uuid4(),
        role=role,
        session_id=uuid4(),
        client_id="family-pwa",
        device_id="device-1",
        authenticated_at=authenticated_at,
        session_expires_at=expires_at,
        session_version=session_version,
        membership_session_version=membership_session_version,
        trace_id="trace-1",
        policy_version=policy_version,
        principal_active=principal_active,
        membership_active=membership_active,
    )


def make_resource(
    *,
    household_id: UUID = HOUSEHOLD_ID,
    resource_type: str = "task",
    resource_id: str = "task-1",
) -> ResourceRef:
    return ResourceRef(household_id, resource_type, resource_id)


def make_descriptor(
    *,
    tool_name: str = "todoist_complete_routine",
    action: Action = Action.COMPLETE,
    operation: str | None = None,
    resource_type: str = "task",
    audience: str = "todoist",
    resource: ResourceRef | None = None,
    descriptor_id: str | None = None,
    descriptor_version: int = 1,
    freshness: timedelta | None = None,
    annotations: Mapping[str, Any] | None = None,
    risk_class: str = "standard",
    resolver=None,
) -> ToolSecurityDescriptor:
    resolved = resource or make_resource(resource_type=resource_type)

    def default_resolver(context: RequestContext, arguments: Mapping[str, Any]) -> ResourceRef:
        return resolved

    return ToolSecurityDescriptor(
        descriptor_id=descriptor_id or f"security.{tool_name}",
        descriptor_version=descriptor_version,
        tool_name=tool_name,
        action=action,
        operation=operation or f"{resource_type}.{action.value}",
        resource_type=resource_type,
        connector_audience=audience,
        target_resolver=resolver or default_resolver,
        risk_class=risk_class,
        required_auth_freshness=freshness,
        annotations=annotations or {},
    )

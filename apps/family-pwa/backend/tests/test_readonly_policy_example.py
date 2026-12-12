from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID

import pytest

from home_mcp_server.security.factory_config import load_factory_config
from home_mcp_server.security.models import Action, PrincipalType, RequestContext, ResourceRef, StartupProfile
from home_mcp_server.security.policy import PolicyEngine


EXAMPLE = Path(__file__).resolve().parents[2] / "config/read-only-policy.example.json"
PROJECT = "synthetic-project123"


def context(config, member):
    now = datetime.now(timezone.utc)
    return RequestContext(
        startup_profile=StartupProfile.FAMILY, principal_id=member.principal_id,
        principal_type=PrincipalType.HUMAN, household_id=config.household_id,
        membership_id=member.membership_id, role=member.role,
        session_id=UUID("00000000-0000-4000-8000-000000000030"),
        client_id="synthetic-test", device_id=None, authenticated_at=now,
        session_expires_at=now + timedelta(hours=1), session_version=1,
        membership_session_version=1, trace_id="synthetic-example",
        policy_version=config.policy.version,
    )


@pytest.mark.parametrize("member_index", [0, 1])
def test_draft_self_view_allows_own_items_and_denies_other_unknown_wrong_collection(member_index):
    config = load_factory_config(EXAMPLE)
    member = config.members[member_index]
    other = config.members[1-member_index]
    ctx = context(config, member)
    engine = PolicyEngine(config.policy)
    descriptor = config.descriptors.require("todoist_list_daily_routines")
    view = descriptor.target_resolver(ctx, {})
    assert view.resource_id == f"collection:{PROJECT}"
    assert view.owner_principal_id == member.principal_id
    assert engine.authorize(ctx, descriptor, view, ctx.authenticated_at).allowed
    item = ResourceRef(config.household_id, "todoist.task", "synthetic-task123", owner_principal_id=member.principal_id, collection_id=PROJECT)
    assert engine.authorize(ctx, descriptor, item, ctx.authenticated_at).allowed
    for denied in (replace(item, owner_principal_id=other.principal_id), replace(item, owner_principal_id=None), replace(item, collection_id="other-project"), replace(item, collection_id=None)):
        assert not engine.authorize(ctx, descriptor, denied, ctx.authenticated_at).allowed


def test_draft_keeps_exact_read_registry_but_no_snapshot_or_write_grant():
    config = load_factory_config(EXAMPLE)
    assert {d.tool_name for d in config.descriptors.list()} == {"todoist_get_daily_routines_snapshot", "todoist_list_daily_routines"}
    assert all(d.action is Action.VIEW for d in config.descriptors.list())
    assert all(r.ownership_scope.value == "self" and r.collection_id == PROJECT for r in config.policy.rules)
    descriptor = config.descriptors.require("todoist_get_daily_routines_snapshot")
    for member in config.members:
        ctx = context(config, member)
        assert not PolicyEngine(config.policy).authorize(ctx, descriptor, descriptor.target_resolver(ctx, {}), ctx.authenticated_at).allowed


def test_draft_reserves_non_app_person_and_does_not_infer_ownership_for_mixed_labels():
    directory = load_factory_config(EXAMPLE).person_labels
    assert "person gamma" in directory.known_labels
    assert directory.owner_for_person_labels(["Person Gamma"]) is None
    assert directory.owner_for_person_labels(["Person Alpha", "Person Gamma"]) is None
    assert directory.owner_for_person_labels(["Unknown Person"]) is None

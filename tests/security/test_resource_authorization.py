"""Actual-resource authorization uses synthetic identities and temporary SQLite only."""
from dataclasses import replace
from contextlib import closing
from datetime import timedelta
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

from home_mcp_server.security import (
    Action, DescriptorRegistry, MembershipRole, OwnershipScope, PolicyEngine, PolicyRule,
    PolicySnapshot, ResourceRef, ResourceTargetKind, RuleEffect, SharingScope, StartupProfile,
)
from home_mcp_server.security.proposals import ProposalError
from home_mcp_server.security.factories import SqliteProposalCoordinator
from home_mcp_server.security.prepared_store import PreparedMutationService
from .helpers import NOW, make_descriptor
from .test_durable_security import make_config, make_store


class ResourceAuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        base = make_config()
        member = base.members[0]
        other = replace(member, principal_id=uuid4(), membership_id=uuid4(),
                        login="other@example.com", display_name="Other",
                        tailscale_subject="synthetic-other", tailscale_login="other@tailnet.test")
        self.resources = tuple(ResourceRef(base.household_id, "home_assistant.entity", str(UUID(int=i)),
            collection_id=str(UUID(int=i + 100)), sharing_scope=SharingScope.HOUSEHOLD) for i in (1, 2))
        self.instances = tuple(replace(r, resource_type="home_assistant.instance", resource_id=r.collection_id)
                               for r in self.resources)
        self.seeding = True
        specifications = (
            ("fixture_state", Action.VIEW, "entity.read_state", "home_assistant.entity"),
            ("fixture_on", Action.CONTROL, "light.turn_on", "home_assistant.entity"),
            ("fixture_off", Action.CONTROL, "light.turn_off", "home_assistant.entity"),
            ("fixture_discover", Action.ADMINISTER, "inventory.discover", "home_assistant.instance"),
            ("fixture_snapshot", Action.VIEW, "fixture.project.snapshot", "fixture.project"),
        )
        descriptors = tuple(replace(make_descriptor(tool_name=name, action=action, operation=operation,
            resource_type=kind, audience="home_assistant", risk_class="synthetic",
            resolver=lambda *_, kind=kind: self.seed_resource(kind)),
            requires_prepared_mutation=action is Action.CONTROL)
            for name, action, operation, kind in specifications)
        self.registry = DescriptorRegistry(descriptors)
        rules = []
        for name, resources in (("fixture_state", self.resources), ("fixture_on", self.resources[:1]),
                                ("fixture_discover", self.instances)):
            descriptor = self.registry.require(name)
            rules.extend(PolicyRule(uuid4(), RuleEffect.ALLOW, descriptor.action, descriptor.operation,
                descriptor.resource_type, principal_id=member.principal_id, resource_id=r.resource_id,
                collection_id=r.collection_id, ownership_scope=OwnershipScope.SHARED) for r in resources)
        snapshot = self.registry.require("fixture_snapshot")
        rules.append(PolicyRule(uuid4(), RuleEffect.ALLOW, snapshot.action, snapshot.operation,
            snapshot.resource_type, principal_id=member.principal_id))
        config = replace(base, members=(member, other), descriptors=self.registry,
                         policy=PolicySnapshot.create(1, rules))
        self.store = make_store(Path(self.directory.name) / "security.sqlite3", config)
        self.seeding = False
        self.context = self.store.context_for_login(member.login, now=NOW)
        self.other = self.store.context_for_login(other.login, now=NOW)
        self.coordinator = SqliteProposalCoordinator(self.store)

    def seed_resource(self, kind):
        self.assertTrue(self.seeding, "The actual-resource facade must not invoke target resolvers.")
        return replace(self.resources[0], resource_type=kind)

    def authorize(self, resource=None, *, context=None, tool="fixture_state", now=NOW):
        return self.coordinator.authorize_resource(context or self.context, tool,
            self.resources[0] if resource is None else resource, now=now)

    def events(self):
        with self.store._connect() as connection:
            return connection.execute("SELECT * FROM audit_events WHERE event_type IN "
                "('resource.authorized','resource.denied') ORDER BY rowid").fetchall()

    def test_two_explicit_instances_authorize_real_targets_without_collection_guessing(self):
        with patch.object(PreparedMutationService, "_key", side_effect=AssertionError("No crypto needed")):
            for resource in self.resources:
                call = self.authorize(resource)
                self.assertIs(call.descriptor, self.registry.require("fixture_state"))
                self.assertIs(call.context, self.context)
                self.assertIs(call.resource, resource)
                self.assertEqual(dict(call.arguments), {})
        with self.assertRaises(ProposalError):
            self.coordinator.authorize_preflight(self.context, "fixture_state", {}, now=NOW)
        self.assertEqual([row["resource_id"] for row in self.events()], [r.resource_id for r in self.resources])
        for row in self.events():
            self.assertEqual(row["event_type"], "resource.authorized")
            self.assertEqual(row["exact_operation"], "entity.read_state")
            self.assertEqual(row["risk_class"], "synthetic")
            self.assertEqual(row["redacted_metadata_json"], "{}")

    def test_control_is_preparation_only_and_does_not_grant_other_operations(self):
        call = self.authorize(tool="fixture_on")
        self.assertIs(call.descriptor.action, Action.CONTROL)
        self.assertTrue(call.descriptor.requires_prepared_mutation)
        self.assertFalse(hasattr(call, "evidence"))
        self.assertFalse(hasattr(call, "execution_token"))
        with self.assertRaisesRegex(PermissionError, "^authorization.resource_denied$"):
            self.authorize(tool="fixture_off")
        with self.store._connect() as connection:
            self.assertEqual(connection.execute("SELECT count(*) FROM mutation_proposals").fetchone()[0], 0)

    def test_control_without_prepared_only_descriptor_is_not_admitted(self):
        original = self.registry.require("fixture_on")
        self.coordinator._kernel.registry = DescriptorRegistry((replace(original, requires_prepared_mutation=False),))
        with self.assertRaises(PermissionError):
            self.authorize(tool="fixture_on")
        self.assertEqual(self.events()[-1]["decision_code"], "tool.prepared_required")

    def test_existing_engine_explicit_deny_and_authentication_freshness_apply(self):
        descriptor = self.registry.require("fixture_state")
        deny = PolicyRule(uuid4(), RuleEffect.DENY, descriptor.action, descriptor.operation,
            descriptor.resource_type, principal_id=self.context.principal_id,
            resource_id=self.resources[0].resource_id, collection_id=self.resources[0].collection_id)
        self.coordinator._kernel.policy = PolicyEngine(PolicySnapshot.create(1, (*self.store.config.policy.rules, deny)))
        with self.assertRaises(PermissionError):
            self.authorize()
        self.assertEqual(self.events()[-1]["decision_code"], "policy.explicit_deny")
        self.coordinator._kernel.policy = PolicyEngine(self.store.config.policy)
        fresh_descriptor = replace(descriptor, required_auth_freshness=timedelta(seconds=30))
        self.coordinator._kernel.registry = DescriptorRegistry((fresh_descriptor,))
        with self.assertRaises(PermissionError):
            self.authorize(now=NOW + timedelta(seconds=31))
        self.assertEqual(self.events()[-1]["decision_code"], "authentication.freshness_required")

    def test_context_flags_profile_and_deadline_cannot_override_durable_checks(self):
        for context in (replace(self.context, startup_profile=StartupProfile.OWNER),
                        replace(self.context, principal_active=False),
                        replace(self.context, membership_active=False),
                        replace(self.context, session_expires_at=NOW),
                        replace(self.context, session_version=2),
                        replace(self.context, membership_session_version=2)):
            with self.assertRaises(PermissionError):
                self.authorize(context=context)
        self.assertTrue(all(row["principal_id"] is None for row in self.events()))

    def test_new_path_purges_expired_audit_during_long_running_operation(self):
        self.authorize()
        row = self.events()[0]
        self.assertEqual(row["purge_after"], (NOW + timedelta(days=30)).isoformat())
        with self.store._connect() as connection:
            connection.execute("UPDATE audit_events SET purge_after=? WHERE id=?", (NOW.isoformat(), row["id"]))
        self.authorize(now=NOW + timedelta(seconds=1))
        self.assertEqual(len(self.events()), 1)
        self.assertNotEqual(self.events()[0]["id"], row["id"])

    def test_administer_uses_explicit_instance_rule_not_role_inference(self):
        self.authorize(self.instances[0], tool="fixture_discover")
        with self.assertRaises(PermissionError):
            self.authorize(self.instances[0], tool="fixture_discover", context=self.other)

    def test_wrong_resource_type_household_collection_owner_and_name_deny(self):
        for resource in (replace(self.resources[0], resource_type="home_assistant.instance"),
                         replace(self.resources[0], household_id=uuid4()),
                         replace(self.resources[0], collection_id="unapproved-instance"),
                         replace(self.resources[0], resource_id="unapproved-private-target"),
                         replace(self.resources[0], sharing_scope=SharingScope.PRIVATE)):
            with self.subTest(resource_type=resource.resource_type), self.assertRaises(PermissionError):
                self.authorize(resource)
        for tool in ("unregistered-private-tool", None, []):
            with self.assertRaises(PermissionError):
                self.authorize(tool=tool)
        self.assertEqual(len(self.events()), 8)
        self.assertTrue(all(row["resource_id"] is None and row["redacted_metadata_json"] == "{}"
                            for row in self.events()))
        self.assertNotIn("unapproved-private-target", str([tuple(row) for row in self.events()]))
        self.assertNotIn("unregistered-private-tool", str([tuple(row) for row in self.events()]))

    def test_current_actual_resources_only_even_when_snapshot_rule_exists(self):
        for resource in (replace(self.resources[0], resource_id="collection:placeholder"),
                         replace(self.resources[0], resource_id="new:light.turn_on:" + "a" * 64),
                         replace(self.resources[0], target_kind=ResourceTargetKind.PLANNED_CREATE),
                         {"resource_id": self.resources[0].resource_id}):
            with self.assertRaises(PermissionError):
                self.authorize(resource)
        with self.assertRaises(PermissionError):
            self.authorize(replace(self.resources[0], resource_type="fixture.project"), tool="fixture_snapshot")
        self.assertTrue(all(row["event_type"] == "resource.denied" for row in self.events()))

    def test_foreign_or_forged_context_does_not_borrow_session_or_audit_identity(self):
        for context in (None, {"principal_id": str(self.context.principal_id)},
                        replace(self.context, session_id=uuid4(), trace_id="untrusted-private-trace"),
                        replace(self.context, principal_id=self.other.principal_id),
                        replace(self.context, membership_id=self.other.membership_id),
                        replace(self.context, household_id=uuid4()),
                        replace(self.context, role=MembershipRole.TEEN_MEMBER),
                        replace(self.context, policy_version=2)):
            with self.assertRaises(PermissionError):
                self.coordinator.authorize_resource(context, "fixture_state", self.resources[0], now=NOW)
        self.assertTrue(all(row["principal_id"] is None and row["session_id"] is None for row in self.events()))
        self.assertNotIn("untrusted-private-trace", str([tuple(row) for row in self.events()]))
        with self.assertRaises(PermissionError):
            self.authorize(context=self.other)
        self.assertEqual(self.events()[-1]["principal_id"], str(self.other.principal_id))

    def test_durable_revocation_policy_role_and_status_changes_deny_and_commit_audit(self):
        cases = (
            ("UPDATE sessions SET revoked_at=? WHERE id=?", (NOW.isoformat(), str(self.context.session_id))),
            ("UPDATE sessions SET absolute_expires_at=? WHERE id=?", (NOW.isoformat(), str(self.context.session_id))),
            ("UPDATE sessions SET idle_expires_at=? WHERE id=?", (NOW.isoformat(), str(self.context.session_id))),
            ("UPDATE memberships SET session_version=session_version+1 WHERE id=?", (str(self.context.membership_id),)),
            ("UPDATE memberships SET role='teen_member' WHERE id=?", (str(self.context.membership_id),)),
            ("UPDATE memberships SET status='disabled' WHERE id=?", (str(self.context.membership_id),)),
            ("UPDATE principals SET status='disabled' WHERE id=?", (str(self.context.principal_id),)),
            ("UPDATE households SET policy_version=policy_version+1 WHERE id=?", (str(self.context.household_id),)),
            ("UPDATE households SET status='disabled' WHERE id=?", (str(self.context.household_id),)),
        )
        for sql, parameters in cases:
            with self.subTest(change=sql), self.store._connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                connection.execute(sql, parameters)
                connection.commit()
                with self.assertRaises(PermissionError):
                    self.authorize()
                self.assertEqual(self.events()[-1]["event_type"], "resource.denied")
                # Restore only this synthetic fixture for the next independent case.
                if "sessions" in sql:
                    connection.execute("UPDATE sessions SET revoked_at=NULL,absolute_expires_at=?,idle_expires_at=? WHERE id=?",
                        ((NOW + timedelta(days=30)).isoformat(), (NOW + timedelta(days=7)).isoformat(), str(self.context.session_id)))
                elif "memberships" in sql:
                    connection.execute("UPDATE memberships SET session_version=1,role=?,status='active' WHERE id=?",
                                       (self.context.role.value, str(self.context.membership_id)))
                elif "principals" in sql:
                    connection.execute("UPDATE principals SET status='active' WHERE id=?", (str(self.context.principal_id),))
                else:
                    connection.execute("UPDATE households SET policy_version=1,status='active' WHERE id=?", (str(self.context.household_id),))

    def test_audit_failure_blocks_allow_and_deny_without_partial_rows(self):
        with self.store._connect() as connection:
            connection.execute("CREATE TRIGGER reject_resource_audit BEFORE INSERT ON audit_events "
                "WHEN NEW.event_type IN ('resource.authorized','resource.denied') "
                "BEGIN SELECT RAISE(ABORT,'synthetic audit unavailable'); END")
        for tool in ("fixture_state", "fixture_off"):
            returned = []
            with self.assertRaises(sqlite3.DatabaseError):
                returned.append(self.authorize(tool=tool))
            self.assertEqual(returned, [])
        self.assertEqual(self.events(), [])

    def test_auth_and_audit_share_write_transaction_before_result(self):
        original = self.store.validate_context
        blocked = []
        def validate(context, *, now):
            with closing(sqlite3.connect(self.store.path, timeout=0, isolation_level=None)) as writer:
                with self.assertRaises(sqlite3.OperationalError):
                    writer.execute("UPDATE sessions SET revoked_at=? WHERE id=?", (NOW.isoformat(), str(context.session_id)))
                blocked.append(True)
            return original(context, now=now)
        with patch.object(self.store, "validate_context", side_effect=validate):
            self.authorize()
        self.assertEqual(blocked, [True])
        self.assertEqual(len(self.events()), 1)
        with self.store._connect() as writer:
            writer.execute("UPDATE sessions SET revoked_at=? WHERE id=?", (NOW.isoformat(), str(self.context.session_id)))
        with self.assertRaises(PermissionError):
            self.authorize()
        self.assertEqual([row["event_type"] for row in self.events()], ["resource.authorized", "resource.denied"])


if __name__ == "__main__":
    unittest.main()

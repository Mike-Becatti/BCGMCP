"""Bounded VIEW decisions with real ephemeral canonical identity/audit only."""
from contextlib import closing
from dataclasses import replace
from datetime import timedelta
import sqlite3
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

from home_mcp_server.security import (
    DescriptorRegistry, PolicyEngine, PolicyRule, PolicySnapshot, ResourceTargetKind,
    RuleEffect, SharingScope,
)
from home_mcp_server.security.prepared_store import PreparedMutationService
from .helpers import NOW
from . import test_resource_authorization as resource_fixtures


class ResourceAuthorizationBatchTests(unittest.TestCase):
    def setUp(self):
        fixture = resource_fixtures.ResourceAuthorizationTests()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.store, self.context, self.other = fixture.store, fixture.context, fixture.other
        self.resources, self.coordinator = fixture.resources, fixture.coordinator

    def authorize(self, resources=None, *, context=None, tool="fixture_state", now=NOW):
        return self.coordinator.authorize_resources(self.context if context is None else context, tool,
            self.resources if resources is None else resources, now=now)

    def events(self):
        with self.store._connect() as connection:
            return connection.execute("SELECT * FROM audit_events WHERE event_type LIKE 'resource.batch_%' "
                                      "ORDER BY rowid").fetchall()

    def assert_global_denied(self, resources, **kwargs):
        returned = []
        with self.assertRaisesRegex(PermissionError, "^authorization.resource_batch_denied$"):
            returned.append(self.authorize(resources, **kwargs))
        self.assertEqual(returned, [])
        self.assertEqual(self.events()[-1]["event_type"], "resource.batch_denied")

    def test_mixed_private_policy_denial_and_allow_preserve_order_and_real_calls(self):
        denied = replace(self.resources[1], sharing_scope=SharingScope.PRIVATE,
                         owner_principal_id=self.other.principal_id)
        allowed = self.resources[0]
        with patch.object(PreparedMutationService, "_key", side_effect=AssertionError("No secret/crypto")):
            results = self.authorize((denied, allowed))
        self.assertIs(type(results), tuple)
        self.assertFalse(results[0].decision.allowed)
        self.assertIsNone(results[0].authorized_call)
        self.assertTrue(results[1].decision.allowed)
        call = results[1].authorized_call
        self.assertIs(call.resource, allowed)
        self.assertIs(call.context, self.context)
        self.assertIs(call.descriptor, self.coordinator._kernel.registry.require("fixture_state"))
        self.assertEqual(dict(call.arguments), {})
        self.assertEqual([row["event_type"] for row in self.events()],
                         ["resource.batch_item_denied", "resource.batch_authorized"])
        self.assertIsNone(self.events()[0]["resource_id"])
        self.assertEqual(self.events()[1]["resource_id"], allowed.resource_id)

    def test_ordinary_ungranted_collection_and_explicit_deny_are_item_results(self):
        descriptor = self.coordinator._kernel.registry.require("fixture_state")
        deny = PolicyRule(uuid4(), RuleEffect.DENY, descriptor.action, descriptor.operation,
            descriptor.resource_type, principal_id=self.context.principal_id,
            resource_id=self.resources[0].resource_id, collection_id=self.resources[0].collection_id)
        self.coordinator._kernel.policy = PolicyEngine(PolicySnapshot.create(1, (*self.store.config.policy.rules, deny)))
        ungranted = replace(self.resources[1], collection_id="ungranted-but-well-formed")
        results = self.authorize((self.resources[0], ungranted, self.resources[1]))
        self.assertEqual([item.decision.allowed for item in results], [False, False, True])
        self.assertEqual(results[0].decision.reason_code, "policy.explicit_deny")
        self.assertTrue(all(item.authorized_call is None for item in results[:2]))

    def test_empty_batch_requires_current_context_descriptor_and_committed_audit(self):
        self.assertEqual(self.authorize(()), ())
        self.assertEqual(self.authorize((), context=self.other), ())
        self.assertEqual(len(self.events()), 2)
        self.assertTrue(all(row["event_type"] == "resource.batch_empty" and row["resource_id"] is None
                            for row in self.events()))
        self.assertEqual(self.events()[-1]["principal_id"], str(self.other.principal_id))
        self.assert_global_denied((), tool="unregistered-private-tool")
        self.assertIsNone(self.events()[-1]["tool_name"])

    def test_empty_and_nonempty_revocation_expiry_policy_and_membership_faults_are_global(self):
        mutations = (
            ("UPDATE sessions SET revoked_at=? WHERE id=?", (NOW.isoformat(), str(self.context.session_id))),
            ("UPDATE sessions SET absolute_expires_at=? WHERE id=?", (NOW.isoformat(), str(self.context.session_id))),
            ("UPDATE sessions SET idle_expires_at=? WHERE id=?", (NOW.isoformat(), str(self.context.session_id))),
            ("UPDATE memberships SET session_version=2 WHERE id=?", (str(self.context.membership_id),)),
            ("UPDATE memberships SET status='disabled' WHERE id=?", (str(self.context.membership_id),)),
            ("UPDATE memberships SET role='teen_member' WHERE id=?", (str(self.context.membership_id),)),
            ("UPDATE households SET policy_version=2 WHERE id=?", (str(self.context.household_id),)),
            ("UPDATE households SET status='disabled' WHERE id=?", (str(self.context.household_id),)),
        )
        for sql, values in mutations:
            with self.subTest(change=sql), self.store._connect() as connection:
                connection.execute(sql, values)
                for resources in ((), self.resources):
                    self.assert_global_denied(resources)
                    self.assertIsNone(self.events()[-1]["principal_id"])
                connection.execute("UPDATE sessions SET revoked_at=NULL,absolute_expires_at=?,idle_expires_at=? WHERE id=?",
                    ((NOW + timedelta(days=30)).isoformat(), (NOW + timedelta(days=7)).isoformat(), str(self.context.session_id)))
                connection.execute("UPDATE memberships SET session_version=1,status='active',role=? WHERE id=?",
                    (self.context.role.value, str(self.context.membership_id)))
                connection.execute("UPDATE households SET policy_version=1,status='active' WHERE id=?",
                                   (str(self.context.household_id),))

    def test_missing_forged_and_cross_context_never_return_item_denials(self):
        contexts = (None, {}, replace(self.context, session_id=uuid4()),
                    replace(self.context, principal_id=self.other.principal_id),
                    replace(self.context, household_id=uuid4()), replace(self.context, session_expires_at=NOW))
        for context in contexts:
            with self.assertRaises(PermissionError):
                self.coordinator.authorize_resources(context, "fixture_state", (), now=NOW)
        self.assertTrue(all(row["principal_id"] is None for row in self.events()))

    def test_global_descriptor_action_snapshot_profile_and_freshness_checks_include_empty(self):
        for tool in ("fixture_on", "fixture_discover", "fixture_snapshot", "unknown", None, []):
            self.assert_global_denied((), tool=tool)
        descriptor = self.coordinator._kernel.registry.require("fixture_state")
        for changed in (replace(descriptor, requires_prepared_mutation=True),
                        replace(descriptor, action="view"),
                        replace(descriptor, tool_name="ynab_fixture", connector_audience="ynab"),
                        replace(descriptor, required_auth_freshness=timedelta(seconds=1))):
            self.coordinator._kernel.registry = DescriptorRegistry((changed,))
            self.assert_global_denied((), tool=changed.tool_name, now=NOW + timedelta(seconds=2))

    def test_structural_failure_anywhere_prevents_all_kernel_item_decisions(self):
        original = self.resources[0]
        invalid = (replace(original, household_id=uuid4()), replace(original, resource_type="calendar.event"),
            replace(original, resource_id="new:fixture:target"), replace(original, resource_id="collection:placeholder"),
            replace(original, target_kind=ResourceTargetKind.PLANNED_CREATE),
            replace(original, resource_id=" padded-id "), replace(original, owner_principal_id="not-a-uuid"),
            replace(original, collection_id=" padded-collection "), replace(original, resource_id="e\u0301"),
            {"private": "raw-entity-body"}, None)
        with patch.object(self.coordinator._kernel, "batch_authorize", side_effect=AssertionError("No partial evaluation")):
            for item in invalid:
                self.assert_global_denied((original, item))
        self.assertNotIn("raw-entity-body", str([tuple(row) for row in self.events()]))
        self.assertTrue(all(row["resource_id"] is None for row in self.events()))

    def test_duplicates_include_different_ownership_claims_of_same_target(self):
        original = self.resources[0]
        for resources in ((original, original), (original, replace(original, owner_principal_id=self.other.principal_id))):
            self.assert_global_denied(resources)

    def test_exact_tuple_and_256_limit_without_consuming_generators(self):
        consumed = []
        def values():
            consumed.append(True)
            yield self.resources[0]
        for resources in ([], list(self.resources), values(), {}, "private-batch"):
            self.assert_global_denied(resources)
        self.assertEqual(consumed, [])
        maximum = tuple(replace(self.resources[0], resource_id=str(UUID(int=index))) for index in range(1, 257))
        self.assertEqual(len(self.authorize(maximum)), 256)
        self.assert_global_denied(maximum + (replace(self.resources[0], resource_id=str(UUID(int=257))),))

    def test_early_late_and_empty_audit_failure_rollback_every_result(self):
        denied = replace(self.resources[1], sharing_scope=SharingScope.PRIVATE,
                         owner_principal_id=self.other.principal_id)
        for late, resources in ((False, self.resources), (True, (self.resources[0], denied)), (False, ())):
            with self.subTest(late=late, empty=not resources), self.store._connect() as connection:
                connection.execute("DELETE FROM audit_events WHERE event_type LIKE 'resource.batch_%'")
                condition = "AND (SELECT count(*) FROM audit_events WHERE event_type LIKE 'resource.batch_%')>=1" if late else ""
                connection.execute("CREATE TRIGGER reject_batch BEFORE INSERT ON audit_events "
                    "WHEN NEW.event_type LIKE 'resource.batch_%' " + condition +
                    " BEGIN SELECT RAISE(ABORT,'synthetic audit unavailable'); END")
                returned = []
                with self.assertRaises(sqlite3.DatabaseError):
                    returned.append(self.authorize(resources))
                self.assertEqual(returned, [])
                self.assertEqual(self.events(), [])
                connection.execute("DROP TRIGGER reject_batch")

    def test_competing_writer_blocked_until_whole_batch_audit_commits(self):
        original = self.coordinator._kernel.batch_authorize
        def evaluate(*args, **kwargs):
            with closing(sqlite3.connect(self.store.path, timeout=0, isolation_level=None)) as writer:
                with self.assertRaises(sqlite3.OperationalError):
                    writer.execute("UPDATE sessions SET revoked_at=? WHERE id=?", (NOW.isoformat(), str(self.context.session_id)))
            return original(*args, **kwargs)
        with patch.object(self.coordinator._kernel, "batch_authorize", side_effect=evaluate):
            self.assertEqual(len(self.authorize()), 2)
        self.assertEqual(len(self.events()), 2)
        with self.store._connect() as writer:
            writer.execute("UPDATE sessions SET revoked_at=? WHERE id=?", (NOW.isoformat(), str(self.context.session_id)))
        self.assert_global_denied(())

    def test_registry_policy_or_kernel_contract_drift_is_global_not_item_denial(self):
        kernel = self.coordinator._kernel
        original = kernel.batch_authorize
        registry, policy = kernel.registry, kernel.policy
        def swap_policy(*args, **kwargs):
            result = original(*args, **kwargs)
            kernel.policy = PolicyEngine(PolicySnapshot.create(2, policy.snapshot.rules))
            return result
        def swap_registry(*args, **kwargs):
            result = original(*args, **kwargs)
            kernel.registry = DescriptorRegistry(registry.list())
            return result
        for evaluate in (swap_policy, swap_registry, lambda *args, **kwargs: ()):
            kernel.registry, kernel.policy = registry, policy
            with patch.object(kernel, "batch_authorize", side_effect=evaluate):
                self.assert_global_denied(self.resources)
        self.assertTrue(all(row["event_type"] == "resource.batch_denied" for row in self.events()))

    def test_committed_audits_are_redacted_and_retained_30_days(self):
        self.authorize()
        for row in self.events():
            self.assertEqual(row["redacted_metadata_json"], "{}")
            self.assertEqual(row["exact_operation"], "entity.read_state")
            self.assertEqual(row["risk_class"], "synthetic")
            self.assertEqual(row["purge_after"], (NOW + timedelta(days=30)).isoformat())
        with self.store._connect() as connection:
            connection.execute("UPDATE audit_events SET purge_after=? WHERE event_type LIKE 'resource.batch_%'", (NOW.isoformat(),))
        self.authorize((), now=NOW + timedelta(seconds=1))
        self.assertEqual(len(self.events()), 1)
        self.assertEqual(self.events()[0]["event_type"], "resource.batch_empty")


if __name__ == "__main__":
    unittest.main()

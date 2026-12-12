from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
from pathlib import Path
import sqlite3
import tempfile
import unittest
from uuid import uuid4

from home_mcp_server.security import MutationState, SharingScope
from home_mcp_server.security.proposals import ProposalError
from . import test_prepared_mutations as prepared_tests

NOW = prepared_tests.NOW


class BeforeEffectTests(unittest.TestCase):
    def _executing(self, root: Path, *, lifetime=timedelta(minutes=5)):
        store, context, _, plan, coordinator = prepared_tests.PreparedMutationTests.scenario(self, root)
        preview = coordinator.create_prepared(context, plan, now=NOW, lifetime=lifetime)
        confirmation = coordinator.confirm_prepared(context, preview.id, preview.binding_sha256, now=NOW)
        lease = coordinator.claim_prepared(context, confirmation.evidence, plan, now=NOW)
        coordinator.mark_executing(lease, now=NOW, current_prepared=plan)
        return store, context, plan, coordinator, lease, preview

    def test_revocation_during_final_get_blocks_post_and_records_no_effect(self):
        for change in ("session_revoked", "membership_version", "role", "policy"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                store, context, plan, coordinator, lease, preview = self._executing(Path(directory))
                writes = []
                # Synthetic final Domain GET completion: state changed while
                # upstream reads were in flight, after mark_executing committed.
                with store._connect() as database:
                    if change == "session_revoked":
                        database.execute("UPDATE sessions SET revoked_at=? WHERE id=?", (NOW.isoformat(), str(context.session_id)))
                    elif change == "membership_version":
                        database.execute("UPDATE memberships SET session_version=session_version+1 WHERE id=?", (str(context.membership_id),))
                    elif change == "role":
                        database.execute("UPDATE memberships SET role='adult_member' WHERE id=?", (str(context.membership_id),))
                    else:
                        database.execute("UPDATE households SET policy_version=policy_version+1 WHERE id=?", (str(context.household_id),))
                with self.assertRaises(PermissionError):
                    coordinator.validate_before_effect(context, lease, plan, now=NOW)
                    writes.append("provider POST")
                coordinator.mark_failed_before_effect(lease, now=NOW)
                self.assertEqual(writes, [])
                with store._connect() as database:
                    self.assertEqual(database.execute("SELECT state FROM mutation_proposals WHERE id=?", (preview.id,)).fetchone()[0], "failed_before_effect")

    def test_fresh_gate_preserves_executing_state_and_post_effect_truth(self):
        with tempfile.TemporaryDirectory() as directory:
            store, context, plan, coordinator, lease, preview = self._executing(Path(directory))
            with store._connect() as database:
                version = database.execute("SELECT record_version FROM mutation_proposals WHERE id=?", (preview.id,)).fetchone()[0]
            self.assertIsNone(coordinator.validate_before_effect(context, lease, replace(plan, resolved_at=NOW + timedelta(seconds=1)), now=NOW + timedelta(seconds=1)))
            with store._connect() as database:
                self.assertEqual(tuple(database.execute("SELECT state,record_version FROM mutation_proposals WHERE id=?", (preview.id,)).fetchone()), ("executing", version))
                self.assertEqual(database.execute("SELECT COUNT(*) FROM audit_events WHERE event_type='proposal.before_effect_allowed'").fetchone()[0], 1)
            writes = ["provider POST already sent"]
            with store._connect() as database:
                database.execute("UPDATE sessions SET revoked_at=? WHERE id=?", (NOW.isoformat(), str(context.session_id)))
            self.assertEqual(coordinator.record_prepared_outcome(lease, MutationState.SUCCEEDED, now=NOW), "succeeded")
            self.assertEqual(len(writes), 1)
            with self.assertRaises((PermissionError, ProposalError)):
                coordinator.validate_before_effect(context, lease, plan, now=NOW)

    def test_final_plan_drift_and_stale_facts_block_every_post(self):
        for change in ("owner", "collection", "sharing", "affected", "payload", "intent", "facts", "revision", "stale"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                store, context, plan, coordinator, lease, preview = self._executing(Path(directory))
                resource = plan.primary.resource
                changed = {
                    "owner": lambda: replace(plan, primary=replace(plan.primary, resource=replace(resource, owner_principal_id=uuid4()))),
                    "collection": lambda: replace(plan, primary=replace(plan.primary, resource=replace(resource, collection_id="foreign"))),
                    "sharing": lambda: replace(plan, primary=replace(plan.primary, resource=replace(resource, sharing_scope=SharingScope.HOUSEHOLD))),
                    "affected": lambda: replace(plan, affected=(replace(plan.primary, resource=replace(resource, owner_principal_id=uuid4())),)),
                    "payload": lambda: replace(plan, effective_payload={"content": "substitution"}),
                    "intent": lambda: replace(plan, intent_arguments={"task_id": "substitution"}),
                    "facts": lambda: replace(plan, primary=replace(plan.primary, facts_sha256="a" * 64)),
                    "revision": lambda: replace(plan, revision_digest="b" * 64),
                    "stale": lambda: replace(plan, resolved_at=NOW - timedelta(seconds=31)),
                }[change]()
                writes = []
                with self.assertRaises((PermissionError, ProposalError)):
                    coordinator.validate_before_effect(context, lease, changed, now=NOW)
                    writes.append("provider POST")
                coordinator.mark_failed_before_effect(lease, now=NOW)
                self.assertEqual(writes, [])
                with store._connect() as database:
                    self.assertEqual(database.execute("SELECT state FROM mutation_proposals WHERE id=?", (preview.id,)).fetchone()[0], "failed_before_effect")

    def test_exact_deadline_commits_known_no_effect_and_purges_payload(self):
        with tempfile.TemporaryDirectory() as directory:
            store, context, plan, coordinator, lease, preview = self._executing(Path(directory), lifetime=timedelta(seconds=10))
            deadline = NOW + timedelta(seconds=10)
            writes = []
            with self.assertRaisesRegex(ProposalError, "proposal.expired"):
                coordinator.validate_before_effect(context, lease, replace(plan, resolved_at=deadline), now=deadline)
                writes.append("provider POST")
            coordinator.mark_failed_before_effect(lease, now=deadline)
            self.assertEqual(writes, [])
            with store._connect() as database:
                self.assertEqual(database.execute("SELECT state FROM mutation_proposals WHERE id=?", (preview.id,)).fetchone()[0], "failed_before_effect")
                self.assertIsNone(database.execute("SELECT ciphertext FROM prepared_mutation_plans WHERE proposal_id=?", (preview.id,)).fetchone()[0])

    def test_forged_lease_wrong_context_and_nonexecuting_state_are_not_new_claims(self):
        for change in ("token", "context", "claimed", "succeeded"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as directory:
                store, context, plan, coordinator, lease, preview = self._executing(Path(directory))
                wrong_lease = replace(lease, execution_token="0" * 64) if change == "token" else lease
                wrong_context = replace(context, session_id=uuid4()) if change == "context" else context
                if change in {"claimed", "succeeded"}:
                    with store._connect() as database:
                        database.execute("UPDATE mutation_proposals SET state=? WHERE id=?", (change, preview.id))
                with self.assertRaises((PermissionError, ProposalError)):
                    coordinator.validate_before_effect(wrong_context, wrong_lease, plan, now=NOW)

    def test_final_gate_audit_failure_blocks_post(self):
        with tempfile.TemporaryDirectory() as directory:
            store, context, plan, coordinator, lease, preview = self._executing(Path(directory))
            with store._connect() as database:
                database.execute("CREATE TRIGGER fail_effect_audit BEFORE INSERT ON audit_events "
                                 "WHEN NEW.event_type='proposal.before_effect_allowed' "
                                 "BEGIN SELECT RAISE(ABORT,'synthetic audit failure'); END")
            writes = []
            with self.assertRaises(sqlite3.DatabaseError):
                coordinator.validate_before_effect(context, lease, plan, now=NOW)
                writes.append("provider POST")
            coordinator.mark_failed_before_effect(lease, now=NOW)
            self.assertEqual(writes, [])
            with store._connect() as database:
                self.assertEqual(database.execute("SELECT state FROM mutation_proposals WHERE id=?", (preview.id,)).fetchone()[0], "failed_before_effect")

    def test_final_gate_reauthorizes_affected_resource_not_just_primary(self):
        from home_mcp_server.security import PolicyEngine, PolicyRule, PolicySnapshot, RuleEffect
        with tempfile.TemporaryDirectory() as directory:
            store, context, descriptor, plan, coordinator = prepared_tests.PreparedMutationTests.scenario(self, Path(directory))
            related = replace(plan.primary, resource=replace(plan.primary.resource, resource_id="related-task"))
            plan = replace(plan, affected=(related,))
            preview = coordinator.create_prepared(context, plan, now=NOW)
            confirmation = coordinator.confirm_prepared(context, preview.id, preview.binding_sha256, now=NOW)
            lease = coordinator.claim_prepared(context, confirmation.evidence, plan, now=NOW)
            coordinator.mark_executing(lease, now=NOW, current_prepared=plan)
            deny_related = PolicyRule(uuid4(), RuleEffect.DENY, descriptor.action, descriptor.operation,
                                      descriptor.resource_type, principal_id=context.principal_id,
                                      resource_id="related-task", collection_id="locked")
            coordinator._kernel.policy = PolicyEngine(PolicySnapshot.create(1, (*store.config.policy.rules, deny_related)))
            self.assertTrue(coordinator._kernel.policy.authorize(context, descriptor, plan.primary.resource, NOW).allowed)
            with self.assertRaisesRegex(ProposalError, "authorization_denied"):
                coordinator.validate_before_effect(context, lease, plan, now=NOW)
            coordinator.mark_failed_before_effect(lease, now=NOW)


if __name__ == "__main__": unittest.main()

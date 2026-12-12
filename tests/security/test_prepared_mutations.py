from __future__ import annotations

from contextlib import closing
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

from home_mcp_server.security import (
    Action, CanonicalPreparedMutation, ConnectorResourceDirectory, ConnectorDirectoryRegistry,
    CreatedResourceReceipt, DescriptorRegistry, MutationState, OwnershipScope,
    PolicySnapshot, ResourceTargetKind, SharingScope, TargetFacts,
    canonical_task_digest, make_planned_create_target, validate_target_resource_id,
)
from home_mcp_server.security.factories import SqliteProposalCoordinator
from home_mcp_server.security.proposals import ProposalError, arguments_digest
from home_mcp_server.security.factory_config import load_factory_config

from .test_bootstrap import _write_policy
from .test_durable_security import make_config, make_store

NOW = datetime.now(timezone.utc)


class PreparedMutationTests(unittest.TestCase):
    def scenario(self, root: Path, *, action=Action.UPDATE):
        base = make_config()
        descriptor = replace(base.descriptors.list()[0], action=action, requires_prepared_mutation=True)
        rule = replace(base.policy.rules[0], action=action, role=None, principal_id=base.members[0].principal_id,
                       resource_id=None, collection_id="locked", ownership_scope=OwnershipScope.SELF)
        config = replace(base, descriptors=DescriptorRegistry((descriptor,)), policy=PolicySnapshot.create(1, (rule,)))
        store = make_store(root / "security.sqlite3", config)
        context = store.context_for_login(config.members[0].login, now=NOW)
        resource = replace(descriptor.target_resolver(context, {}), owner_principal_id=context.principal_id, collection_id="locked")
        intent = {"task_id": "task-1", "title": "SYNTHETIC_INTENT_TEXT"}
        payload = {"provider_task": "task-1", "content": "SYNTHETIC_PROVIDER_TEXT", "labels": ["own-label"]}
        digest = canonical_task_digest({"schema_version": 1, "purpose": "target_facts", "owner": str(context.principal_id)})
        if action is Action.CREATE:
            resource = make_planned_create_target(
                context, descriptor, intent_arguments=intent, effective_payload=payload,
                owner_principal_id=context.principal_id, sharing_scope=SharingScope.PRIVATE,
                collection_id="locked", destination_facts_sha256=digest, initial_facts_sha256=digest,
            )
        plan = CanonicalPreparedMutation(descriptor.tool_name, descriptor.operation, intent, payload,
                                          TargetFacts(resource, "revision-1", digest), (),
                                          {"schema_version": 1, "summary": "SYNTHETIC_PREVIEW_TEXT", "changes": {}}, digest, NOW)
        return store, context, descriptor, plan, SqliteProposalCoordinator(store)

    def confirmed(self, coordinator, context, plan):
        preview = coordinator.create_prepared(context, plan, now=NOW)
        confirmation = coordinator.confirm_prepared(context, preview.id, preview.binding_sha256, now=NOW)
        return preview, confirmation

    def test_roundtrip_encrypted_intent_effective_preview_status_and_redacted_audit(self):
        with tempfile.TemporaryDirectory() as directory:
            store, context, descriptor, plan, coordinator = self.scenario(Path(directory))
            preview, confirmation = self.confirmed(coordinator, context, plan)
            self.assertEqual(preview.arguments_sha256, arguments_digest(plan.intent_arguments))
            self.assertNotEqual(preview.arguments_sha256, arguments_digest(plan.effective_payload))
            loaded = SqliteProposalCoordinator(make_store(store.path, store.config)).load_prepared_for_dispatch(
                context, confirmation.evidence, descriptor.tool_name, dict(plan.intent_arguments), now=NOW
            )
            self.assertEqual(loaded.effective_payload, plan.effective_payload)
            self.assertEqual(coordinator.get_preview(context, preview.id, now=NOW).to_json()["preview"]["schema_version"], 1)
            lease = coordinator.claim_prepared(context, confirmation.evidence, replace(plan, resolved_at=NOW + timedelta(seconds=1)), now=NOW + timedelta(seconds=1))
            with self.assertRaisesRegex(ProposalError, "fresh_execution"):
                coordinator.mark_executing(lease, now=NOW)
            coordinator.mark_executing(lease, now=NOW, current_prepared=plan)
            coordinator.record_prepared_outcome(lease, MutationState.SUCCEEDED, now=NOW)
            self.assertEqual(coordinator.get_status(context, preview.id, now=NOW).state, "succeeded")
            data = store.path.read_bytes()
            for value in (b"SYNTHETIC_INTENT_TEXT", b"SYNTHETIC_PROVIDER_TEXT", b"SYNTHETIC_PREVIEW_TEXT"):
                self.assertNotIn(value, data)
            with closing(sqlite3.connect(store.path)) as database:
                audit = str(database.execute("SELECT * FROM audit_events").fetchall())
            self.assertNotIn("SYNTHETIC_PROVIDER_TEXT", audit)
            self.assertNotIn(confirmation.evidence, audit)
            self.assertNotIn("SYNTHETIC_PROVIDER_TEXT", repr(plan))
            self.assertNotIn(confirmation.evidence, repr(confirmation))

    def test_preflight_is_short_lived_read_resolution_only_not_confirmation(self):
        with tempfile.TemporaryDirectory() as directory:
            _, context, descriptor, plan, coordinator = self.scenario(Path(directory))
            preflight = coordinator.authorize_preflight(context, descriptor.tool_name, plan.intent_arguments, now=NOW)
            self.assertEqual(preflight.collection_ids, ("locked",))
            coordinator.validate_preflight(context, preflight.token, descriptor.tool_name, plan.intent_arguments, now=NOW)
            for args, now in (({"task_id": "another"}, NOW), (plan.intent_arguments, NOW + timedelta(seconds=30))):
                with self.assertRaises(ProposalError):
                    coordinator.validate_preflight(context, preflight.token, descriptor.tool_name, args, now=now)
            with self.assertRaises(ValueError):
                coordinator.load_prepared_for_dispatch(context, preflight.token, descriptor.tool_name, plan.intent_arguments, now=NOW)
            self.assertFalse(hasattr(preflight, "authorized_call"))

    def test_preflight_audit_is_durable_on_allow_deny_and_failure_prevents_token(self):
        from home_mcp_server.security import PolicyEngine
        with tempfile.TemporaryDirectory() as directory:
            store, context, descriptor, plan, coordinator = self.scenario(Path(directory))
            coordinator.authorize_preflight(context, descriptor.tool_name, plan.intent_arguments, now=NOW)
            coordinator._kernel.policy = PolicyEngine(PolicySnapshot.create(1, ()))
            with self.assertRaisesRegex(ProposalError, "preflight_denied"):
                coordinator.authorize_preflight(context, descriptor.tool_name, plan.intent_arguments, now=NOW)
            with store._connect() as database:
                events = [row[0] for row in database.execute("SELECT event_type FROM audit_events ORDER BY rowid")]
                self.assertEqual(events, ["tool.preflight_allowed", "tool.preflight_denied"])
                database.execute("CREATE TRIGGER fail_preflight_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'synthetic audit failure'); END")
            coordinator = SqliteProposalCoordinator(store)
            with self.assertRaises(sqlite3.DatabaseError):
                coordinator.authorize_preflight(context, descriptor.tool_name, plan.intent_arguments, now=NOW)

    def test_preflight_rejects_multiple_collections_and_trello_without_exact_directory(self):
        from home_mcp_server.security import PolicyEngine
        with tempfile.TemporaryDirectory() as directory:
            store, context, descriptor, plan, coordinator = self.scenario(Path(directory))
            rules = store.config.policy.rules
            coordinator._kernel.policy = PolicyEngine(PolicySnapshot.create(1, (*rules, replace(rules[0], rule_id=uuid4(), collection_id="other"))))
            with self.assertRaisesRegex(ProposalError, "preflight_denied"):
                coordinator.authorize_preflight(context, descriptor.tool_name, plan.intent_arguments, now=NOW)
            coordinator = SqliteProposalCoordinator(store)
            coordinator._kernel.registry = DescriptorRegistry((replace(descriptor, connector_audience="trello"),))
            with self.assertRaisesRegex(ProposalError, "preflight_denied"):
                coordinator.authorize_preflight(context, descriptor.tool_name, plan.intent_arguments, now=NOW)

    def test_lazy_crypto_missing_dependency_rolls_back_plan_without_affecting_preflight(self):
        import builtins
        with tempfile.TemporaryDirectory() as directory:
            store, context, descriptor, plan, coordinator = self.scenario(Path(directory))
            original = builtins.__import__
            def without_crypto(name, *args, **kwargs):
                if name == "cryptography" or name.startswith("cryptography."):
                    raise ImportError("synthetic unavailable crypto")
                return original(name, *args, **kwargs)
            with patch("builtins.__import__", side_effect=without_crypto):
                coordinator.authorize_preflight(context, descriptor.tool_name, plan.intent_arguments, now=NOW)
                with self.assertRaisesRegex(ProposalError, "crypto_unavailable"):
                    coordinator.create_prepared(context, plan, now=NOW)
            with store._connect() as database:
                self.assertEqual(database.execute("SELECT COUNT(*) FROM mutation_proposals").fetchone()[0], 0)

    def test_restore_revokes_context_terminalizes_plan_and_removes_ciphertext(self):
        from home_mcp_server.security import SqliteEmailDeliveryStore, sanitize_restored_security_state
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store, context, _, plan, coordinator = self.scenario(root)
            preview, confirmation = self.confirmed(coordinator, context, plan)
            lease = coordinator.claim_prepared(context, confirmation.evidence, plan, now=NOW)
            coordinator.mark_executing(lease, now=NOW, current_prepared=plan)
            delivery = SqliteEmailDeliveryStore(root / "delivery.sqlite3", b"synthetic-delivery-key-material-00000000000")
            sanitize_restored_security_state(store.path, delivery.path, reason="synthetic restore", now=NOW)
            with store._connect() as database:
                self.assertEqual(database.execute("SELECT state FROM mutation_proposals WHERE id=?", (preview.id,)).fetchone()[0], "ambiguous_after_dispatch")
                self.assertIsNone(database.execute("SELECT ciphertext FROM prepared_mutation_plans WHERE proposal_id=?", (preview.id,)).fetchone()[0])
            with self.assertRaises(PermissionError):
                coordinator.get_status(context, preview.id, now=NOW)

    def test_cross_user_session_forged_context_and_revocation_deny_every_read_action(self):
        with tempfile.TemporaryDirectory() as directory:
            store, context, _, plan, coordinator = self.scenario(Path(directory))
            preview, confirmation = self.confirmed(coordinator, context, plan)
            for invalid in (replace(context, principal_id=uuid4()), replace(context, session_id=uuid4()),
                            replace(context, role=store.config.members[0].role.__class__.ADULT_MEMBER)):
                with self.assertRaises((PermissionError, ProposalError)):
                    coordinator.get_preview(invalid, preview.id, now=NOW)
            with store._connect() as database:
                database.execute("UPDATE sessions SET revoked_at=? WHERE id=?", (NOW.isoformat(), str(context.session_id)))
            for action in (
                lambda: coordinator.get_preview(context, preview.id, now=NOW),
                lambda: coordinator.get_status(context, preview.id, now=NOW),
                lambda: coordinator.confirm_prepared(context, preview.id, preview.binding_sha256, now=NOW),
                lambda: coordinator.cancel_prepared(context, preview.id, now=NOW),
                lambda: coordinator.load_prepared_for_dispatch(context, confirmation.evidence, plan.tool_name, plan.intent_arguments, now=NOW),
                lambda: coordinator.claim_prepared(context, confirmation.evidence, plan, now=NOW),
            ):
                with self.assertRaises(PermissionError):
                    action()

    def test_payload_ownership_sharing_revision_and_ancestor_substitution_deny(self):
        with tempfile.TemporaryDirectory() as directory:
            store, context, descriptor, plan, coordinator = self.scenario(Path(directory))
            preview, confirmation = self.confirmed(coordinator, context, plan)
            with self.assertRaises(ProposalError):
                coordinator.confirm_prepared(context, preview.id, "0" * 64, now=NOW)
            for changed in (
                replace(plan, intent_arguments={"task_id": "other"}),
                replace(plan, effective_payload={"content": "substitute"}),
                replace(plan, confirmation_summary={"schema_version": 1, "summary": "substitute", "changes": {}}),
                replace(plan, revision_digest="1" * 64),
                replace(plan, primary=replace(plan.primary, revision="revision-2")),
                replace(plan, primary=replace(plan.primary, resource=replace(plan.primary.resource, owner_principal_id=uuid4()))),
                replace(plan, primary=replace(plan.primary, resource=replace(plan.primary.resource, sharing_scope=SharingScope.HOUSEHOLD))),
                replace(plan, affected=(replace(plan.primary, resource=replace(plan.primary.resource, resource_type="board")),)),
            ):
                with self.assertRaises((ValueError, ProposalError)):
                    coordinator.claim_prepared(context, confirmation.evidence, changed, now=NOW)
            with self.assertRaises(ProposalError):
                coordinator.load_prepared_for_dispatch(context, confirmation.evidence, descriptor.tool_name, plan.effective_payload, now=NOW)
            with store._connect() as database:
                denied = database.execute("SELECT redacted_metadata_json FROM audit_events WHERE event_type='proposal.denied'").fetchall()
                self.assertGreaterEqual(len(denied), 9)
                self.assertTrue(all(row[0] == "{}" for row in denied))

    def test_atomic_claim_across_independent_store_connections_and_duplicate_confirmation(self):
        with tempfile.TemporaryDirectory() as directory:
            store, context, _, plan, first = self.scenario(Path(directory))
            preview, confirmation = self.confirmed(first, context, plan)
            with self.assertRaises(ProposalError):
                first.confirm_prepared(context, preview.id, preview.binding_sha256, now=NOW)
            second = SqliteProposalCoordinator(make_store(store.path, store.config))
            barrier = threading.Barrier(2)
            results = []
            def claim(coordinator):
                barrier.wait()
                try:
                    coordinator.claim_prepared(context, confirmation.evidence, plan, now=NOW)
                    results.append("claimed")
                except ProposalError:
                    results.append("denied")
            workers = [threading.Thread(target=claim, args=(coordinator,)) for coordinator in (first, second)]
            for worker in workers: worker.start()
            for worker in workers: worker.join(timeout=10)
            self.assertEqual(sorted(results), ["claimed", "denied"])

    def test_aead_tampering_row_swapping_and_wrong_key_deny(self):
        with tempfile.TemporaryDirectory() as directory:
            store, context, _, plan, coordinator = self.scenario(Path(directory))
            first = coordinator.create_prepared(context, plan, now=NOW)
            second = coordinator.create_prepared(context, plan, now=NOW)
            with store._connect() as database:
                other = database.execute("SELECT nonce,ciphertext FROM prepared_mutation_plans WHERE proposal_id=?", (second.id,)).fetchone()
                database.execute("UPDATE prepared_mutation_plans SET nonce=?,ciphertext=? WHERE proposal_id=?", (*other, first.id))
            with self.assertRaisesRegex(ProposalError, "integrity_invalid"):
                coordinator.get_preview(context, first.id, now=NOW)
            store._key = b"wrong-key-material" * 3
            with self.assertRaisesRegex(ProposalError, "integrity_invalid"):
                coordinator.get_preview(context, second.id, now=NOW)

    def test_planned_create_namespace_is_recomputed_and_verified_receipts_required(self):
        with tempfile.TemporaryDirectory() as directory:
            _, context, descriptor, plan, coordinator = self.scenario(Path(directory), action=Action.CREATE)
            self.assertEqual(plan.primary.resource.target_kind, ResourceTargetKind.PLANNED_CREATE)
            for action in (Action.VIEW, Action.UPDATE, Action.COMPLETE, Action.DELETE):
                with self.assertRaises(ValueError):
                    validate_target_resource_id(replace(descriptor, action=action), plan.primary.resource)
            with self.assertRaises(ValueError):
                validate_target_resource_id(descriptor, replace(plan.primary.resource, target_kind=ResourceTargetKind.EXISTING))
            with self.assertRaisesRegex(ProposalError, "planned_target_invalid"):
                coordinator.create_prepared(context, replace(plan, effective_payload={"content": "changed"}), now=NOW)
            preview, confirmation = self.confirmed(coordinator, context, plan)
            lease = coordinator.claim_prepared(context, confirmation.evidence, plan, now=NOW)
            coordinator.mark_executing(lease, now=NOW, current_prepared=plan)
            receipt = CreatedResourceReceipt(descriptor.resource_type, "actual-provider-id", "locked", None,
                                             context.principal_id, SharingScope.PRIVATE, "1" * 64)
            coordinator.record_prepared_outcome(lease, MutationState.SUCCEEDED, now=NOW, created_resources=(receipt,))
            status = coordinator.get_status(context, preview.id, now=NOW)
            self.assertEqual(status.created_resources[0].resource_id, "actual-provider-id")
            self.assertFalse(status.retry_allowed)
            self.assertEqual(set(status.to_json()["created_resources"][0]), {"resource_type", "resource_id", "parent_resource_id"})

    def test_legacy_static_confirmation_and_claim_cannot_bypass_prepared_binding(self):
        with tempfile.TemporaryDirectory() as directory:
            store, context, descriptor, plan, coordinator = self.scenario(Path(directory))
            preview = coordinator.create_prepared(context, plan, now=NOW)
            with self.assertRaisesRegex(ProposalError, "prepared_required"):
                store.confirm_proposal(UUID(preview.id), context, now=NOW)
            with self.assertRaisesRegex(ProposalError, "prepared_required"):
                store.create_proposal(context, descriptor, plan.primary.resource, plan.intent_arguments,
                                      expires_at=NOW + timedelta(minutes=1), now=NOW)
            confirmation = coordinator.confirm_prepared(context, preview.id, preview.binding_sha256, now=NOW)
            call = coordinator.authorize_prepared(context, plan, now=NOW).calls[0]
            with self.assertRaisesRegex(ProposalError, "prepared_required"):
                coordinator.claim(confirmation.evidence, call, now=NOW)
            lease = coordinator.claim_prepared(context, confirmation.evidence, plan, now=NOW)
            with self.assertRaises(ProposalError):
                store.mark_executing(lease.proposal_id, now=NOW)
            with self.assertRaisesRegex(ProposalError, "prepared_outcome_required"):
                coordinator.record_result(lease, {"isError": False}, now=NOW)

    def test_missing_or_wrong_create_receipts_terminalize_ambiguous_without_retry(self):
        for receipt_kind in ("missing", "wrong_scope"):
            with self.subTest(receipt=receipt_kind), tempfile.TemporaryDirectory() as directory:
                _, context, _, plan, coordinator = self.scenario(Path(directory), action=Action.CREATE)
                preview, confirmation = self.confirmed(coordinator, context, plan)
                lease = coordinator.claim_prepared(context, confirmation.evidence, plan, now=NOW)
                coordinator.mark_executing(lease, now=NOW, current_prepared=plan)
                receipts = () if receipt_kind == "missing" else (CreatedResourceReceipt(
                    plan.primary.resource.resource_type, "actual-id", "wrong-board", None,
                    context.principal_id, SharingScope.PRIVATE, "1" * 64),)
                self.assertEqual(coordinator.record_prepared_outcome(
                    lease, MutationState.SUCCEEDED, now=NOW, created_resources=receipts
                ), "ambiguous_after_dispatch")
                status = coordinator.get_status(context, preview.id, now=NOW)
                self.assertEqual(status.created_resources, ())
                self.assertFalse(status.retry_allowed)

    def test_expiry_status_and_ciphertext_retention(self):
        with tempfile.TemporaryDirectory() as directory:
            store, context, _, plan, coordinator = self.scenario(Path(directory))
            preview = coordinator.create_prepared(context, plan, now=NOW, lifetime=timedelta(seconds=10))
            status = coordinator.get_status(context, preview.id, now=NOW + timedelta(seconds=10))
            self.assertEqual(status.state, "expired")
            with store._connect() as database:
                self.assertIsNone(database.execute("SELECT ciphertext FROM prepared_mutation_plans WHERE proposal_id=?", (preview.id,)).fetchone()[0])

    def test_requested_expiry_ignores_backlog_and_commits_denials_at_boundary(self):
        from home_mcp_server.security.prepared_store import PreparedMutationService
        for elapsed in (timedelta(seconds=10), timedelta(seconds=11)):
            with self.subTest(elapsed=elapsed), tempfile.TemporaryDirectory() as directory:
                store, context, _, plan, coordinator = self.scenario(Path(directory))
                previews = [coordinator.create_prepared(
                    context, plan, now=NOW, lifetime=timedelta(seconds=10)
                ) for _ in range(202)]
                # Each requested row is strictly beyond the first 100 by ID.
                targets = sorted(previews, key=lambda preview: preview.id)[-6:]
                operations = ("preview", "confirm", "load", "claim", "cancel", "status")
                evidence = {
                    name: coordinator.confirm_prepared(context, target.id, target.binding_sha256, now=NOW).evidence
                    for name, target in zip(operations, targets) if name in {"load", "claim"}
                }
                expired_now = NOW + elapsed
                with patch.object(PreparedMutationService, "_decrypt", side_effect=AssertionError("Expired payload must never be decrypted")):
                    for name, target in zip(operations, targets):
                        with self.subTest(operation=name):
                            def invoke():
                                if name == "preview":
                                    return coordinator.get_preview(context, target.id, now=expired_now)
                                if name == "confirm":
                                    return coordinator.confirm_prepared(context, target.id, target.binding_sha256, now=expired_now)
                                if name == "load":
                                    return coordinator.load_prepared_for_dispatch(context, evidence[name], plan.tool_name, plan.intent_arguments, now=expired_now)
                                if name == "claim":
                                    return coordinator.claim_prepared(context, evidence[name], replace(plan, resolved_at=expired_now), now=expired_now)
                                if name == "cancel":
                                    return coordinator.cancel_prepared(context, target.id, now=expired_now)
                                return coordinator.get_status(context, target.id, now=expired_now)
                            if name == "status":
                                self.assertEqual(invoke().state, "expired")
                            else:
                                with self.assertRaisesRegex(ProposalError, "proposal.expired"):
                                    invoke()
                            # Inspect from a separate connection after the denial:
                            # a rolled-back sweep must not restore the target row.
                            with store._connect() as database:
                                state = database.execute("SELECT state FROM mutation_proposals WHERE id=?", (target.id,)).fetchone()[0]
                                payloads = database.execute(
                                    "SELECT ciphertext,receipt_nonce,receipt_ciphertext FROM prepared_mutation_plans WHERE proposal_id=?", (target.id,)
                                ).fetchone()
                                self.assertEqual(state, "expired")
                                self.assertEqual(tuple(payloads), (None, None, None))
                                self.assertEqual(database.execute(
                                    "SELECT COUNT(*) FROM audit_events WHERE proposal_id=? AND event_type='proposal.prepared_deadline'", (target.id,)
                                ).fetchone()[0], 1)
                with store._connect() as database:
                    # No unbounded sweep was introduced to make the test pass.
                    self.assertGreater(database.execute(
                        "SELECT COUNT(*) FROM mutation_proposals WHERE state IN ('proposed','confirmed')"
                    ).fetchone()[0], 0)

    def test_preview_expires_exactly_and_cleanup_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            store, context, _, plan, coordinator = self.scenario(Path(directory))
            preview = coordinator.create_prepared(context, plan, now=NOW, lifetime=timedelta(seconds=10))
            before = NOW + timedelta(seconds=10, microseconds=-1)
            self.assertEqual(coordinator.get_preview(context, preview.id, now=before).preview, plan.confirmation_summary)
            for _ in range(2):
                with self.assertRaisesRegex(ProposalError, "proposal.expired"):
                    coordinator.get_preview(context, preview.id, now=NOW + timedelta(seconds=10))
            with store._connect() as database:
                row = database.execute("SELECT state,record_version FROM mutation_proposals WHERE id=?", (preview.id,)).fetchone()
                self.assertEqual(tuple(row), ("expired", 2))
                self.assertEqual(database.execute(
                    "SELECT COUNT(*) FROM audit_events WHERE proposal_id=? AND event_type='proposal.prepared_deadline'", (preview.id,)
                ).fetchone()[0], 1)

    def test_expired_claimed_execution_denies_and_commits_failed_before_effect(self):
        with tempfile.TemporaryDirectory() as directory:
            store, context, _, plan, coordinator = self.scenario(Path(directory))
            preview = coordinator.create_prepared(context, plan, now=NOW, lifetime=timedelta(seconds=10))
            confirmation = coordinator.confirm_prepared(context, preview.id, preview.binding_sha256, now=NOW)
            lease = coordinator.claim_prepared(context, confirmation.evidence, plan, now=NOW)
            deadline = NOW + timedelta(seconds=10)
            with self.assertRaisesRegex(ProposalError, "proposal.expired"):
                coordinator.mark_executing(lease, now=deadline, current_prepared=replace(plan, resolved_at=deadline))
            with store._connect() as database:
                self.assertEqual(database.execute("SELECT state FROM mutation_proposals WHERE id=?", (preview.id,)).fetchone()[0], "failed_before_effect")
                self.assertIsNone(database.execute("SELECT ciphertext FROM prepared_mutation_plans WHERE proposal_id=?", (preview.id,)).fetchone()[0])

    def test_status_failure_cannot_rollback_committed_deadline_cleanup(self):
        with tempfile.TemporaryDirectory() as directory:
            store, context, _, plan, coordinator = self.scenario(Path(directory))
            preview = coordinator.create_prepared(context, plan, now=NOW, lifetime=timedelta(seconds=10))
            with store._connect() as database:
                database.execute("CREATE TRIGGER fail_status_audit BEFORE INSERT ON audit_events "
                                 "WHEN NEW.event_type='proposal.status_read' "
                                 "BEGIN SELECT RAISE(ABORT,'synthetic status audit failure'); END")
            with self.assertRaises(sqlite3.DatabaseError):
                coordinator.get_status(context, preview.id, now=NOW + timedelta(seconds=10))
            with store._connect() as database:
                self.assertEqual(database.execute("SELECT state FROM mutation_proposals WHERE id=?", (preview.id,)).fetchone()[0], "expired")
                self.assertIsNone(database.execute("SELECT ciphertext FROM prepared_mutation_plans WHERE proposal_id=?", (preview.id,)).fetchone()[0])

    def test_effect_outcome_can_be_recorded_after_revocation_but_no_dispatch(self):
        with tempfile.TemporaryDirectory() as directory:
            store, context, _, plan, coordinator = self.scenario(Path(directory))
            _, confirmation = self.confirmed(coordinator, context, plan)
            lease = coordinator.claim_prepared(context, confirmation.evidence, plan, now=NOW)
            coordinator.mark_executing(lease, now=NOW, current_prepared=plan)
            with store._connect() as database:
                database.execute("UPDATE sessions SET revoked_at=? WHERE id=?", (NOW.isoformat(), str(context.session_id)))
            coordinator.record_prepared_outcome(lease, MutationState.AMBIGUOUS_AFTER_DISPATCH, now=NOW)
            with self.assertRaises((PermissionError, ProposalError)):
                coordinator.mark_executing(lease, now=NOW, current_prepared=plan)


class ConnectorDirectoryTests(unittest.TestCase):
    def test_directory_is_immutable_board_scoped_and_json_parser_is_strict(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.json"
            _write_policy(path, policy_version=1)
            payload = json.loads(path.read_text())
            record = {"connector_audience": "trello", "collection_id": "locked", "people": [
                {"kind": "member", "external_id": "member-a", "principal_id": payload["members"][0]["principal_id"]},
                {"kind": "assignment_label", "external_id": "person-b", "principal_id": None}],
                "visibility": [{"external_id": "shared", "scope": "household"}], "categories": []}
            payload["connector_directories"] = [record]
            path.write_text(json.dumps(payload))
            config = load_factory_config(path)
            selected = config.connector_directories.for_collection("trello", "locked")
            self.assertIsNone(config.connector_directories.for_collection("trello", "other"))
            self.assertEqual(selected.visibility_by_label_id["shared"], SharingScope.HOUSEHOLD)
            with self.assertRaises(TypeError): selected.person_by_member_id["other"] = uuid4()
            for bad in (
                [record, record],
                [{**record, "visibility": [{"external_id": "person-b", "scope": "household"}]}],
                [{**record, "people": [{"kind": "member", "external_id": "member-a", "principal_id": str(uuid4())}]}],
            ):
                payload["connector_directories"] = bad
                path.write_text(json.dumps(payload))
                with self.assertRaises(ValueError): load_factory_config(path)

    def test_metadata_snapshots_require_policy_bump_and_preserve_history(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base = make_config()
            store = make_store(root / "security.sqlite3", base)
            directory_record = ConnectorResourceDirectory(
                "trello", "locked", {"member-a": base.members[0].principal_id},
                {"person-b": None}, {"shared": SharingScope.HOUSEHOLD}, {},
            )
            metadata = ConnectorDirectoryRegistry((directory_record,))
            with self.assertRaisesRegex(ValueError, "version increment"):
                make_store(store.path, replace(base, connector_directories=metadata))
            upgraded = replace(base, connector_directories=metadata, policy=PolicySnapshot.create(2, base.policy.rules))
            make_store(store.path, upgraded)
            make_store(store.path, upgraded)
            with store._connect() as database:
                self.assertEqual(database.execute("SELECT policy_version FROM policy_connector_directories").fetchall()[0][0], 2)
                self.assertEqual(database.execute("PRAGMA foreign_key_check").fetchall(), [])
            removed = replace(upgraded, connector_directories=ConnectorDirectoryRegistry(), policy=PolicySnapshot.create(3, base.policy.rules))
            make_store(store.path, removed)
            with store._connect() as database:
                self.assertEqual(database.execute("SELECT COUNT(*) FROM policy_connector_directories WHERE policy_version=2").fetchone()[0], 1)
                self.assertEqual(database.execute("SELECT COUNT(*) FROM policy_connector_directories WHERE policy_version=3").fetchone()[0], 0)

    def test_shared_with_assignee_self_and_shared_selectors_are_independent(self):
        from home_mcp_server.security import PolicyEngine, PolicyRule, RuleEffect
        from .helpers import make_context, make_descriptor
        context = make_context(authenticated_at=NOW, expires_at=NOW + timedelta(hours=1))
        descriptor = make_descriptor(action=Action.VIEW)
        resource = replace(descriptor.target_resolver(context, {}), owner_principal_id=context.principal_id,
                           sharing_scope=SharingScope.HOUSEHOLD, collection_id="locked")
        for scope in (OwnershipScope.SELF, OwnershipScope.SHARED, OwnershipScope.ASSIGNED):
            rule = PolicyRule(uuid4(), RuleEffect.ALLOW, Action.VIEW, descriptor.operation, descriptor.resource_type,
                              principal_id=context.principal_id, collection_id="locked", ownership_scope=scope)
            self.assertTrue(PolicyEngine(PolicySnapshot.create(1, (rule,))).authorize(context, descriptor, resource, NOW).allowed)


if __name__ == "__main__": unittest.main()

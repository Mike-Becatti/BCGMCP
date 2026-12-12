from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import timedelta
import unittest
from uuid import uuid4

from home_mcp_server.security import (
    Action,
    AuthorizationDecision,
    ConnectorEffect,
    DescriptorRegistry,
    InMemoryProposalStore,
    MutationState,
    PolicyEngine,
    PolicyRule,
    PolicySecurityKernel,
    PolicySnapshot,
    ProposalError,
    ProposalService,
    RuleEffect,
    arguments_digest,
    canonical_arguments,
)

from .helpers import NOW, make_context, make_descriptor, make_resource


class ProposalTests(unittest.TestCase):
    def setUp(self):
        self.context = make_context()
        self.resource = make_resource()
        self.descriptor = make_descriptor(
            tool_name="trello_move_card", action=Action.UPDATE, resource=self.resource
        )
        self.arguments = {"card_id": "card-1", "list_id": "list-2"}
        self.store = InMemoryProposalStore()

    def propose(self, lifetime=timedelta(minutes=5)):
        return self.store.propose(
            self.context,
            self.descriptor,
            self.resource,
            self.arguments,
            now=NOW,
            lifetime=lifetime,
        )

    def decision(self):
        return AuthorizationDecision(True, "policy.explicit_allow", self.context.policy_version)

    def claim(self, handle, **changes):
        return self.store.claim(
            handle,
            changes.get("context", self.context),
            changes.get("descriptor", self.descriptor),
            changes.get("resource", self.resource),
            changes.get("arguments", self.arguments),
            changes.get("decision", self.decision()),
            now=changes.get("now", NOW + timedelta(seconds=1)),
        )

    def test_canonical_digest_is_order_independent_and_unicode_normalized(self):
        first = {"b": 2, "a": "cafe\u0301"}
        second = {"a": "caf\u00e9", "b": 2}
        self.assertEqual(canonical_arguments(first), canonical_arguments(second))
        self.assertEqual(arguments_digest(first), arguments_digest(second))

    def test_proposal_claim_and_success_state_machine(self):
        handle = self.propose()
        claimed = self.claim(handle)
        self.assertEqual(claimed.state, MutationState.CLAIMED)
        executing = self.store.mark_executing(
            handle.proposal_id, now=NOW + timedelta(seconds=2)
        )
        self.assertEqual(executing.state, MutationState.EXECUTING)
        succeeded = self.store.mark_succeeded(
            handle.proposal_id, now=NOW + timedelta(seconds=3)
        )
        self.assertEqual(succeeded.state, MutationState.SUCCEEDED)

    def test_arguments_principal_session_descriptor_resource_and_policy_are_bound(self):
        cases = [
            ({"arguments": {**self.arguments, "list_id": "substituted"}}, "proposal.arguments_changed"),
            ({"context": replace(self.context, principal_id=uuid4())}, "proposal.principal_changed"),
            ({"context": replace(self.context, session_id=uuid4())}, "proposal.session_changed"),
            ({"descriptor": replace(self.descriptor, descriptor_version=2)}, "proposal.descriptor_changed"),
            ({"descriptor": replace(self.descriptor, operation="task.create")}, "proposal.descriptor_changed"),
            ({"resource": make_resource(resource_id="task-2")}, "proposal.resource_changed"),
            ({"context": replace(self.context, policy_version=2)}, "proposal.policy_changed"),
        ]
        for changes, expected in cases:
            with self.subTest(expected=expected):
                handle = self.propose()
                with self.assertRaises(ProposalError) as raised:
                    self.claim(handle, **changes)
                self.assertEqual(raised.exception.reason_code, expected)

    def test_nonce_and_expiry_are_enforced(self):
        handle = self.propose(lifetime=timedelta(seconds=2))
        bad = replace(handle, nonce="substituted")
        with self.assertRaises(ProposalError) as raised:
            self.claim(bad)
        self.assertEqual(raised.exception.reason_code, "proposal.nonce_invalid")

        with self.assertRaises(ProposalError) as raised:
            self.claim(handle, now=NOW + timedelta(seconds=2))
        self.assertEqual(raised.exception.reason_code, "proposal.expired")
        self.assertEqual(self.store.get(handle.proposal_id).state, MutationState.EXPIRED)

    def test_authorization_is_required_at_claim(self):
        handle = self.propose()
        denied = AuthorizationDecision(False, "policy.explicit_deny", 1)
        with self.assertRaises(ProposalError) as raised:
            self.claim(handle, decision=denied)
        self.assertEqual(raised.exception.reason_code, "proposal.authorization_denied")

    def test_concurrent_duplicate_confirmation_has_one_claim(self):
        handle = self.propose()

        def attempt():
            try:
                self.claim(handle)
                return "claimed"
            except ProposalError as error:
                return error.reason_code

        with ThreadPoolExecutor(max_workers=2) as executor:
            outcomes = list(executor.map(lambda _: attempt(), range(2)))
        self.assertEqual(outcomes.count("claimed"), 1)
        self.assertEqual(outcomes.count("proposal.not_claimable"), 1)

    def test_failed_before_effect_and_ambiguous_after_dispatch_are_distinct(self):
        failed_handle = self.propose()
        self.claim(failed_handle)
        failed = self.store.mark_failed_before_effect(
            failed_handle.proposal_id, now=NOW + timedelta(seconds=2)
        )
        self.assertEqual(failed.state, MutationState.FAILED_BEFORE_EFFECT)

        ambiguous_handle = self.propose()
        self.claim(ambiguous_handle)
        self.store.mark_executing(
            ambiguous_handle.proposal_id, now=NOW + timedelta(seconds=2)
        )
        ambiguous = self.store.mark_ambiguous_after_dispatch(
            ambiguous_handle.proposal_id, now=NOW + timedelta(seconds=3)
        )
        self.assertEqual(ambiguous.state, MutationState.AMBIGUOUS_AFTER_DISPATCH)
        with self.assertRaises(ProposalError) as raised:
            self.store.mark_executing(
                ambiguous_handle.proposal_id, now=NOW + timedelta(seconds=4)
            )
        self.assertEqual(raised.exception.reason_code, "proposal.invalid_transition")

    def test_upstream_is_error_defaults_to_ambiguous_after_dispatch(self):
        handle = self.propose()
        self.claim(handle)
        self.store.mark_executing(handle.proposal_id, now=NOW + timedelta(seconds=2))
        result = self.store.record_connector_result(
            handle.proposal_id,
            is_error=True,
            now=NOW + timedelta(seconds=3),
        )
        self.assertEqual(result.state, MutationState.AMBIGUOUS_AFTER_DISPATCH)

    def test_explicit_no_effect_can_be_recorded_after_dispatch(self):
        handle = self.propose()
        self.claim(handle)
        self.store.mark_executing(handle.proposal_id, now=NOW + timedelta(seconds=2))
        result = self.store.record_connector_result(
            handle.proposal_id,
            is_error=True,
            effect=ConnectorEffect.NO_EFFECT,
            now=NOW + timedelta(seconds=3),
        )
        self.assertEqual(result.state, MutationState.FAILED_BEFORE_EFFECT)

    def test_proposal_service_reauthorizes_at_creation_and_claim(self):
        allow = PolicyRule(
            uuid4(), RuleEffect.ALLOW, self.descriptor.action, self.descriptor.operation, "task",
            principal_id=self.context.principal_id,
        )
        allow_kernel = PolicySecurityKernel(
            DescriptorRegistry([self.descriptor]),
            PolicyEngine(PolicySnapshot.create(1, [allow])),
        )
        service = ProposalService(self.store, allow_kernel)
        handle = service.propose(
            self.context,
            self.descriptor.tool_name,
            self.arguments,
            now=NOW,
            lifetime=timedelta(minutes=5),
        )

        deny = PolicyRule(
            uuid4(), RuleEffect.DENY, self.descriptor.action, self.descriptor.operation, "task",
            principal_id=self.context.principal_id,
        )
        service.kernel = PolicySecurityKernel(
            DescriptorRegistry([self.descriptor]),
            PolicyEngine(PolicySnapshot.create(1, [deny])),
        )
        with self.assertRaises(ProposalError) as raised:
            service.claim(
                handle,
                self.context,
                self.descriptor.tool_name,
                self.arguments,
                now=NOW + timedelta(seconds=1),
            )
        self.assertEqual(raised.exception.reason_code, "proposal.authorization_denied")
        self.assertEqual(self.store.get(handle.proposal_id).state, MutationState.PROPOSED)


if __name__ == "__main__":
    unittest.main()

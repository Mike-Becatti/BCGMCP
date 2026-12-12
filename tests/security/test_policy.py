from __future__ import annotations

from datetime import timedelta
from uuid import uuid4
import unittest

from home_mcp_server.security import (
    Action,
    DescriptorRegistry,
    MembershipRole,
    PolicyEngine,
    PolicyRule,
    PolicySecurityKernel,
    PolicySnapshot,
    RuleEffect,
    StartupProfile,
)

from .helpers import HOUSEHOLD_ID, NOW, make_context, make_descriptor, make_resource


class PolicyEngineTests(unittest.TestCase):
    def kernel(self, descriptor, *rules, version=1):
        snapshot = PolicySnapshot.create(version, rules)
        return PolicySecurityKernel(DescriptorRegistry([descriptor]), PolicyEngine(snapshot))

    def test_default_deny(self):
        context = make_context()
        descriptor = make_descriptor()
        result = self.kernel(descriptor).authorize_tool(context, descriptor.tool_name, {}, NOW)
        self.assertFalse(result.decision.allowed)
        self.assertEqual(result.decision.reason_code, "policy.no_matching_allow")

    def test_role_allow_and_explicit_deny_precedence(self):
        context = make_context()
        descriptor = make_descriptor()
        allow = PolicyRule(
            uuid4(), RuleEffect.ALLOW, descriptor.action, descriptor.operation, "task", role=context.role
        )
        deny = PolicyRule(
            uuid4(), RuleEffect.DENY, descriptor.action, descriptor.operation, "task", principal_id=context.principal_id
        )
        result = self.kernel(descriptor, allow, deny).authorize_tool(
            context, descriptor.tool_name, {}, NOW
        )
        self.assertEqual(result.decision.reason_code, "policy.explicit_deny")

    def test_explicit_allow_applies_before_role_default(self):
        context = make_context()
        descriptor = make_descriptor()
        allow = PolicyRule(
            uuid4(), RuleEffect.ALLOW, descriptor.action, descriptor.operation, "task",
            principal_id=context.principal_id, resource_id="task-1",
        )
        result = self.kernel(descriptor, allow).authorize_tool(
            context, descriptor.tool_name, {}, NOW
        )
        self.assertTrue(result.decision.allowed)
        self.assertEqual(result.decision.reason_code, "policy.explicit_allow")
        self.assertIsNotNone(result.authorized_call)

    def test_family_ynab_is_non_overridable_even_for_super_admin(self):
        context = make_context(role=MembershipRole.SUPER_ADMIN)
        resource = make_resource(resource_type="finance", resource_id="budget-1")
        descriptor = make_descriptor(
            tool_name="ynab_list_plans",
            action=Action.VIEW,
            resource_type="finance",
            audience="ynab",
            resource=resource,
        )
        explicit_allow = PolicyRule(
            uuid4(), RuleEffect.ALLOW, Action.VIEW, descriptor.operation, "finance",
            principal_id=context.principal_id,
        )
        role_allow = PolicyRule(
            uuid4(), RuleEffect.ALLOW, Action.VIEW, descriptor.operation, "finance",
            role=MembershipRole.SUPER_ADMIN,
        )
        result = self.kernel(descriptor, explicit_allow, role_allow).authorize_tool(
            context, descriptor.tool_name, {}, NOW
        )
        self.assertFalse(result.decision.allowed)
        self.assertEqual(result.decision.reason_code, "profile.connector_disabled")

    def test_owner_profile_does_not_apply_family_ynab_hard_deny(self):
        context = make_context(profile=StartupProfile.OWNER)
        resource = make_resource(resource_type="finance", resource_id="budget-1")
        descriptor = make_descriptor(
            tool_name="ynab_list_plans",
            action=Action.VIEW,
            resource_type="finance",
            audience="ynab",
            resource=resource,
        )
        allow = PolicyRule(
            uuid4(), RuleEffect.ALLOW, Action.VIEW, descriptor.operation, "finance",
            principal_id=context.principal_id,
        )
        result = self.kernel(descriptor, allow).authorize_tool(
            context, descriptor.tool_name, {}, NOW
        )
        self.assertTrue(result.decision.allowed)

    def test_missing_context_denies_before_resolver(self):
        called = False

        def resolver(context, arguments):
            nonlocal called
            called = True
            raise AssertionError("resolver must not run")

        descriptor = make_descriptor(resolver=resolver)
        result = self.kernel(descriptor).authorize_tool(None, descriptor.tool_name, {}, NOW)
        self.assertEqual(result.decision.reason_code, "authentication.required")
        self.assertFalse(called)

    def test_unknown_descriptor_denies(self):
        descriptor = make_descriptor()
        result = self.kernel(descriptor).authorize_tool(
            make_context(), "trello_forged_cached_tool", {}, NOW
        )
        self.assertEqual(result.decision.reason_code, "tool.descriptor_missing")

    def test_advisory_read_only_and_is_write_cannot_change_action(self):
        context = make_context()
        descriptor = make_descriptor(
            tool_name="trello_move_card",
            action=Action.UPDATE,
            annotations={"readOnlyHint": True},
        )
        view_allow = PolicyRule(
            uuid4(), RuleEffect.ALLOW, Action.VIEW, "task.view", "task", role=context.role
        )
        result = self.kernel(descriptor, view_allow).authorize_tool(
            context,
            descriptor.tool_name,
            {"is_write": False, "card_id": "card-1"},
            NOW,
        )
        self.assertFalse(result.decision.allowed)
        self.assertEqual(result.decision.reason_code, "policy.no_matching_allow")

    def test_cross_household_denies_before_rule_allow(self):
        context = make_context()
        resource = make_resource(household_id=uuid4())
        descriptor = make_descriptor(resource=resource)
        allow = PolicyRule(
            uuid4(), RuleEffect.ALLOW, descriptor.action, descriptor.operation, "task", role=context.role
        )
        result = self.kernel(descriptor, allow).authorize_tool(
            context, descriptor.tool_name, {}, NOW
        )
        self.assertEqual(result.decision.reason_code, "resource.cross_household")

    def test_stale_session_and_policy_are_denied(self):
        descriptor = make_descriptor()
        allow = PolicyRule(
            uuid4(), RuleEffect.ALLOW, descriptor.action, descriptor.operation, "task",
            role=MembershipRole.ADULT_MEMBER,
        )
        kernel = self.kernel(descriptor, allow, version=2)
        stale_policy = make_context(policy_version=1)
        result = kernel.authorize_tool(stale_policy, descriptor.tool_name, {}, NOW)
        self.assertEqual(result.decision.reason_code, "policy.version_stale")

        snapshot = PolicySnapshot.create(1, [allow])
        kernel = PolicySecurityKernel(DescriptorRegistry([descriptor]), PolicyEngine(snapshot))
        revoked = make_context(session_version=1, membership_session_version=2)
        result = kernel.authorize_tool(revoked, descriptor.tool_name, {}, NOW)
        self.assertEqual(result.decision.reason_code, "session.revoked")

    def test_authentication_freshness_is_enforced(self):
        context = make_context(authenticated_at=NOW - timedelta(hours=1))
        descriptor = make_descriptor(freshness=timedelta(minutes=10))
        allow = PolicyRule(
            uuid4(), RuleEffect.ALLOW, descriptor.action, descriptor.operation, "task", role=context.role
        )
        result = self.kernel(descriptor, allow).authorize_tool(
            context, descriptor.tool_name, {}, NOW
        )
        self.assertEqual(result.decision.reason_code, "authentication.freshness_required")

    def test_duplicate_descriptor_names_and_ids_are_rejected(self):
        first = make_descriptor(descriptor_id="descriptor-1", tool_name="tool-1")
        registry = DescriptorRegistry([first])
        with self.assertRaisesRegex(ValueError, "tool name"):
            registry.register(make_descriptor(descriptor_id="descriptor-2", tool_name="tool-1"))
        with self.assertRaisesRegex(ValueError, "descriptor ID"):
            registry.register(make_descriptor(descriptor_id="descriptor-1", tool_name="tool-2"))

    def test_exact_operation_prevents_cross_operation_control(self):
        context = make_context()
        resource = make_resource(resource_type="device", resource_id="light.kitchen")
        turn_off = make_descriptor(
            tool_name="ha_light_turn_off",
            action=Action.CONTROL,
            operation="light.turn_off",
            resource_type="device",
            audience="home_assistant",
            resource=resource,
            risk_class="physical_control",
        )
        turn_on_rule = PolicyRule(
            uuid4(), RuleEffect.ALLOW, Action.CONTROL, "light.turn_on", "device",
            role=context.role,
        )
        result = self.kernel(turn_off, turn_on_rule).authorize_tool(
            context, turn_off.tool_name, {}, NOW
        )
        self.assertFalse(result.decision.allowed)
        self.assertEqual(result.decision.operation, "light.turn_off")
        self.assertEqual(result.decision.risk_class, "physical_control")

    def test_batch_authorization_filters_resources_without_policy_table_access(self):
        context = make_context()
        first = make_resource(resource_type="device", resource_id="light.kitchen")
        second = make_resource(resource_type="device", resource_id="light.bedroom")
        descriptor = make_descriptor(
            tool_name="ha_read_state",
            action=Action.VIEW,
            operation="entity.read_state",
            resource_type="device",
            audience="home_assistant",
            resource=first,
        )
        allow_first = PolicyRule(
            uuid4(), RuleEffect.ALLOW, Action.VIEW, "entity.read_state", "device",
            principal_id=context.principal_id, resource_id=first.resource_id,
        )
        kernel = self.kernel(descriptor, allow_first)
        decisions = kernel.batch_authorize(context, descriptor.tool_name, (first, second), NOW)
        self.assertEqual([decision.allowed for decision in decisions], [True, False])
        self.assertEqual(
            kernel.list_authorized_resources(context, descriptor.tool_name, (first, second), NOW),
            (first,),
        )


if __name__ == "__main__":
    unittest.main()

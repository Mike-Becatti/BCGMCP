from dataclasses import replace
from datetime import datetime, timedelta, timezone
import io
import inspect
import unittest
from unittest.mock import patch
from uuid import UUID

from home_mcp_server.integrations.home_assistant.client import HttpsReadTransport, ReadClient, Settings, _NoRedirect
from home_mcp_server.integrations.home_assistant.models import (
    AreaFact, BindingManifest, BindingState, DeviceFact, DiscoverySnapshot,
    EntityBinding, EntityIdentity, HAError, ServiceFact,
)
from home_mcp_server.integrations.home_assistant.provider import Provider
from home_mcp_server.security.contracts import SecretValue
from home_mcp_server.security.models import (
    Action, AuthorizationDecision, AuthorizedToolCall, MembershipRole,
    PrincipalType, RequestContext, StartupProfile, ToolSecurityDescriptor,
)
from home_mcp_server.security.proposals import ConnectorEffect


NOW = datetime(2026, 12, 12, 12, tzinfo=timezone.utc)
HOUSE, INSTANCE, TARGET = (UUID(int=i) for i in (1, 2, 3))


def context():
    return RequestContext(StartupProfile.FAMILY, UUID(int=4), PrincipalType.HUMAN,
        HOUSE, UUID(int=5), MembershipRole.ADULT_MEMBER, UUID(int=6), "synthetic", None,
        NOW, NOW + timedelta(hours=1), 1, 1, "synthetic-trace", 1)


class FakeTransport:
    def __init__(self):
        self.calls = []
        self.state = "off"
        self.response_id = "light.fixture"
        self.fail = False

    def get(self, path):
        self.calls.append(path)
        if self.fail:
            raise HAError("synthetic.failure")
        state = {"entity_id": self.response_id, "state": self.state,
                 "last_updated": NOW.isoformat(), "attributes": {"private": "never-project"}}
        if path == "/api/states":
            return [state]
        if path == "/api/services":
            return [{"domain": "light", "services": {"turn_on": {}, "turn_off": {}}}]
        return state


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.transport = FakeTransport()
        self.identity = EntityIdentity("registry-fixture", "light.fixture", "synthetic", "unique-fixture", "device-fixture")
        self.binding = EntityBinding(TARGET, HOUSE, INSTANCE, self.identity, BindingState.APPROVED,
                                    ("entity.read_state", "light.turn_on", "light.turn_off"))
        self.snapshot = DiscoverySnapshot(INSTANCE, (self.identity,), (DeviceFact("device-fixture", "area-fixture"),),
            (AreaFact("area-fixture"),), (ServiceFact("light", "turn_on"), ServiceFact("light", "turn_off")))
        self.auth_calls = []
        self.registry_calls = 0
        self.deny = False
        self.provider = Provider(ReadClient(self.transport), BindingManifest((self.binding,)),
                                 self.authorize, self.registry, enabled=True)

    def authorize(self, ctx, action, operation, resource):
        self.auth_calls.append((action, operation, resource))
        if self.deny:
            raise PermissionError("synthetic.denied")
        descriptor = ToolSecurityDescriptor("synthetic:" + operation, 1, "ha_fixture_" + operation,
            action, operation, resource.resource_type, "home_assistant", lambda *_: resource,
            requires_prepared_mutation=action is Action.CONTROL)
        return AuthorizedToolCall(ctx, descriptor, resource, {}, AuthorizationDecision(True, "synthetic.allow", 1))

    def registry(self):
        self.registry_calls += 1
        return self.snapshot

    def test_read_projects_only_approved_state(self):
        result = self.provider.state(context(), TARGET)
        self.assertEqual(set(result), {"id", "state", "last_updated"})
        self.assertNotIn("never-project", str(result))
        self.assertEqual(self.auth_calls[0][:2], (Action.VIEW, "entity.read_state"))
        self.assertEqual(self.transport.calls, ["/api/states/light.fixture"])

    def test_disabled_denies_before_callbacks(self):
        self.provider.enabled = False
        with self.assertRaisesRegex(HAError, "ha.disabled"):
            self.provider.state(context(), TARGET)
        self.assertEqual((self.auth_calls, self.registry_calls, self.transport.calls), ([], 0, []))

    def test_pending_unknown_cross_household_and_missing_scope_are_hidden(self):
        for binding in (replace(self.binding, status=BindingState.PENDING),
                        replace(self.binding, status=BindingState.QUARANTINED),
                        replace(self.binding, household_id=UUID(int=99)),
                        replace(self.binding, operations=())):
            self.provider.manifest = BindingManifest((binding,))
            with self.assertRaisesRegex(HAError, "ha.target_unavailable"):
                self.provider.state(context(), TARGET)
        with self.assertRaises(HAError):
            self.provider.state(context(), UUID(int=100))
        self.assertEqual(self.transport.calls, [])

    def test_canonical_denial_precedes_registry_and_transport(self):
        self.deny = True
        with self.assertRaises(PermissionError):
            self.provider.state(context(), TARGET)
        self.assertEqual(self.registry_calls, 0)
        self.assertEqual(self.transport.calls, [])

    def test_forged_callback_result_is_rejected(self):
        self.provider.authorize = lambda *_: True
        with self.assertRaisesRegex(HAError, "ha.authorization_binding_invalid"):
            self.provider.state(context(), TARGET)
        self.assertEqual(self.transport.calls, [])

    def test_identity_rename_replacement_and_wrong_instance_require_reapproval(self):
        for snapshot in (replace(self.snapshot, entities=(replace(self.identity, entity_id="light.renamed"),)),
                         replace(self.snapshot, entities=(replace(self.identity, unique_id="replacement"),)),
                         replace(self.snapshot, instance_id=UUID(int=99))):
            self.snapshot = snapshot
            with self.assertRaisesRegex(HAError, "ha.identity_changed"):
                self.provider.state(context(), TARGET)
        self.assertEqual(self.transport.calls, [])

    def test_discovery_requires_administer_and_does_not_approve(self):
        result = self.provider.discover(context(), INSTANCE)
        self.assertEqual(self.auth_calls[0][:2], (Action.ADMINISTER, "inventory.discover"))
        self.assertEqual(result[0], self.snapshot)
        self.assertEqual(self.provider.manifest.bindings, (self.binding,))
        self.deny = True
        count = len(self.transport.calls)
        with self.assertRaises(PermissionError):
            self.provider.discover(context(), INSTANCE)
        self.assertEqual(len(self.transport.calls), count)

    def test_response_identity_mismatch_is_redacted(self):
        self.transport.response_id = "light.secret_other"
        with self.assertRaisesRegex(HAError, "^ha.invalid_state_response$"):
            self.provider.state(context(), TARGET)

    def test_manifest_rejects_duplicates_and_high_risk_operations(self):
        with self.assertRaises(HAError):
            BindingManifest((self.binding, self.binding))
        for operation in ("light.toggle", "lock.unlock", "homeassistant.turn_on", "scene.turn_on"):
            with self.assertRaises(HAError):
                replace(self.binding, operations=(operation,))
        with self.assertRaises(HAError):
            replace(self.binding, identity=replace(self.identity, platform="group"))
        with self.assertRaises(HAError):
            replace(self.snapshot, entities=(self.identity, replace(self.identity, registry_id="other", entity_id="light.other")))

    def test_power_plan_uses_canonical_shape_and_exact_one_target(self):
        plan = self.provider.plan_power(context(), TARGET, "on", now=NOW)
        self.assertEqual(plan.operation, "light.turn_on")
        self.assertEqual(plan.affected, ())
        self.assertEqual(plan.primary.resource, self.binding.resource())
        self.assertEqual(set(plan.effective_payload), {"domain", "entity_id", "desired"})
        self.assertEqual(plan.confirmation_summary["schema_version"], 1)
        with self.assertRaises(TypeError):
            plan.effective_payload["entity_id"] = "light.other"
        self.assertEqual([c[:2] for c in self.auth_calls],
                         [(Action.VIEW, "entity.read_state"), (Action.CONTROL, "light.turn_on")])

    def test_view_denial_blocks_control_plan_before_any_provider_acquisition(self):
        original = self.provider.authorize
        def control_only(ctx, action, operation, resource):
            if action is Action.VIEW:
                raise PermissionError("synthetic.view_denied")
            return original(ctx, action, operation, resource)
        self.provider.authorize = control_only
        with self.assertRaisesRegex(PermissionError, "synthetic.view_denied"):
            self.provider.plan_power(context(), TARGET, "on", now=NOW)
        self.assertEqual(self.registry_calls, 0)
        self.assertEqual(self.transport.calls, [])
        self.assertEqual(self.auth_calls, [])

    def test_nonboolean_enabled_flags_block_all_operation_boundaries(self):
        plan = self.provider.plan_power(context(), TARGET, "on", now=NOW)
        for flag in ("false", "true", 1, None, False):
            for operation in (
                lambda: self.provider.state(context(), TARGET),
                lambda: self.provider.discover(context(), INSTANCE),
                lambda: self.provider.plan_power(context(), TARGET, "on", now=NOW),
                lambda: self.provider.execute_power(context(), plan, None, None, now=NOW, controls_enabled=True),
            ):
                with self.subTest(flag=flag, operation=operation):
                    self.provider.enabled = flag
                    self.auth_calls.clear()
                    self.registry_calls = 0
                    self.transport.calls.clear()
                    with self.assertRaisesRegex(HAError, "ha.disabled"):
                        operation()
                    self.assertEqual((self.auth_calls, self.registry_calls, self.transport.calls), ([], 0, []))

    def test_nonboolean_control_flags_block_before_callbacks_reads_or_effects(self):
        plan = self.provider.plan_power(context(), TARGET, "on", now=NOW)
        effects, gates = [], []
        class Effect:
            def set_power(self, *args):
                effects.append(args)
        for flag in ("false", "true", 1, None, False):
            with self.subTest(flag=flag):
                self.auth_calls.clear()
                self.registry_calls = 0
                self.transport.calls.clear()
                with self.assertRaisesRegex(HAError, "ha.controls_disabled"):
                    self.provider.execute_power(context(), plan, Effect(), gates.append, now=NOW, controls_enabled=flag)
                self.assertEqual((self.auth_calls, self.registry_calls, self.transport.calls, effects, gates),
                                 ([], 0, [], [], []))

    def test_final_gate_requires_exact_none_and_rejects_awaitables(self):
        plan = self.provider.plan_power(context(), TARGET, "on", now=NOW)
        effects, started, coroutines = [], [], []
        class Effect:
            def set_power(self, *args):
                effects.append(args)
        async def async_gate(_):
            started.append(True)
        def wrapped_gate(value):
            result = async_gate(value)
            coroutines.append(result)
            return result
        class Awaitable:
            def __await__(self):
                started.append(True)
                yield
        gates = [None, False, async_gate, wrapped_gate, lambda _: Awaitable()]
        gates += [lambda _, result=result: result for result in (False, True, 0, 1, "", "allowed", object())]
        for gate in gates:
            with self.subTest(gate=gate):
                with self.assertRaisesRegex(HAError, "ha.invalid_final_gate"):
                    self.provider.execute_power(context(), plan, Effect(), gate, now=NOW, controls_enabled=True)
                self.assertEqual(effects, [])
                self.assertEqual(started, [])
        self.assertTrue(coroutines)
        self.assertTrue(all(inspect.getcoroutinestate(c) == inspect.CORO_CLOSED for c in coroutines))

    def test_final_gate_auth_and_audit_errors_propagate_before_effect(self):
        plan = self.provider.plan_power(context(), TARGET, "on", now=NOW)
        effects = []
        class Effect:
            def set_power(self, *args):
                effects.append(args)
        for failure in (PermissionError("synthetic.revoked"), RuntimeError("synthetic.audit_failed")):
            def gate(_, failure=failure):
                raise failure
            with self.assertRaises(type(failure)) as caught:
                self.provider.execute_power(context(), plan, Effect(), gate, now=NOW, controls_enabled=True)
            self.assertIs(caught.exception, failure)
            self.assertEqual(effects, [])

    def test_state_or_capability_drift_blocks_before_final_gate(self):
        plan = self.provider.plan_power(context(), TARGET, "on", now=NOW)
        self.transport.state = "on"
        gate_calls = []
        with self.assertRaisesRegex(HAError, "ha.plan_changed"):
            self.provider.execute_power(context(), plan, None, gate_calls.append, now=NOW, controls_enabled=True)
        self.assertEqual(gate_calls, [])
        self.snapshot = replace(self.snapshot, services=())
        with self.assertRaisesRegex(HAError, "ha.capability_unavailable"):
            self.provider.plan_power(context(), TARGET, "on", now=NOW)

    def test_controls_default_off_and_gate_denial_prevents_effect(self):
        plan = self.provider.plan_power(context(), TARGET, "on", now=NOW)
        with self.assertRaisesRegex(HAError, "ha.controls_disabled"):
            self.provider.execute_power(context(), plan, None, None, now=NOW)
        def denied(_):
            raise PermissionError("lease revoked")
        with self.assertRaises(PermissionError):
            self.provider.execute_power(context(), plan, None, denied, now=NOW, controls_enabled=True)

    def test_one_effect_readback_and_ambiguous_no_retry(self):
        for fail in (False, True):
            self.transport.state = "off"
            plan = self.provider.plan_power(context(), TARGET, "on", now=NOW)
            calls = []
            outer = self
            class FakeEffect:
                def set_power(self, domain, identifier, desired):
                    calls.append((domain, identifier, desired))
                    if fail:
                        raise TimeoutError("private-provider-detail")
                    outer.transport.state = desired
            gates = []
            outcome = self.provider.execute_power(context(), plan, FakeEffect(), gates.append,
                                                  now=NOW, controls_enabled=True)
            self.assertEqual(len(calls), 1)
            self.assertEqual(len(gates), 1)
            self.assertIs(outcome, ConnectorEffect.UNKNOWN if fail else ConnectorEffect.SUCCEEDED)


class TransportTests(unittest.TestCase):
    def test_redirect_is_never_followed(self):
        with self.assertRaisesRegex(HAError, "ha.redirect_rejected"):
            _NoRedirect().redirect_request(None, None, 302, "", {}, "https://other.invalid")

    def test_fixed_url_and_disabled_settings(self):
        self.assertFalse(Settings().enabled)
        for url in ("http://192.0.2.10", "https://example.invalid", "https://127.0.0.1",
                    "https://169.254.1.1", "https://192.0.2.10/api", "https://u:p@192.0.2.10",
                    "https://192.0.2.10?x=1", "https://192.0.2.10#fragment"):
            with self.assertRaises(HAError):
                Settings(url, enabled=True)

    def test_fixed_route_denial_precedes_secret_resolution(self):
        tokens = []
        transport = HttpsReadTransport(Settings("https://192.0.2.10", enabled=True), lambda: tokens.append(1))
        for route in ("/api/template", "/api/states/../config", "/api/states/light.fixture?x=y", "//other.invalid"):
            with self.assertRaises(HAError):
                transport.get(route)
        self.assertEqual(tokens, [])

    def test_request_headers_bounds_and_error_redaction_without_network(self):
        secret = SecretValue(b"synthetic-only-token")
        transport = HttpsReadTransport(Settings("https://192.0.2.10", enabled=True, max_response_bytes=128), lambda: secret)
        class Response(io.BytesIO):
            status = 200
        with patch("home_mcp_server.integrations.home_assistant.client.build_opener") as opener:
            opener.return_value.open.return_value = Response(b'{"ok":true}')
            self.assertEqual(transport.get("/api/services"), {"ok": True})
            request = opener.return_value.open.call_args.args[0]
            self.assertEqual(request.get_method(), "GET")
            self.assertEqual(request.get_header("Authorization"), "Bearer synthetic-only-token")
            self.assertEqual(request.full_url, "https://192.0.2.10/api/services")
            opener.return_value.open.return_value = Response(b"x" * 129)
            with self.assertRaisesRegex(HAError, "^ha.read_failed$"):
                transport.get("/api/services")
            opener.return_value.open.side_effect = RuntimeError("synthetic-only-token private response")
            with self.assertRaisesRegex(HAError, "^ha.read_failed$"):
                transport.get("/api/services")


if __name__ == "__main__":
    unittest.main()

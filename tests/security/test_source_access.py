"""Real canonical authorization plus synthetic registry/secrets; no provider I/O."""
from dataclasses import FrozenInstanceError, replace
from datetime import timedelta
from pathlib import Path
import sqlite3
import tempfile
import traceback
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

from home_mcp_server.security import (
    Action, DescriptorRegistry, OwnershipScope, PolicyRule, PolicySnapshot,
    ResourceRef, RuleEffect, SharingScope,
)
from home_mcp_server.security.contracts import SecretReference, SecretValue
from home_mcp_server.security.factories import SqliteProposalCoordinator
from home_mcp_server.security.source_access import SourceAccessError, SourceReadAccess, SourceReadAuthority
from home_mcp_server.security.source_bindings import (
    AccountBinding, SourceBinding, SourceBindingError, SourceBindingSnapshot, SourceProvider,
    source_binding_fingerprint,
)
from .helpers import NOW, make_descriptor
from .test_durable_security import make_config, make_store


class SyntheticRegistry:
    def __init__(self, values, trace):
        self.values, self.trace = list(values), trace
        self.hook = None

    def resolve_current(self, household_id, audience, source_id, *, now):
        self.trace.append("registry")
        if self.hook:
            self.hook()
        return SourceBindingSnapshot(self.values).require(household_id, audience, source_id)


class SyntheticSecrets:
    def __init__(self, trace):
        self.trace, self.calls, self.hook = trace, [], None
        self.value = SecretValue(b"synthetic-credential-never-revealed")

    def resolve(self, reference):
        self.trace.append("secret")
        self.calls.append(reference)
        if self.hook:
            self.hook()
        return self.value


class SourceAccessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.now = NOW
        self.trace = []
        base = make_config()
        member = base.members[0]
        custodian = replace(member, principal_id=uuid4(), membership_id=uuid4(),
            login="custodian@example.com", tailscale_login="custodian@tailnet.test",
            tailscale_subject="synthetic-custodian", display_name="Custodian")
        self.bindings = []
        for number, audience, kind in ((101, "calendar", SourceProvider.GOOGLE),
                                      (102, "home_assistant", SourceProvider.HOME_ASSISTANT),
                                      (103, "calendar", SourceProvider.ICLOUD)):
            source_id = UUID(int=number)
            account = AccountBinding(UUID(int=number + 100), base.household_id, audience, kind, 1,
                SecretReference("synthetic", "private-ref-" + str(number), 1,
                                owner_principal_id=custodian.principal_id), "verified-fixture", True)
            resource_type = "calendar.source" if audience == "calendar" else "home_assistant.instance"
            resource = ResourceRef(base.household_id, resource_type, str(source_id),
                collection_id=str(source_id), sharing_scope=SharingScope.HOUSEHOLD)
            self.bindings.append(SourceBinding(source_id, account, 1, resource,
                "private-scope-" + str(number), "fixed-policy", 1, "a" * 64, "c" * 64, True))
        self.calendar, self.ha, self.ungranted = self.bindings
        descriptors = (
            make_descriptor(tool_name="calendar_source_read", action=Action.VIEW, operation="calendar.source.read",
                            resource_type="calendar.source", audience="calendar"),
            make_descriptor(tool_name="ha_instance_read", action=Action.VIEW, operation="instance.read",
                            resource_type="home_assistant.instance", audience="home_assistant"),
        )
        self.tools = {"calendar": "calendar_source_read", "home_assistant": "ha_instance_read"}
        rules = tuple(PolicyRule(uuid4(), RuleEffect.ALLOW, Action.VIEW, d.operation, d.resource_type,
            principal_id=member.principal_id, resource_id=b.resource.resource_id,
            collection_id=b.resource.collection_id, ownership_scope=OwnershipScope.SHARED)
            for d, b in zip(descriptors, (self.calendar, self.ha)))
        config = replace(base, members=(member, custodian), descriptors=DescriptorRegistry(descriptors),
                         policy=PolicySnapshot.create(1, rules))
        self.store = make_store(Path(self.temp.name) / "security.sqlite3", config)
        self.context = self.store.context_for_login(member.login, now=NOW)
        self.custodian = self.store.context_for_login(custodian.login, now=NOW)
        self.coordinator = SqliteProposalCoordinator(self.store)
        self.registry = SyntheticRegistry(self.bindings, self.trace)
        self.secrets = SyntheticSecrets(self.trace)
        self.authority = self.make_authority()

    def make_authority(self, **changes):
        values = dict(coordinator=self.coordinator, registry=self.registry, secrets=self.secrets,
                      read_tools=self.tools, clock=lambda: self.now)
        return SourceReadAuthority(**(values | changes))

    def resolve(self, binding=None, *, context=None, fingerprint=None):
        binding = self.calendar if binding is None else binding
        return self.authority.resolve_read_credential(self.context if context is None else context,
            binding.account.connector_audience, binding.source_id,
            expected_fingerprint=source_binding_fingerprint(binding) if fingerprint is None else fingerprint)

    def revoke(self):
        with self.store._connect() as connection:
            connection.execute("UPDATE sessions SET revoked_at=? WHERE id=?",
                               (self.now.isoformat(), str(self.context.session_id)))

    def change_binding(self, transform):
        self.registry.values[0] = transform(self.registry.values[0])

    def test_exact_reference_selected_between_two_committed_source_gates(self):
        original = self.coordinator.authorize_resource
        def authorize(*args, **kwargs):
            self.trace.append("authorize")
            return original(*args, **kwargs)
        def inspect_committed_audit():
            with self.store._connect() as connection:
                self.assertEqual(connection.execute("SELECT count(*) FROM audit_events "
                    "WHERE event_type='resource.authorized'").fetchone()[0], 1)
        self.secrets.hook = inspect_committed_audit
        with patch.object(self.coordinator, "authorize_resource", side_effect=authorize):
            with patch.object(SecretValue, "reveal", side_effect=AssertionError("Facade must not reveal")):
                self.assertIs(self.resolve(), self.secrets.value)
        self.assertEqual(self.trace, ["registry", "authorize", "secret", "registry", "authorize"])
        self.assertEqual(self.secrets.calls, [self.calendar.account.credential])
        self.assertNotEqual(self.context.principal_id, self.calendar.account.credential.owner_principal_id)

    def test_ha_exact_source_operation_and_immutable_redacted_access(self):
        access = self.authority.authorize_source_read(self.context, "home_assistant", self.ha.source_id)
        self.assertIsInstance(access, SourceReadAccess)
        self.assertEqual(access.call.descriptor.operation, "instance.read")
        self.assertEqual(access.call.resource, self.ha.resource)
        self.assertNotIn("private", repr(access))
        with self.assertRaises(FrozenInstanceError):
            access.fingerprint = "b" * 64
        self.assertIs(self.resolve(self.ha), self.secrets.value)
        self.assertEqual(self.secrets.calls, [self.ha.account.credential])

    def test_source_grant_not_custodianship_controls_read(self):
        for binding, context in ((self.ungranted, self.context), (self.calendar, self.custodian)):
            with self.assertRaises(PermissionError):
                self.resolve(binding, context=context)
        self.assertEqual(self.secrets.calls, [])

    def test_revoked_and_forged_context_deny_before_secret(self):
        for context in (replace(self.context, session_id=uuid4()), replace(self.context, role=self.custodian.role,
                principal_id=self.custodian.principal_id), {"principal_id": self.context.principal_id}):
            with self.assertRaises(PermissionError):
                self.resolve(context=context)
        self.revoke()
        with self.assertRaises(PermissionError):
            self.resolve()
        self.assertEqual(self.secrets.calls, [])

    def test_mapping_is_closed_copied_and_never_a_grant(self):
        self.tools["calendar"] = "caller-mutated-tool"
        self.assertIs(self.resolve(), self.secrets.value)
        for mapping in ({"ynab": "other"}, {"calendar": "has space"}, {"calendar": True},
                        {"calendar": "same", "home_assistant": "same"}, [("calendar", "tool")]):
            with self.assertRaises(SourceAccessError):
                self.make_authority(read_tools=mapping)
        denied = self.make_authority(read_tools={})
        with self.assertRaises(SourceAccessError):
            denied.authorize_source_read(self.context, "calendar", self.calendar.source_id)

    def test_generic_calls_access_and_references_are_not_secret_permits(self):
        access = self.authority.authorize_source_read(self.context, "calendar", self.calendar.source_id)
        for fingerprint in (access, access.call, self.calendar.account.credential, {}, None, "A" * 64, "a" * 63):
            with self.assertRaises(SourceAccessError):
                self.authority.resolve_read_credential(self.context, "calendar", self.calendar.source_id,
                                                       expected_fingerprint=fingerprint)
        with self.assertRaises(TypeError):
            self.authority.resolve_read_credential(self.context, "calendar", self.calendar.source_id,
                expected_fingerprint=access.fingerprint, credential=self.ha.account.credential)
        with self.assertRaises(SourceAccessError):
            self.authority.resolve_read_credential(access, "calendar", self.calendar.source_id,
                                                  expected_fingerprint=access.fingerprint)
        self.assertEqual(self.secrets.calls, [])

    def test_replayed_access_and_unknown_source_never_borrow_permissions(self):
        access = self.authority.authorize_source_read(self.context, "calendar", self.calendar.source_id)
        with self.assertRaises(SourceAccessError):
            self.resolve(fingerprint=source_binding_fingerprint(self.ungranted))
        with self.assertRaises(SourceBindingError):
            self.authority.resolve_read_credential(self.context, "calendar", UUID(int=999),
                                                  expected_fingerprint=access.fingerprint)
        self.revoke()
        with self.assertRaises(PermissionError):
            self.resolve(fingerprint=access.fingerprint)
        self.assertEqual(self.secrets.calls, [])

    def test_static_snapshot_is_not_a_current_registry_or_implicit_fallback(self):
        with self.assertRaises(SourceAccessError):
            self.make_authority(registry=SourceBindingSnapshot(self.bindings))
        with patch.object(self.registry, "resolve_current", side_effect=SourceBindingError("source.unavailable")):
            with self.assertRaises(SourceBindingError):
                self.resolve()
        self.assertEqual(self.secrets.calls, [])

    def test_registry_wrong_types_scope_and_inactive_bindings_return_no_secret(self):
        foreign = replace(self.calendar, account=replace(self.calendar.account, household_id=UUID(int=777)),
            resource=replace(self.calendar.resource, household_id=UUID(int=777)))
        for binding in (None, True, {}, self.ha, self.ungranted, foreign, replace(self.calendar, active=False)):
            with patch.object(self.registry, "resolve_current", return_value=binding):
                with self.assertRaises(SourceAccessError):
                    self.resolve()
        self.assertEqual(self.secrets.calls, [])

    def test_wrong_authorizer_results_and_descriptor_bindings_fail_before_secret(self):
        valid = self.coordinator.authorize_resource(self.context, "calendar_source_read", self.calendar.resource, now=NOW)
        class EqualAnything:
            def __eq__(self, other):
                return True
        variants = (True, None, {}, replace(valid, context=self.custodian),
            replace(valid, context=EqualAnything()), replace(valid, resource=EqualAnything()),
            replace(valid, resource=self.ungranted.resource),
            replace(valid, descriptor=replace(valid.descriptor, action=Action.CONTROL)),
            replace(valid, descriptor=replace(valid.descriptor, operation="calendar.read.details")),
            replace(valid, descriptor=replace(valid.descriptor, resource_type="calendar.event")),
            replace(valid, descriptor=replace(valid.descriptor, connector_audience="home_assistant")),
            replace(valid, descriptor=replace(valid.descriptor, tool_name="other-tool")),
            replace(valid, descriptor=replace(valid.descriptor, requires_prepared_mutation=True)),
            replace(valid, decision=replace(valid.decision, policy_version=2)),
            replace(valid, decision=replace(valid.decision, policy_version=True)),
            replace(valid, decision=replace(valid.decision, operation="other")),
            replace(valid, decision=replace(valid.decision, risk_class="other")),
            replace(valid, arguments={"caller_scope": "other"}))
        for value in variants:
            with patch.object(self.coordinator, "authorize_resource", return_value=value):
                with self.assertRaises(SourceAccessError):
                    self.resolve()
        self.assertEqual(self.secrets.calls, [])

    def test_rotation_during_secret_lookup_never_returns_or_falls_back(self):
        original_ref = self.calendar.account.credential
        def rotate():
            self.change_binding(lambda b: replace(b, binding_version=2,
                account=replace(b.account, account_version=2, credential=replace(original_ref, version=2))))
        self.secrets.hook = rotate
        with self.assertRaisesRegex(SourceAccessError, "^source.binding_changed$"):
            self.resolve()
        self.assertEqual(self.secrets.calls, [original_ref])
        self.secrets.hook = None
        self.assertIs(self.resolve(self.registry.values[0]), self.secrets.value)
        self.assertEqual([ref.version for ref in self.secrets.calls], [1, 2])

    def test_interpretation_drift_during_lookup_returns_no_credential_without_reveal(self):
        original = self.calendar
        self.secrets.hook = lambda: self.change_binding(
            lambda binding: replace(binding, interpretation_fingerprint="d" * 64))
        returned = []
        with patch.object(SecretValue, "reveal", side_effect=AssertionError("Never reveal")) as reveal:
            with self.assertRaisesRegex(SourceAccessError, "^source.binding_changed$"):
                returned.append(self.resolve())
        self.assertEqual(returned, [])
        reveal.assert_not_called()
        self.assertEqual(self.secrets.calls, [original.account.credential])
        current = self.registry.values[0]
        self.assertEqual(original.binding_version, current.binding_version)
        self.assertEqual(original.account, current.account)
        self.assertEqual(original.transport_fingerprint, current.transport_fingerprint)

    def test_same_version_reference_source_and_endpoint_substitution_after_lookup_deny(self):
        original = self.calendar
        for transform in (
            lambda b: replace(b, provider_source_key="changed-source"),
            lambda b: replace(b, transport_fingerprint="b" * 64),
            lambda b: replace(b, endpoint_policy_version=2),
            lambda b: replace(b, account=replace(b.account,
                credential=replace(b.account.credential, opaque_id="same-version-other-ref"))),
            lambda b: replace(b, account=replace(b.account, account_id=UUID(int=444))),
            lambda b: replace(b, account=replace(b.account, provider_kind=SourceProvider.ICLOUD)),
            lambda b: replace(b, active=False),
        ):
            self.registry.values[0] = original
            self.secrets.hook = lambda: self.change_binding(transform)
            with self.assertRaises((PermissionError, SourceBindingError)):
                self.resolve()
        self.assertEqual(len(self.secrets.calls), 7)

    def test_revoke_policy_change_and_expiry_during_lookup_use_fresh_durable_gate(self):
        def policy_change():
            with self.store._connect() as connection:
                connection.execute("UPDATE households SET policy_version=2 WHERE id=?", (str(self.context.household_id),))
        for hook in (self.revoke, policy_change, lambda: setattr(self, "now", NOW + timedelta(days=31))):
            self.now = NOW
            with self.store._connect() as connection:
                connection.execute("UPDATE sessions SET revoked_at=NULL WHERE id=?", (str(self.context.session_id),))
                connection.execute("UPDATE households SET policy_version=1 WHERE id=?", (str(self.context.household_id),))
            self.secrets.hook = hook
            with self.assertRaises(PermissionError) as raised:
                self.resolve()
            self.assertNotIsInstance(raised.exception, SourceAccessError)
        self.assertEqual(len(self.secrets.calls), 3)

    def test_canonical_auth_and_audit_exceptions_are_not_redacted(self):
        for failure in (PermissionError("synthetic canonical denial"), OSError("synthetic audit failure")):
            with patch.object(self.coordinator, "authorize_resource", side_effect=failure):
                with self.assertRaises(type(failure)) as raised:
                    self.resolve()
            self.assertIs(raised.exception, failure)
        self.assertEqual(self.secrets.calls, [])
        original = self.coordinator.authorize_resource
        calls = []
        failure = OSError("synthetic post-lookup audit failure")
        def post_failure(*args, **kwargs):
            calls.append(True)
            if len(calls) == 2:
                raise failure
            return original(*args, **kwargs)
        with patch.object(self.coordinator, "authorize_resource", side_effect=post_failure):
            with self.assertRaises(OSError) as raised:
                self.resolve()
        self.assertIs(raised.exception, failure)

    def test_real_audit_failure_before_or_after_lookup_returns_nothing(self):
        def trigger():
            with self.store._connect() as connection:
                connection.execute("CREATE TRIGGER reject_source_audit BEFORE INSERT ON audit_events "
                    "WHEN NEW.event_type='resource.authorized' "
                    "BEGIN SELECT RAISE(ABORT,'synthetic audit unavailable'); END")
        trigger()
        with self.assertRaises(sqlite3.DatabaseError):
            self.resolve()
        self.assertEqual(self.secrets.calls, [])
        with self.store._connect() as connection:
            connection.execute("DROP TRIGGER reject_source_audit")
        self.secrets.hook = trigger
        with self.assertRaises(sqlite3.DatabaseError):
            self.resolve()
        self.assertEqual(len(self.secrets.calls), 1)

    def test_only_secret_port_errors_are_safely_redacted(self):
        failure = OSError("PRIVATE-REF SECRET-BYTES provider-response")
        with patch.object(self.secrets, "resolve", side_effect=failure):
            with self.assertRaisesRegex(SourceAccessError, "^source.credential_unavailable$") as raised:
                self.resolve()
        rendered = "".join(traceback.format_exception(raised.exception))
        self.assertNotIn("PRIVATE-REF", rendered)
        self.assertNotIn("SECRET-BYTES", rendered)
        self.assertNotIn("provider-response", rendered)
        with patch.object(self.registry, "resolve_current", side_effect=failure):
            with self.assertRaises(OSError) as raised:
                self.resolve()
        self.assertIs(raised.exception, failure)

    def test_wrong_secret_types_and_returned_awaitables_are_rejected_closed(self):
        for value in (None, True, b"not-a-secret-wrapper", "not-a-secret-wrapper", {}):
            self.secrets.value = value
            with self.assertRaises(SourceAccessError):
                self.resolve()
        async def pending():
            return SecretValue(b"synthetic")
        coroutine = pending()
        self.secrets.value = coroutine
        with self.assertRaises(SourceAccessError):
            self.resolve()
        self.assertIsNone(coroutine.cr_frame)
        async def async_port(*args, **kwargs):
            return self.calendar
        with patch.object(self.registry, "resolve_current", new=async_port):
            with self.assertRaises(SourceAccessError):
                self.make_authority()

    def test_wrapped_async_registry_and_authorizer_returns_are_closed_without_secret(self):
        async def pending():
            return None
        for target, name in ((self.registry, "resolve_current"), (self.coordinator, "authorize_resource")):
            coroutine = pending()
            with patch.object(target, name, return_value=coroutine):
                with self.assertRaises(SourceAccessError):
                    self.resolve()
            self.assertIsNone(coroutine.cr_frame)
        self.assertEqual(self.secrets.calls, [])

    def test_slow_registry_clock_and_wrong_clock_cannot_reuse_old_auth_time(self):
        self.registry.hook = lambda: setattr(self, "now", NOW + timedelta(days=31))
        with self.assertRaises(PermissionError):
            self.resolve()
        self.assertEqual(self.secrets.calls, [])
        self.registry.hook = None
        for clock in (lambda: NOW.replace(tzinfo=None), lambda: "not-a-clock"):
            authority = self.make_authority(clock=clock)
            with self.assertRaises(SourceAccessError):
                authority.authorize_source_read(self.context, "calendar", self.calendar.source_id)


if __name__ == "__main__":
    unittest.main()

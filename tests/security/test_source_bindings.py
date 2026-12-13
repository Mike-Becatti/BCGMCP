"""Pure synthetic source metadata: no keys, database, loader or provider."""
from dataclasses import FrozenInstanceError, fields, replace
import unittest
from unittest.mock import patch
from uuid import UUID

from home_mcp_server.security.contracts import SecretReference, SecretStore
from home_mcp_server.security.models import ResourceRef, ResourceTargetKind, SharingScope
from home_mcp_server.security.source_bindings import (
    MAX_BINDING_VERSION, AccountBinding, SourceBinding, SourceBindingError,
    SourceBindingSnapshot, SourceProvider, source_binding_fingerprint,
)


HOUSE, ACCOUNT, SOURCE, OWNER = (UUID(int=i) for i in (1, 2, 3, 4))


def account(**changes):
    values = dict(account_id=ACCOUNT, household_id=HOUSE, connector_audience="calendar",
        provider_kind=SourceProvider.GOOGLE, account_version=1,
        credential=SecretReference("fixture", "private-opaque-reference", 1, owner_principal_id=OWNER))
    return AccountBinding(**(values | changes))


def source(**changes):
    values = dict(source_id=SOURCE, account=account(), binding_version=1,
        resource=ResourceRef(HOUSE, "calendar.source", str(SOURCE), OWNER,
                             collection_id=str(SOURCE), sensitivity="calendar"),
        provider_source_key="private-provider-source", endpoint_policy_id="calendar-fixed", endpoint_policy_version=1,
        transport_fingerprint="a" * 64, interpretation_fingerprint="c" * 64)
    return SourceBinding(**(values | changes))


def enabled_source():
    return source(account=account(provider_account_key="verified-provider-key", active=True), active=True)


class SourceBindingTests(unittest.TestCase):
    def test_default_off_and_no_unverified_active_account(self):
        value = source()
        self.assertFalse(value.active)
        self.assertFalse(value.account.active)
        with self.assertRaisesRegex(SourceBindingError, "^source.unavailable$"):
            SourceBindingSnapshot((value,)).require(HOUSE, "calendar", SOURCE)
        with self.assertRaises(SourceBindingError):
            account(active=True)
        with self.assertRaises(SourceBindingError):
            source(active=True)

    def test_exact_flags_versions_and_uuid_types(self):
        for value in ("false", "true", 0, 1, None, [], {}):
            for constructor in (account, source):
                with self.subTest(flag_type=type(value).__name__), self.assertRaises(SourceBindingError):
                    constructor(active=value)
        for value in (True, False, 0, -1, 1.0, "1", None, MAX_BINDING_VERSION + 1):
            with self.subTest(version_type=type(value).__name__), self.assertRaises(SourceBindingError):
                account(account_version=value)
            with self.assertRaises(SourceBindingError):
                source(binding_version=value)
            with self.assertRaises(SourceBindingError):
                source(endpoint_policy_version=value)
        self.assertEqual(account(account_version=MAX_BINDING_VERSION).account_version, MAX_BINDING_VERSION)
        self.assertEqual(source(binding_version=MAX_BINDING_VERSION).binding_version, MAX_BINDING_VERSION)
        for value in (str(ACCOUNT), None, UUID(int=0), 2):
            with self.assertRaises(SourceBindingError):
                account(account_id=value)
            with self.assertRaises(SourceBindingError):
                account(household_id=value)
            with self.assertRaises(SourceBindingError):
                source(source_id=value)

    def test_provider_audience_and_nested_types_are_exact(self):
        for changes in ({"provider_kind": "google"}, {"connector_audience": "home_assistant"},
                        {"provider_kind": SourceProvider.HOME_ASSISTANT}, {"credential": {}},
                        {"connector_audience": "Calendar"}):
            with self.assertRaises(SourceBindingError):
                account(**changes)
        for provider in (SourceProvider.GOOGLE, SourceProvider.ICLOUD):
            self.assertEqual(account(provider_kind=provider).connector_audience, "calendar")
        ha = account(connector_audience="home_assistant", provider_kind=SourceProvider.HOME_ASSISTANT)
        value = source(account=ha, resource=ResourceRef(HOUSE, "home_assistant.instance", str(SOURCE),
            collection_id=str(SOURCE), sharing_scope=SharingScope.HOUSEHOLD))
        self.assertEqual(value.resource.resource_type, "home_assistant.instance")
        for changes in ({"account": {}}, {"resource": {}}, {"account": ha}):
            with self.assertRaises(SourceBindingError):
                source(**changes)

    def test_credential_reference_owner_and_version_validation(self):
        for ref in (SecretReference("fixture", "opaque", 1),
                    SecretReference("fixture", "opaque", True, owner_principal_id=OWNER),
                    SecretReference("fixture", "opaque", MAX_BINDING_VERSION + 1, owner_principal_id=OWNER),
                    SecretReference("fixture", "opaque", 1, owner_principal_id="not-a-uuid"),
                    SecretReference("fixture", "opaque", 1, owner_principal_id=UUID(int=0))):
            with self.assertRaises(SourceBindingError):
                account(credential=ref)
        service = account(credential=SecretReference("fixture", "opaque", 1, service_account_id=UUID(int=7)))
        self.assertIsNone(service.credential.owner_principal_id)

    def test_resource_scope_and_existing_kind_must_match_exactly(self):
        original = source().resource
        for changes in ({"household_id": UUID(int=8)}, {"resource_type": "calendar.event"},
                        {"resource_id": "collection:placeholder"}, {"resource_id": str(UUID(int=9))},
                        {"collection_id": str(UUID(int=9))}, {"collection_id": None},
                        {"owner_principal_id": None}, {"owner_principal_id": "not-a-uuid"},
                        {"target_kind": ResourceTargetKind.PLANNED_CREATE}):
            with self.subTest(fields=tuple(changes)), self.assertRaises(SourceBindingError):
                source(resource=replace(original, **changes))
        self.assertIsNone(source(resource=replace(original, sharing_scope=SharingScope.HOUSEHOLD,
                                                 owner_principal_id=None)).resource.owner_principal_id)

    def test_metadata_is_bounded_byte_unambiguous_and_not_silently_normalized(self):
        for value in ("", " padded ", "bad\nvalue", "bad\x7fvalue", "bad\u0085value", "bad\u202evalue",
                      "e\u0301", "bad\ud800", "x" * 4097, 12):
            with self.assertRaises(SourceBindingError):
                source(provider_source_key=value)
            with self.assertRaises(SourceBindingError):
                account(provider_account_key=value)
        self.assertEqual(source(provider_source_key="\u00e9").provider_source_key, "\u00e9")
        for value in ("a" * 63, "A" * 64, "g" * 64, None, 1):
            with self.assertRaises(SourceBindingError):
                source(transport_fingerprint=value)
        for value in ("has space", "../path", "x" * 129, "", None):
            with self.assertRaises(SourceBindingError):
                source(endpoint_policy_id=value)

    def test_interpretation_fingerprint_is_required_and_exact_bounded_hex(self):
        base = source()
        legacy_arguments = {field.name: getattr(base, field.name) for field in fields(base)
                            if field.name != "interpretation_fingerprint"}
        with self.assertRaises(TypeError):
            SourceBinding(**legacy_arguments)
        for value in (None, True, 1, {}, [], b"c" * 64, "", "c" * 63, "c" * 65, "C" * 64, "g" * 64):
            with self.assertRaisesRegex(SourceBindingError, "^source.invalid_interpretation_binding$"):
                source(interpretation_fingerprint=value)
        self.assertEqual(source(interpretation_fingerprint="f" * 64).interpretation_fingerprint, "f" * 64)

    def test_same_version_interpretation_change_invalidates_full_binding_digest(self):
        original = source()
        changed = replace(original, interpretation_fingerprint="d" * 64)
        self.assertEqual(original.binding_version, changed.binding_version)
        self.assertEqual(original.account, changed.account)
        self.assertEqual(original.transport_fingerprint, changed.transport_fingerprint)
        self.assertNotEqual(source_binding_fingerprint(original), source_binding_fingerprint(changed))
        # Captured from the exact committed v1 synthetic fixture before this API change.
        self.assertNotEqual(source_binding_fingerprint(original),
            "28d5f6d8a205952b0a9d7e12c5f6f87f15129d44e42ae26c0a80b4934ae3ab44")

    def test_fingerprint_commits_all_account_and_credential_fields(self):
        base = source()
        original = source_binding_fingerprint(base)
        for changes in ({"account_id": UUID(int=12)}, {"account_version": 2},
                        {"provider_kind": SourceProvider.ICLOUD}, {"provider_account_key": "verified-other"}):
            with self.subTest(account_fields=tuple(changes)):
                self.assertNotEqual(original, source_binding_fingerprint(replace(base,
                    account=replace(base.account, **changes))))
        for changes in ({"provider": "other-backend"}, {"opaque_id": "other-reference"}, {"version": 2},
                        {"owner_principal_id": UUID(int=13)},
                        {"owner_principal_id": None, "service_account_id": UUID(int=14)}):
            with self.subTest(reference_fields=tuple(changes)):
                changed = replace(base.account, credential=replace(base.account.credential, **changes))
                self.assertNotEqual(original, source_binding_fingerprint(replace(base, account=changed)))
        active_account = account(provider_account_key="verified", active=True)
        inactive_source = source(account=active_account)
        self.assertNotEqual(source_binding_fingerprint(inactive_source), source_binding_fingerprint(
            replace(inactive_source, account=replace(active_account, active=False))))
        different_house = replace(base, account=replace(base.account, household_id=UUID(int=15)),
                                  resource=replace(base.resource, household_id=UUID(int=15)))
        self.assertNotEqual(original, source_binding_fingerprint(different_house))
        ha_account = replace(base.account, provider_kind=SourceProvider.HOME_ASSISTANT,
                             connector_audience="home_assistant")
        self.assertNotEqual(original, source_binding_fingerprint(replace(base, account=ha_account,
            resource=replace(base.resource, resource_type="home_assistant.instance"))))

    def test_fingerprint_commits_source_resource_and_same_version_endpoint_changes(self):
        base = enabled_source()
        original = source_binding_fingerprint(base)
        for changes in ({"binding_version": 2}, {"provider_source_key": "other-scope"},
                        {"endpoint_policy_id": "other-fixed"}, {"endpoint_policy_version": 2},
                        {"transport_fingerprint": "b" * 64},
                        {"interpretation_fingerprint": "d" * 64},
                        {"active": False}):
            with self.subTest(source_fields=tuple(changes)):
                self.assertNotEqual(original, source_binding_fingerprint(replace(base, **changes)))
        for changes in ({"owner_principal_id": UUID(int=18)}, {"sensitivity": "different"},
                        {"sharing_scope": SharingScope.HOUSEHOLD}):
            self.assertNotEqual(original, source_binding_fingerprint(replace(base,
                resource=replace(base.resource, **changes))))
        identifier = UUID(int=19)
        other_source = replace(base, source_id=identifier,
            resource=replace(base.resource, resource_id=str(identifier), collection_id=str(identifier)))
        self.assertNotEqual(original, source_binding_fingerprint(other_source))
        same_version_ref = replace(base.account.credential, opaque_id="same-version-replacement")
        changed = replace(base, account=replace(base.account, credential=same_version_ref))
        self.assertEqual(base.account.account_version, changed.account.account_version)
        self.assertEqual(base.account.credential.version, changed.account.credential.version)
        self.assertNotEqual(original, source_binding_fingerprint(changed))
        self.assertRegex(original, r"^[0-9a-f]{64}$")
        self.assertEqual(original, source_binding_fingerprint(replace(base)))

    def test_null_and_text_identity_are_distinct_and_input_order_is_irrelevant(self):
        base = source()
        self.assertNotEqual(source_binding_fingerprint(base), source_binding_fingerprint(
            replace(base, account=replace(base.account, provider_account_key="null"))))
        fields = dict(active=base.active, transport_fingerprint=base.transport_fingerprint,
            interpretation_fingerprint=base.interpretation_fingerprint,
            endpoint_policy_id=base.endpoint_policy_id, endpoint_policy_version=base.endpoint_policy_version,
            provider_source_key=base.provider_source_key,
            resource=base.resource, binding_version=base.binding_version,
            account=base.account, source_id=base.source_id)
        self.assertEqual(source_binding_fingerprint(base), source_binding_fingerprint(SourceBinding(**fields)))

    def test_snapshot_unknown_cross_household_audience_and_inactive_are_unavailable(self):
        value = enabled_source()
        snapshot = SourceBindingSnapshot((value,))
        self.assertIs(snapshot.require(HOUSE, "calendar", SOURCE), value)
        for arguments in ((UUID(int=20), "calendar", SOURCE), (HOUSE, "home_assistant", SOURCE),
                          (HOUSE, "calendar", UUID(int=21)), (str(HOUSE), "calendar", SOURCE),
                          (HOUSE, [], SOURCE)):
            with self.assertRaisesRegex(SourceBindingError, "^source.unavailable$"):
                snapshot.require(*arguments)
        for inactive in (source(), replace(value, active=False)):
            with self.assertRaises(SourceBindingError):
                SourceBindingSnapshot((inactive,)).require(HOUSE, "calendar", SOURCE)
        self.assertFalse(hasattr(snapshot, "resolve_current"))

    def test_snapshot_rejects_aliases_and_conflicting_account_bindings(self):
        base = enabled_source()
        other_id = UUID(int=22)
        other = replace(base, source_id=other_id,
            resource=replace(base.resource, resource_id=str(other_id), collection_id=str(other_id)))
        for values in ((base, base), (base, other), (base, replace(other, provider_source_key="another-source",
                account=replace(base.account, credential=replace(base.account.credential, opaque_id="conflict"))))):
            with self.assertRaises(SourceBindingError):
                SourceBindingSnapshot(values)
        with self.assertRaises(SourceBindingError):
            SourceBindingSnapshot(({},))
        with self.assertRaises(SourceBindingError):
            SourceBindingSnapshot(None)
        other = replace(other, provider_source_key="another-source")
        self.assertIs(SourceBindingSnapshot((base, other)).require(HOUSE, "calendar", other_id), other)
        self.assertEqual(source_binding_fingerprint(base), source_binding_fingerprint(
            SourceBindingSnapshot((other, base)).require(HOUSE, "calendar", SOURCE)))

    def test_frozen_inputs_snapshot_copy_and_redacted_repr(self):
        value = enabled_source()
        inputs = [value]
        snapshot = SourceBindingSnapshot(inputs)
        inputs.clear()
        self.assertIs(snapshot.require(HOUSE, "calendar", SOURCE), value)
        for target, attribute, replacement in ((value, "active", False),
                (value.account, "account_version", 2), (value.account.credential, "version", 2),
                (value.resource, "sensitivity", "other")):
            with self.assertRaises(FrozenInstanceError):
                setattr(target, attribute, replacement)
        with self.assertRaises(TypeError):
            snapshot._bindings[(HOUSE, "calendar", SOURCE)] = value
        for represented in (repr(value), repr(value.account), repr(snapshot)):
            for private in ("private-opaque-reference", "private-provider-source", str(OWNER), "verified-provider-key"):
                self.assertNotIn(private, represented)

    def test_snapshot_stops_at_bound_and_fingerprint_rejects_caller_mapping(self):
        base = enabled_source()
        identifier = UUID(int=23)
        other = replace(base, source_id=identifier, provider_source_key="another-source",
            resource=replace(base.resource, resource_id=str(identifier), collection_id=str(identifier)))
        consumed = []
        def values():
            for value in (base, other, base):
                consumed.append(True)
                yield value
        with patch("home_mcp_server.security.source_bindings.MAX_SNAPSHOT_SOURCES", 1):
            with self.assertRaisesRegex(SourceBindingError, "^source.invalid_snapshot$"):
                SourceBindingSnapshot(values())
        self.assertEqual(len(consumed), 2)
        with self.assertRaises(SourceBindingError):
            source_binding_fingerprint({"source_id": SOURCE})

    def test_no_secret_resolution_or_filesystem_loader(self):
        with patch.object(SecretStore, "resolve", side_effect=AssertionError("No secrets")) as resolve:
            with patch("builtins.open", side_effect=AssertionError("No filesystem loader")) as opened:
                value = enabled_source()
                source_binding_fingerprint(value)
                SourceBindingSnapshot((value,)).require(HOUSE, "calendar", SOURCE)
        resolve.assert_not_called()
        opened.assert_not_called()


if __name__ == "__main__":
    unittest.main()

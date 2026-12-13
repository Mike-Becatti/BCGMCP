"""Public synthetic metadata only; no loader, secret, provider, or grants."""
from dataclasses import FrozenInstanceError, replace
import unittest
from unittest.mock import patch
from uuid import UUID
from zoneinfo import ZoneInfoNotFoundError

from home_mcp_server.security.contracts import SecretReference
from home_mcp_server.security.models import ResourceRef, SharingScope
from home_mcp_server.security.source_bindings import AccountBinding, SourceBinding, SourceProvider
from home_mcp_server.integrations.home_assistant.models import EntityBinding, EntityIdentity, BindingState
from home_mcp_server.source_read_bindings import (
    DeviceInterpretation, ReadLimits, ReadSpec, ReadSpecError, SourceInterpretation,
    TransportSpec, resolve_calendar_zone,
)


def fixture(provider=SourceProvider.GOOGLE, **interpretation_changes):
    account_id, household, owner, source_id = (UUID(int=n) for n in range(1, 5))
    account = AccountBinding(account_id, household,
        'home_assistant' if provider is SourceProvider.HOME_ASSISTANT else 'calendar', provider,
        1, SecretReference('synthetic', 'private-reference', 1, owner_principal_id=owner))
    device = DeviceInterpretation(EntityBinding(UUID(int=5), household, source_id,
        EntityIdentity('registry-example', 'light.example', 'example', 'unique-example', None),
        BindingState.APPROVED, ('entity.read_state',)), 'Example light')
    interpretation = SourceInterpretation(provider, 'Example source', 'parser-v1', 'query-v1',
        **({'devices': (device,)} if provider is SourceProvider.HOME_ASSISTANT else
           {'calendar_timezone': 'America/New_York', 'week_start': 1}), **interpretation_changes)
    transport = TransportSpec('fixed-read-v1', ('https://calendar.example.test/api',))
    binding = SourceBinding(source_id, account, 1,
        ResourceRef(household, 'home_assistant.instance' if provider is SourceProvider.HOME_ASSISTANT else 'calendar.source',
                    str(source_id), owner, collection_id=str(source_id), sharing_scope=SharingScope.PRIVATE),
        'upstream-private-source', 'approved-transport', 1, transport.fingerprint, interpretation.fingerprint)
    return ReadSpec(binding, transport, interpretation)


class ReadSpecTests(unittest.TestCase):
    def test_one_snapshot_derives_exact_domain_source_and_no_write_authority(self):
        spec = fixture()
        domain = spec.calendar_source()
        self.assertEqual(domain.source_id, spec.binding.source_id)
        self.assertEqual(domain.account.credential, spec.binding.account.credential)
        self.assertEqual(domain.provider_calendar_id, spec.binding.provider_source_key)
        self.assertEqual(domain.timezone_name, spec.interpretation.calendar_timezone)
        self.assertEqual(domain.owner_principal_id, spec.binding.resource.owner_principal_id)
        self.assertFalse(domain.provider_can_write)
        self.assertFalse(spec.binding.active)  # Static facts do not establish activation.
        for obj, field in ((spec, 'binding'), (spec.interpretation, 'label'),
                           (spec.transport, 'profile'), (spec.interpretation.limits, 'max_gets')):
            with self.assertRaises((FrozenInstanceError, AttributeError)):
                setattr(obj, field, 'changed')

    def test_every_calendar_interpretation_change_invalidates_old_binding(self):
        spec = fixture()
        changes = {'label': 'Other label', 'parser_profile': 'parser-v2', 'query_profile': 'query-v2',
                   'calendar_timezone': 'Asia/Tokyo', 'week_start': 7,
                   'limits': replace(spec.interpretation.limits, max_output_bytes=1000)}
        for key, value in changes.items():
            changed = replace(spec.interpretation, **{key: value})
            with self.subTest(field=key), self.assertRaisesRegex(ReadSpecError, 'binding_mismatch'):
                replace(spec, interpretation=changed)
            rebound = replace(spec, binding=replace(spec.binding, interpretation_fingerprint=changed.fingerprint),
                              interpretation=changed)
            self.assertNotEqual(rebound.fingerprint, spec.fingerprint)

    def test_source_owner_is_independent_of_credential_custodian(self):
        spec = fixture()
        source_owner = UUID(int=99)
        spec = replace(spec, binding=replace(spec.binding,
            resource=replace(spec.binding.resource, owner_principal_id=source_owner)))
        domain = spec.calendar_source()
        self.assertEqual(domain.owner_principal_id, source_owner)
        self.assertNotEqual(domain.owner_principal_id, domain.account.credential.owner_principal_id)

    def test_all_limits_affect_fingerprint(self):
        spec = fixture()
        for name in ReadLimits.__dataclass_fields__:
            limits = replace(spec.interpretation.limits, **{name: getattr(spec.interpretation.limits, name) - 1})
            changed = replace(spec.interpretation, limits=limits)
            self.assertNotEqual(changed.fingerprint, spec.interpretation.fingerprint, name)

    def test_transport_change_and_credential_rotation_bound_independently(self):
        spec = fixture()
        for transport in (replace(spec.transport, profile='other-v1'),
                          replace(spec.transport, endpoints=('https://other.example.test/api',)),
                          replace(spec.transport, methods=('REPORT',))):
            with self.assertRaisesRegex(ReadSpecError, 'binding_mismatch'):
                replace(spec, transport=transport)
        ref = replace(spec.binding.account.credential, version=2)
        changed = replace(spec, binding=replace(spec.binding, account=replace(spec.binding.account, credential=ref)))
        self.assertNotEqual(changed.fingerprint, spec.fingerprint)
        self.assertEqual(changed.calendar_source().account.credential_version, 2)

    def test_ha_exact_identity_label_and_scope_are_bound(self):
        spec = fixture(SourceProvider.HOME_ASSISTANT)
        old = spec.interpretation.devices[0]
        for device in (replace(old, label='Other light'),
                       replace(old, binding=replace(old.binding, identity=replace(old.binding.identity, unique_id='rotated')))):
            changed = replace(spec.interpretation, devices=(device,))
            with self.assertRaisesRegex(ReadSpecError, 'binding_mismatch'):
                replace(spec, interpretation=changed)
        foreign = replace(old, binding=replace(old.binding, instance_id=UUID(int=50)))
        i = replace(spec.interpretation, devices=(foreign,))
        with self.assertRaisesRegex(ReadSpecError, 'binding_mismatch'):
            replace(spec, binding=replace(spec.binding, interpretation_fingerprint=i.fingerprint), interpretation=i)
        with self.assertRaisesRegex(ReadSpecError, 'not_calendar'):
            spec.calendar_source()

    def test_mutable_aliases_wrong_types_and_unbounded_metadata_rejected(self):
        with self.assertRaises(ReadSpecError):
            TransportSpec('p', ['https://example.test'])
        for kwargs in ({'max_gets': True}, {'max_output_bytes': 1_048_577}, {'max_items': 2001}):
            with self.assertRaises(ReadSpecError):
                ReadLimits(**kwargs)
        for endpoint in ('http://example.test', 'https://user:secret@example.test',
                         'https://example.test/?token=value', 'https://example.test/#secret'):
            with self.assertRaises(ReadSpecError):
                TransportSpec('p', (endpoint,))
        with self.assertRaises(ReadSpecError):
            TransportSpec('p', (['mutable'],))
        for text in (' padded', 'e\u0301', 'bad\x00label'):
            with self.assertRaises(ReadSpecError):
                replace(fixture().interpretation, label=text)

    def test_zone_invalid_vs_missing_database_no_utc_fallback(self):
        with self.assertRaisesRegex(ReadSpecError, 'invalid_timezone'):
            resolve_calendar_zone('Not/A_Real_Zone')
        with patch('home_mcp_server.source_read_bindings.ZoneInfo', side_effect=ZoneInfoNotFoundError):
            with self.assertRaisesRegex(ReadSpecError, 'timezone_unavailable'):
                resolve_calendar_zone('America/New_York')
        for key in ('../UTC', '/UTC', 'UTC\\..', ''):
            with self.assertRaises(ReadSpecError):
                resolve_calendar_zone(key)

    def test_repr_does_not_disclose_source_endpoints_or_secret_reference(self):
        spec = fixture()
        for value in ('upstream-private-source', 'private-reference', 'calendar.example.test', 'Example source'):
            self.assertNotIn(value, repr(spec))


if __name__ == '__main__':
    unittest.main()

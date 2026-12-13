"""Public synthetic bytes only; temporary canonical authority, no real secrets."""
import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
import traceback
import unittest
from unittest.mock import patch
from uuid import UUID

from home_mcp_server.security import mounted_secrets as subject
from home_mcp_server.security.contracts import SecretReference, SecretValue
from home_mcp_server.security.source_access import SourceAccessError
from .test_protected_files import Files, PATH as FIXTURE_PATH
from . import test_source_access as source_fixture


ROOT = '/system/secure'


def reference(**changes):
    return SecretReference(**({'provider': 'mounted-versioned', 'opaque_id': 'synthetic-token',
        'version': 1, 'owner_principal_id': UUID(int=1), 'service_account_id': None} | changes))


def payload(ref):
    return {'provider': ref.provider, 'opaque_id': ref.opaque_id, 'version': ref.version,
        'owner_principal_id': str(ref.owner_principal_id) if ref.owner_principal_id is not None else None,
        'service_account_id': str(ref.service_account_id) if ref.service_account_id is not None else None}


def document(ref=None, *, value=b'public synthetic fixture', active=True):
    return {'schema_version': 1, 'active': active, 'reference': payload(reference() if ref is None else ref),
            'value_base64': base64.b64encode(value).decode('ascii')}


def wire(value):
    return json.dumps(value, separators=(',', ':')).encode()


class MountedSecretsTests(unittest.TestCase):
    def store(self, **changes):
        return subject.MountedVersionedSecretStore(ROOT, **({'enabled': True} | changes))

    def assert_denied(self, store, ref=...):
        with self.assertRaises(subject.MountedSecretError) as caught:
            store.resolve(reference() if ref is ... else ref)
        error = caught.exception
        self.assertEqual(str(error), 'mounted_secret.unavailable')
        self.assertIsNone(error.__cause__)
        self.assertIsNone(error.__context__)
        rendered = ''.join(traceback.format_exception(type(error), error, error.__traceback__))
        for private in (ROOT, 'public synthetic fixture', 'synthetic-token', 'raw-private-error'):
            self.assertNotIn(private, rendered)

    def test_constructor_default_off_and_repr_perform_no_io(self):
        with patch.object(subject, 'read_protected_linux_file') as reader:
            store = subject.MountedVersionedSecretStore(ROOT)
            self.assertNotIn(ROOT, repr(store))
            self.assert_denied(store)
            reader.assert_not_called()
            for enabled in (None, 1, 0, 'true'):
                with self.assertRaises(subject.MountedSecretError):
                    subject.MountedVersionedSecretStore(ROOT, enabled=enabled)
            reader.assert_not_called()

    def test_invalid_roots_fail_before_io(self):
        with patch.object(subject, 'read_protected_linux_file') as reader:
            for root in (None, True, '', '/', 'relative', '//system/secure', ROOT+'/', ROOT+'/../other',
                         ROOT+'/./other', ROOT+'\\other', ROOT+'/a b', ROOT+'\x80', ROOT+'\ud800',
                         '/'+('a'*4026), '/'+('/'.join(['a']*128))):
                with self.subTest(root=repr(root)), self.assertRaises(subject.MountedSecretError):
                    subject.MountedVersionedSecretStore(root, enabled=True)
            reader.assert_not_called()

    def test_filename_is_pure_deterministic_and_full_reference_bound(self):
        ref = reference()
        variations = (ref, replace(ref, opaque_id='other'), replace(ref, version=2),
            replace(ref, owner_principal_id=UUID(int=2)),
            replace(ref, owner_principal_id=None, service_account_id=UUID(int=1)))
        with patch.object(subject, 'read_protected_linux_file') as reader:
            names = [subject.mounted_secret_filename(item) for item in variations]
            self.assertEqual(subject.mounted_secret_filename(ref), names[0])
            self.assertEqual(len(set(names)), len(names))
            for name in names:
                self.assertRegex(name, r'^[0-9a-f]{64}\.json$')
            reader.assert_not_called()

    def test_strict_full_reference_rejects_before_read(self):
        invalids = (None, {}, 'reference', reference(version=True), reference(owner_principal_id=None),
            reference(provider='other'), reference(opaque_id='../path'), reference(opaque_id='a.b'),
            reference(opaque_id='é'), reference(opaque_id='a'*129), reference(version=2**63),
            reference(owner_principal_id=UUID(int=0)), reference(owner_principal_id='not-uuid'))
        with patch.object(subject, 'read_protected_linux_file') as reader:
            for ref in invalids:
                with self.subTest(kind=type(ref).__name__):
                    self.assert_denied(self.store(), ref)
            reader.assert_not_called()

    def test_success_returns_exact_container_without_backend_reveal(self):
        with patch.object(subject, 'read_protected_linux_file', return_value=wire(document())) as reader:
            with patch.object(SecretValue, 'reveal', side_effect=AssertionError('backend must not reveal')):
                result = self.store().resolve(reference())
                self.assertIs(type(result), SecretValue)
            self.assertEqual(result.reveal(), b'public synthetic fixture')
            reader.assert_called_once_with(ROOT+'/'+subject.mounted_secret_filename(reference()), max_bytes=131072)

    def test_service_account_custodian_and_maximum_version_are_exact(self):
        ref = reference(opaque_id='a'*128, version=2**63-1,
                        owner_principal_id=None, service_account_id=UUID(int=2))
        with patch.object(subject, 'read_protected_linux_file', return_value=wire(document(ref))) as reader:
            self.assertIs(type(self.store().resolve(ref)), SecretValue)
            self.assertEqual(reader.call_args.args[0], ROOT+'/'+subject.mounted_secret_filename(ref))

    def test_actual_public_utility_composes_with_synthetic_linux_fds(self):
        raw = wire(document())
        fs = Files(raw)
        path = ROOT+'/'+subject.mounted_secret_filename(reference())
        fs.nodes[path] = fs.nodes.pop(FIXTURE_PATH)
        with fs.installed():
            result = self.store().resolve(reference())
        self.assertEqual(result.reveal(), b'public synthetic fixture')
        self.assertCountEqual(fs.closed, fs.fds)

    def test_fresh_missing_or_faulted_file_never_serves_cached_value(self):
        store = self.store()
        with patch.object(subject, 'read_protected_linux_file', side_effect=[wire(document()),
                OSError('raw-private-error '+ROOT), wire(document())]) as reader:
            store.resolve(reference())
            self.assert_denied(store)
            self.assertIs(type(store.resolve(reference())), SecretValue)
            self.assertEqual(reader.call_count, 3)

    def test_closed_schema_duplicate_float_nonfinite_and_malformed_reject(self):
        invalids = [b'null', b'[]', b'\xff', b'{', b'', b'{"schema_version":1,"schema_version":1}',
                    b'{"active":NaN}', b'{"schema_version":1.0}']
        for changes in ({'schema_version': True}, {'schema_version': 2}, {'active': 1},
                        {'extra': 'forbidden'}, {'reference': {}}, {'value_base64': []}):
            invalids.append(wire(document() | changes))
        missing = document(); del missing['active']; invalids.append(wire(missing))
        duplicate = wire(document()).replace(b'"version":1', b'"version":1,"version":1')
        invalids.append(duplicate)
        for raw in invalids:
            with self.subTest(size=len(raw)), patch.object(subject, 'read_protected_linux_file', return_value=raw):
                self.assert_denied(self.store())

    def test_wire_reference_all_fields_types_and_custodian_must_match(self):
        changes = ({'provider': 'other'}, {'opaque_id': 'other'}, {'version': 2}, {'version': True},
            {'version': 1.0}, {'owner_principal_id': str(UUID(int=2))},
            {'owner_principal_id': UUID(int=1).hex}, {'owner_principal_id': str(UUID(int=0))},
            {'owner_principal_id': None}, {'service_account_id': str(UUID(int=2))}, {'extra': 1})
        for change in changes:
            doc = document(); doc['reference'].update(change)
            with self.subTest(fields=tuple(change)), patch.object(subject, 'read_protected_linux_file', return_value=wire(doc)):
                self.assert_denied(self.store())

    def test_canonical_strict_base64_and_decoded_bounds(self):
        for encoded in ('', 'Zg', 'Zg===', 'Zh==', 'Zg==\n', ' Zg==', 'é', '!!!!', True, None,
                        base64.b64encode(b'x'*65537).decode()):
            with self.subTest(length=len(encoded) if type(encoded) is str else None):
                with patch.object(subject, 'read_protected_linux_file', return_value=wire(document() | {'value_base64': encoded})):
                    self.assert_denied(self.store())
        for size in (1, 65536):
            raw = wire(document(value=b'x'*size))
            with patch.object(subject, 'read_protected_linux_file', return_value=raw):
                self.assertEqual(len(self.store().resolve(reference()).reveal()), size)

    def test_document_maximum_boundary_and_raw_type_are_enforced(self):
        raw = wire(document())
        padded = raw+b' '*(131072-len(raw))
        with patch.object(subject, 'read_protected_linux_file', return_value=padded):
            self.assertIs(type(self.store().resolve(reference())), SecretValue)
        for malformed in (padded+b' ', bytearray(raw), raw.decode()):
            with patch.object(subject, 'read_protected_linux_file', return_value=malformed):
                self.assert_denied(self.store())

    def test_same_version_value_active_or_whitespace_substitution_denies(self):
        original = wire(document())
        for changed in (wire(document(value=b'other fixture')), wire(document(active=False)), original+b' '):
            store = self.store()
            with patch.object(subject, 'read_protected_linux_file', side_effect=[original, changed]):
                store.resolve(reference())
                self.assert_denied(store)

    def test_inactive_version_is_pinned_and_constructs_no_secret_value(self):
        store = self.store()
        with patch.object(subject, 'read_protected_linux_file', side_effect=[wire(document(active=False)), wire(document())]):
            with patch.object(subject, 'SecretValue') as container:
                self.assert_denied(store)
                self.assert_denied(store)
                container.assert_not_called()

    def test_rotation_selects_only_exact_version_without_latest_or_fallback(self):
        store = self.store(); first = reference(); second = replace(first, version=2)
        values = {ROOT+'/'+subject.mounted_secret_filename(ref): wire(document(ref)) for ref in (first, second)}
        with patch.object(subject, 'read_protected_linux_file', side_effect=lambda path, **_: values[path]) as reader:
            store.resolve(first); store.resolve(second)
            del values[ROOT+'/'+subject.mounted_secret_filename(second)]
            self.assert_denied(store, second)
            self.assertEqual(reader.call_count, 3)
            self.assertEqual(reader.call_args.args[0], ROOT+'/'+subject.mounted_secret_filename(second))

    def test_capacity_has_no_eviction_or_extra_unknown_file_read(self):
        refs = [reference(opaque_id='synthetic-'+str(n)) for n in range(1025)]
        values = {ROOT+'/'+subject.mounted_secret_filename(ref): wire(document(ref)) for ref in refs}
        store = self.store()
        with patch.object(subject, 'read_protected_linux_file', side_effect=lambda path, **_: values[path]) as reader:
            for ref in refs[:1024]: store.resolve(ref)
            self.assert_denied(store, refs[1024])
            self.assertEqual(reader.call_count, 1024)
            store.resolve(refs[0])
            self.assertEqual(reader.call_count, 1025)

    def test_concurrent_same_reference_substitution_only_one_value_returns(self):
        store = self.store()
        def resolve(_):
            try: store.resolve(reference()); return True
            except subject.MountedSecretError: return False
        with patch.object(subject, 'read_protected_linux_file', side_effect=[wire(document()), wire(document(value=b'other'))]):
            with ThreadPoolExecutor(max_workers=2) as pool:
                self.assertEqual(sum(pool.map(resolve, range(2))), 1)


class MountedCanonicalIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.fixture = source_fixture.SourceAccessTests(); self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        f = self.fixture
        f.registry.values = [replace(b, account=replace(b.account, credential=replace(b.account.credential,
            provider='mounted-versioned', opaque_id='synthetic-'+str(index)))) for index, b in enumerate(f.bindings)]
        f.calendar, f.ha, f.ungranted = f.registry.values
        f.authority = f.make_authority(secrets=subject.MountedVersionedSecretStore(ROOT, enabled=True))
        self.raw = wire(document(f.calendar.account.credential))

    def test_granted_actor_is_not_custodian_and_durable_audit_precedes_file(self):
        f = self.fixture
        def read(*args, **kwargs):
            with f.store._connect() as connection:
                self.assertEqual(connection.execute("SELECT count(*) FROM audit_events WHERE event_type='resource.authorized'").fetchone()[0], 1)
            return self.raw
        with patch.object(subject, 'read_protected_linux_file', side_effect=read):
            with patch.object(SecretValue, 'reveal', side_effect=AssertionError('no facade reveal')):
                result = f.resolve()
                self.assertIs(type(result), SecretValue)
        self.assertNotEqual(f.context.principal_id, f.calendar.account.credential.owner_principal_id)

    def test_custodian_ungranted_source_and_revoked_session_get_no_file_read(self):
        f = self.fixture
        with patch.object(subject, 'read_protected_linux_file') as reader:
            for binding, context in ((f.calendar, f.custodian), (f.ungranted, f.context)):
                with self.assertRaises(PermissionError): f.resolve(binding, context=context)
            f.revoke()
            with self.assertRaises(PermissionError): f.resolve()
            reader.assert_not_called()

    def test_revocation_during_backend_read_prevents_facade_return(self):
        f = self.fixture
        def read(*args, **kwargs): f.revoke(); return self.raw
        with patch.object(subject, 'read_protected_linux_file', side_effect=read) as reader:
            with self.assertRaises(PermissionError): f.resolve()
            self.assertEqual(reader.call_count, 1)

    def test_binding_drift_during_backend_read_prevents_facade_return(self):
        f = self.fixture
        def read(*args, **kwargs):
            f.change_binding(lambda b: replace(b, binding_version=2))
            return self.raw
        with patch.object(subject, 'read_protected_linux_file', side_effect=read):
            with self.assertRaisesRegex(SourceAccessError, 'binding_changed'): f.resolve()

    def test_cross_custodian_envelope_fails_after_grant_without_value(self):
        f = self.fixture
        wrong = replace(f.calendar.account.credential, owner_principal_id=f.context.principal_id)
        with patch.object(subject, 'read_protected_linux_file', return_value=wire(document(wrong))):
            with self.assertRaisesRegex(SourceAccessError, 'credential_unavailable'): f.resolve()


if __name__ == '__main__':
    unittest.main()

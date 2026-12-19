"""Synthetic documents/IO only. Linux protections are metadata-model tests here."""
from contextlib import ExitStack, contextmanager
from copy import deepcopy
from dataclasses import FrozenInstanceError, asdict, replace
from datetime import datetime, timezone
from enum import Enum
import json
import hashlib
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import UUID

from home_mcp_server.source_read_registry import (
    MAX_DOCUMENT_BYTES, ProtectedReadSpecRegistry, SourceRegistryError, _read_linux_file,
    _runtime_permits,
    ReadSpecDocument, ReadSpecDocumentSnapshot, decode_read_spec_document,
    encode_read_spec_document,
)
from home_mcp_server.security.source_bindings import SourceProvider
from .test_source_read_bindings import fixture


NOW = datetime(2026, 1, 3, tzinfo=timezone.utc)
TARGET = 'home_mcp_server.source_read_registry.'


def _json(value):
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, Enum):
        return value.value
    raise TypeError


def document(generation=1, *, provider=SourceProvider.GOOGLE):
    spec = fixture(provider)
    spec = replace(spec, binding=replace(spec.binding, active=True,
        account=replace(spec.binding.account, active=True, provider_account_key='verified-synthetic-account')))
    value = asdict(spec)
    value['binding_fingerprint'] = spec.fingerprint
    return {'schema_version': 1, 'generation': generation, 'specs': [json.loads(json.dumps(value, default=_json))]}


def wire(value):
    return json.dumps(value, separators=(',', ':')).encode()


def entry(spec):
    value = asdict(spec)
    value['binding_fingerprint'] = spec.fingerprint
    return json.loads(json.dumps(value, default=_json))


def lookup(registry):
    return registry.resolve_spec_current(UUID(int=2), 'calendar', UUID(int=4), now=NOW)


class FakeLinuxFiles:
    """FD operations for exact permission/inode branches, never the host filesystem."""
    def __init__(self, raw=b'{}'):
        self.raw = raw
        self.nodes = {
            '/': self.metadata(stat.S_IFDIR | 0o755, 1, gid=0),
            '/secure': self.metadata(stat.S_IFDIR | 0o750, 2),
            '/secure/spec.json': self.metadata(stat.S_IFREG | 0o640, 3, size=len(raw)),
        }
        self.fds, self.positions, self.closed, self.opens, self.acls = {}, {}, [], [], {}
        self.after_read = None
        self.next_fd = 50

    @staticmethod
    def metadata(mode, inode, *, gid=10001, size=0):
        return SimpleNamespace(st_dev=1, st_ino=inode, st_mode=mode, st_uid=0, st_gid=gid,
            st_nlink=1, st_size=size, st_mtime_ns=10, st_ctime_ns=10)

    def open(self, name, flags, *, dir_fd=None):
        path = '/' if dir_fd is None else self.fds[dir_fd].rstrip('/') + '/' + name
        self.opens.append((path, flags))
        if path not in self.nodes:
            raise FileNotFoundError('synthetic')
        self.next_fd += 1
        self.fds[self.next_fd] = path
        self.positions[self.next_fd] = 0
        return self.next_fd

    def fstat(self, fd):
        return self.nodes[self.fds[fd]]

    def listxattr(self, fd):
        return self.acls.get(self.fds[fd], [])

    def read(self, fd, maximum):
        start = self.positions[fd]
        chunk = self.raw[start:start + maximum]
        self.positions[fd] += len(chunk)
        if chunk and self.after_read:
            callback, self.after_read = self.after_read, None
            callback()
        return chunk

    def close(self, fd):
        self.closed.append(fd)

    @contextmanager
    def installed(self):
        with ExitStack() as stack:
            stack.enter_context(patch(TARGET + 'sys.platform', 'linux'))
            for name, value in {'O_RDONLY': 0, 'O_CLOEXEC': 1, 'O_NOFOLLOW': 2,
                                'O_DIRECTORY': 4, 'O_NONBLOCK': 8}.items():
                stack.enter_context(patch(TARGET + 'os.' + name, value, create=True))
            for name in ('open', 'fstat', 'listxattr', 'read', 'close'):
                stack.enter_context(patch(TARGET + 'os.' + name, getattr(self, name), create=True))
            yield self


class RegistryDocumentTests(unittest.TestCase):
    def test_committed_source_authority_uses_current_spec_before_and_after_secret_port(self):
        from .security.test_source_access import SourceAccessTests
        from home_mcp_server.security.contracts import SecretValue
        from home_mcp_server.security.source_access import SourceAccessError
        from home_mcp_server.source_read_bindings import ReadSpec
        authority_fixture = SourceAccessTests()
        authority_fixture.setUp()
        self.addCleanup(authority_fixture.doCleanups)
        template = fixture()
        binding = replace(authority_fixture.calendar,
            transport_fingerprint=template.transport.fingerprint,
            interpretation_fingerprint=template.interpretation.fingerprint)
        spec = ReadSpec(binding, template.transport, template.interpretation)
        raw = [wire({'schema_version':1,'generation':1,'specs':[entry(spec)]})]
        registry = ProtectedReadSpecRegistry('/secure/spec.json')
        authority = authority_fixture.make_authority(registry=registry)
        with patch(TARGET+'_read_linux_file', side_effect=lambda _: raw[0]) as reader:
            with patch.object(SecretValue, 'reveal', side_effect=AssertionError('Must never reveal')):
                secret = authority.resolve_read_credential(authority_fixture.context, 'calendar', binding.source_id,
                    expected_fingerprint=spec.fingerprint)
                self.assertIs(secret, authority_fixture.secrets.value)
                self.assertEqual(reader.call_count, 2)
                def drift():
                    interpretation = replace(spec.interpretation, label='Rotated label')
                    changed = replace(spec, binding=replace(spec.binding,
                        interpretation_fingerprint=interpretation.fingerprint), interpretation=interpretation)
                    raw[0] = wire({'schema_version':1,'generation':2,'specs':[entry(changed)]})
                authority_fixture.secrets.hook = drift
                with self.assertRaisesRegex(SourceAccessError, 'binding_changed'):
                    authority.resolve_read_credential(authority_fixture.context, 'calendar', binding.source_id,
                        expected_fingerprint=spec.fingerprint)
        self.assertEqual(len(authority_fixture.secrets.calls), 2)
        self.assertNotEqual(authority_fixture.context.principal_id, binding.account.credential.owner_principal_id)

    def test_actual_fresh_document_read_each_gate_same_spec_binding(self):
        raw = wire(document())
        registry = ProtectedReadSpecRegistry('/secure/spec.json')
        with patch(TARGET + '_read_linux_file', return_value=raw) as reader:
            spec = lookup(registry)
            binding = registry.resolve_current(UUID(int=2), 'calendar', UUID(int=4), now=NOW)
        self.assertEqual(reader.call_count, 2)
        self.assertEqual(binding, spec.binding)
        self.assertEqual(spec.calendar_source().owner_principal_id, binding.resource.owner_principal_id)

    def test_synthetic_tempfile_replacement_rotation_removal_no_stale_fallback(self):
        # This tests real file replacement semantics ONLY, not Windows protections.
        with TemporaryDirectory() as directory:
            p = Path(directory) / 'synthetic.json'
            p.write_bytes(wire(document()))
            registry = ProtectedReadSpecRegistry('/secure/spec.json')
            with patch(TARGET + '_read_linux_file', side_effect=lambda _: p.read_bytes()):
                old = lookup(registry)
                changed = document(2)
                changed['specs'][0]['binding']['binding_version'] = 2
                # Recompute through the canonical constructor by using a known spec.
                spec = replace(old, binding=replace(old.binding, binding_version=2))
                changed['specs'][0]['binding_fingerprint'] = spec.fingerprint
                replacement = p.with_suffix('.new')
                replacement.write_bytes(wire(changed)); replacement.replace(p)
                self.assertNotEqual(lookup(registry).fingerprint, old.fingerprint)
                p.write_bytes(wire({'schema_version': 1, 'generation': 3, 'specs': []}))
                with self.assertRaisesRegex(SourceRegistryError, 'source_unavailable'):
                    lookup(registry)
                p.unlink()
                with self.assertRaises(FileNotFoundError):
                    lookup(registry)

    def test_rollback_same_generation_byte_drift_and_fresh_higher_generation(self):
        registry = ProtectedReadSpecRegistry('/secure/spec.json')
        with patch(TARGET + '_read_linux_file', side_effect=[wire(document(2)), wire(document(1)),
                wire(document(2)) + b' ', wire(document(3))]):
            lookup(registry)
            for _ in range(2):
                with self.assertRaisesRegex(SourceRegistryError, 'generation_changed'):
                    lookup(registry)
            lookup(registry)

    def test_credential_rotation_inactive_source_and_no_malformed_fallback(self):
        registry = ProtectedReadSpecRegistry('/secure/spec.json')
        with patch(TARGET + '_read_linux_file', return_value=wire(document())):
            first = lookup(registry)
        account = replace(first.binding.account,
            credential=replace(first.binding.account.credential, version=2), account_version=2)
        rotated = replace(first, binding=replace(first.binding, account=account, binding_version=2))
        inactive = replace(rotated, binding=replace(rotated.binding, active=False))
        raws = [wire({'schema_version':1,'generation':2,'specs':[entry(rotated)]}),
                b'not JSON', wire({'schema_version':1,'generation':3,'specs':[entry(inactive)]})]
        with patch(TARGET + '_read_linux_file', side_effect=raws):
            current = lookup(registry)
            self.assertNotEqual(current.fingerprint, first.fingerprint)
            self.assertEqual(current.binding.account.credential.version, 2)
            for _ in range(2):
                with self.assertRaises(SourceRegistryError):
                    lookup(registry)

    def test_empty_and_maximum_document_bounds_are_not_source_authority(self):
        base = fixture()
        specs = []
        for n in range(64):
            identifier = UUID(int=100+n)
            b = replace(base.binding, source_id=identifier, provider_source_key='synthetic-source-'+str(n),
                        resource=replace(base.binding.resource, resource_id=str(identifier), collection_id=str(identifier)))
            specs.append(entry(replace(base, binding=b)))
        registry = ProtectedReadSpecRegistry('/secure/spec.json')
        for entries in ([], specs):
            with patch(TARGET+'_read_linux_file', return_value=wire({'schema_version':1,'generation':1,'specs':entries})):
                with self.assertRaisesRegex(SourceRegistryError, 'source_unavailable'):
                    lookup(ProtectedReadSpecRegistry('/secure/spec.json'))
        with patch(TARGET+'_read_linux_file', return_value=wire({'schema_version':1,'generation':1,'specs':specs+[specs[0]]})):
            with self.assertRaisesRegex(SourceRegistryError, 'invalid_document'):
                lookup(registry)

    def test_closed_duplicate_nonfinite_float_oversize_and_malformed_reject(self):
        base = document()
        bad = []
        for mutate in (
            lambda d: d.update(extra='forbidden'), lambda d: d.update(generation=True),
            lambda d: d.update(schema_version=True),
            lambda d: d['specs'][0]['binding']['account']['credential'].update(secret_value='forbidden'),
            lambda d: d['specs'][0]['interpretation']['limits'].update(max_gets=True),
            lambda d: d['specs'][0]['binding'].update(binding_version=True),
            lambda d: d['specs'][0]['binding']['account'].update(active=1),
        ):
            d = deepcopy(base); mutate(d); bad.append(wire(d))
        bad += [b'{"schema_version":1,"schema_version":1}', b'{"generation":NaN}',
                b'{"generation":1e9999}', b'{"generation":1.0}', b'\xff', b'[]', b'null',
                b'x' * (MAX_DOCUMENT_BYTES+1)]
        for raw in bad:
            with self.subTest(size=len(raw)), patch(TARGET + '_read_linux_file', return_value=raw):
                with self.assertRaises(SourceRegistryError):
                    lookup(ProtectedReadSpecRegistry('/secure/spec.json'))

    def test_digest_nested_metadata_scope_duplicates_and_invalid_enum_reject(self):
        for mutate in (
            lambda d: d['specs'][0].update(binding_fingerprint='0'*64),
            lambda d: d['specs'][0]['interpretation'].update(label='rotated'),
            lambda d: d['specs'][0]['transport'].update(profile='other'),
            lambda d: d['specs'][0]['binding']['resource'].update(household_id=str(UUID(int=99))),
            lambda d: d['specs'][0]['binding']['resource'].update(sharing_scope='unknown'),
            lambda d: d['specs'].append(deepcopy(d['specs'][0])),
            lambda d: d['specs'][0]['binding'].update(source_id=str(UUID(int=99))),
        ):
            d = document(); mutate(d)
            with patch(TARGET + '_read_linux_file', return_value=wire(d)), self.assertRaises(SourceRegistryError):
                lookup(ProtectedReadSpecRegistry('/secure/spec.json'))

    def test_inactive_foreign_lookup_and_invalid_time_never_returns(self):
        registry = ProtectedReadSpecRegistry('/secure/spec.json')
        with patch(TARGET + '_read_linux_file', return_value=wire(document())):
            for household, audience, source in ((UUID(int=99), 'calendar', UUID(int=4)),
                    (UUID(int=2), 'home_assistant', UUID(int=4))):
                with self.assertRaises(SourceRegistryError):
                    registry.resolve_current(household, audience, source, now=NOW)
        with patch(TARGET + '_read_linux_file') as reader:
            for now in (NOW.replace(tzinfo=None), None, 'not-a-clock'):
                with self.assertRaises(SourceRegistryError):
                    registry.resolve_current(UUID(int=2), 'calendar', UUID(int=4), now=now)
            reader.assert_not_called()

    def test_ha_schema_round_trip_and_non_uuid_aliases_reject(self):
        d = document(provider=SourceProvider.HOME_ASSISTANT)
        with patch(TARGET + '_read_linux_file', return_value=wire(d)):
            spec = ProtectedReadSpecRegistry('/secure/spec.json').resolve_spec_current(
                UUID(int=2), 'home_assistant', UUID(int=4), now=NOW)
        self.assertEqual(spec.interpretation.devices[0].label, 'Example light')
        d['specs'][0]['binding']['source_id'] = UUID(int=4).hex
        with patch(TARGET + '_read_linux_file', return_value=wire(d)), self.assertRaises(SourceRegistryError):
            lookup(ProtectedReadSpecRegistry('/secure/spec.json'))

    def test_fixed_path_validation_redacted_repr_and_unsupported_before_content(self):
        for path in ('relative', '/', '//secure/spec.json', '/secure/../spec.json', '/secure//spec.json'):
            with self.assertRaises(SourceRegistryError):
                ProtectedReadSpecRegistry(path)
        registry = ProtectedReadSpecRegistry('/private/operator-path.json')
        self.assertNotIn('operator-path', repr(registry))
        with patch(TARGET + 'sys.platform', 'win32'), patch(TARGET + 'os.open') as opener:
            with self.assertRaisesRegex(SourceRegistryError, 'platform_unavailable'):
                lookup(registry)
            opener.assert_not_called()


class RegistryEnumerationTests(unittest.TestCase):
    @staticmethod
    def active_spec(number, provider=SourceProvider.GOOGLE, household=UUID(int=2)):
        spec=fixture(provider)
        account=replace(spec.binding.account,account_id=UUID(int=200+number),household_id=household,
                        active=True,provider_account_key='synthetic-verified-account')
        binding=replace(spec.binding,source_id=UUID(int=number),account=account,active=True,
            provider_source_key='synthetic-source-'+str(number),
            resource=replace(spec.binding.resource,household_id=household,resource_id=str(UUID(int=number)),
                             collection_id=str(UUID(int=number))))
        return replace(spec,binding=binding)

    def test_enum_active_household_audience_sorted_and_not_a_grant(self):
        google=self.active_spec(10);cloud=self.active_spec(20,SourceProvider.ICLOUD)
        ha=self.active_spec(4,SourceProvider.HOME_ASSISTANT)
        inactive=self.active_spec(30);inactive=replace(inactive,binding=replace(inactive.binding,active=False))
        disabled=self.active_spec(40);disabled=replace(disabled,binding=replace(disabled.binding,
            active=False,account=replace(disabled.binding.account,active=False)))
        foreign=self.active_spec(50,household=UUID(int=99))
        raw=wire({'schema_version':1,'generation':1,'specs':[entry(s) for s in (cloud,ha,foreign,disabled,google,inactive)]})
        registry=ProtectedReadSpecRegistry('/secure/spec.json')
        with patch(TARGET+'_read_linux_file',return_value=raw) as reader:
            values=registry.enumerate_specs_current(UUID(int=2),'calendar',now=NOW)
            self.assertIs(type(values),tuple)
            self.assertEqual([s.binding.source_id.int for s in values],[10,20])
            self.assertEqual(registry.enumerate_specs_current(UUID(int=2),'home_assistant',now=NOW),(ha,))
            self.assertEqual(registry.resolve_current(UUID(int=2),'calendar',UUID(int=10),now=NOW),google.binding)
        self.assertEqual(reader.call_count,3)

    def test_enum_fresh_bytes_shared_highwater_and_invalid_inputs_before_read(self):
        registry=ProtectedReadSpecRegistry('/secure/spec.json');spec=self.active_spec(10)
        changed=replace(spec,interpretation=replace(spec.interpretation,label='Changed label'),
            binding=replace(spec.binding,interpretation_fingerprint=replace(spec.interpretation,label='Changed label').fingerprint))
        first=wire({'schema_version':1,'generation':1,'specs':[entry(spec)]})
        second=wire({'schema_version':1,'generation':2,'specs':[entry(changed)]})
        with patch(TARGET+'_read_linux_file',side_effect=[first,second,first,b'bad']):
            self.assertEqual(registry.enumerate_specs_current(UUID(int=2),'calendar',now=NOW),(spec,))
            self.assertEqual(registry.enumerate_specs_current(UUID(int=2),'calendar',now=NOW),(changed,))
            with self.assertRaisesRegex(SourceRegistryError,'generation_changed'):
                registry.resolve_current(UUID(int=2),'calendar',UUID(int=10),now=NOW)
            with self.assertRaises(SourceRegistryError):registry.enumerate_specs_current(UUID(int=2),'calendar',now=NOW)
        with patch(TARGET+'_read_linux_file') as reader:
            for household,audience,now in ((str(UUID(int=2)),'calendar',NOW),(UUID(int=0),'calendar',NOW),
                    (UUID(int=2),'ynab',NOW),(UUID(int=2),'calendar',None)):
                with self.assertRaises(SourceRegistryError):registry.enumerate_specs_current(household,audience,now=now)
            reader.assert_not_called()

    def test_current_enumeration_max64_no_clipping_or_stale_fallback(self):
        specs=[self.active_spec(100+n) for n in range(64)]
        registry=ProtectedReadSpecRegistry('/secure/spec.json')
        with patch(TARGET+'_read_linux_file',return_value=wire({'schema_version':1,'generation':1,'specs':[entry(s) for s in specs]})):
            self.assertEqual(len(registry.enumerate_specs_current(UUID(int=2),'calendar',now=NOW)),64)
        with patch(TARGET+'_read_linux_file',return_value=wire({'schema_version':1,'generation':2,'specs':[entry(s) for s in specs]+[entry(specs[0])]})):
            with self.assertRaises(SourceRegistryError):registry.enumerate_specs_current(UUID(int=2),'calendar',now=NOW)


class ProducerDocumentTests(unittest.TestCase):
    def test_complete_roundtrip_all_providers_inactive_foreign_and_shared_account(self):
        google = RegistryEnumerationTests.active_spec(10)
        google = replace(google, binding=replace(google.binding,
            resource=replace(google.binding.resource, owner_principal_id=UUID(int=987))))
        cloud = RegistryEnumerationTests.active_spec(20, SourceProvider.ICLOUD)
        ha = fixture(SourceProvider.HOME_ASSISTANT)
        disabled = RegistryEnumerationTests.active_spec(30)
        disabled = replace(disabled, binding=replace(disabled.binding, active=False,
            account=replace(disabled.binding.account, active=False)))
        foreign = RegistryEnumerationTests.active_spec(50, household=UUID(int=99))
        shared = replace(google, binding=replace(google.binding, source_id=UUID(int=11),
            provider_source_key='another-opaque-calendar', resource=replace(google.binding.resource,
                resource_id=str(UUID(int=11)), collection_id=str(UUID(int=11)))))
        specs = (foreign, disabled, cloud, shared, ha, google)
        doc = decode_read_spec_document(wire({'schema_version':1,'generation':8,
                                             'specs':[entry(s) for s in specs]}))
        self.assertEqual(doc.specs, specs)
        encoded = encode_read_spec_document(doc)
        decoded = decode_read_spec_document(encoded)
        self.assertEqual(decoded.generation, 8)
        self.assertEqual(decoded.specs, tuple(sorted(specs, key=lambda s: str(s.binding.source_id))))
        self.assertIs(decoded.specs[0].binding.account.provider_kind, SourceProvider.HOME_ASSISTANT)
        self.assertIn(disabled, decoded.specs)
        self.assertIn(foreign, decoded.specs)
        self.assertEqual(shared.binding.account, google.binding.account)
        self.assertNotEqual(google.binding.resource.owner_principal_id,
                            google.binding.account.credential.owner_principal_id)
        # The accepted schema embeds accounts only: a source-less account row
        # was never accepted, and must not be silently discarded by the codec.
        extra = {'schema_version':1,'generation':1,'specs':[], 'accounts':[]}
        with self.assertRaises(SourceRegistryError):
            decode_read_spec_document(wire(extra))

    def test_zero_active_sources_preserved_and_models_are_exact_immutable_redacted(self):
        spec = fixture()
        doc = ReadSpecDocument(1, (spec,))
        self.assertEqual(decode_read_spec_document(encode_read_spec_document(doc)), doc)
        self.assertFalse(doc.specs[0].binding.account.active)
        self.assertFalse(doc.specs[0].binding.active)
        snapshot = ReadSpecDocumentSnapshot(doc, 'a'*64)
        for obj, field in ((doc,'generation'), (snapshot,'raw_sha256')):
            with self.assertRaises((FrozenInstanceError, AttributeError)):
                setattr(obj, field, 'changed')
        self.assertNotIn('upstream-private-source', repr(doc))
        self.assertNotIn('aaaa', repr(snapshot))
        for generation, specs in ((True,()),(0,()),(2**63,()),(1,[spec]),(1,('wrong',))):
            with self.subTest(generation=generation), self.assertRaises(SourceRegistryError):
                ReadSpecDocument(generation, specs)
        for value in (None, {'generation':1,'specs':[]}):
            with self.assertRaises(SourceRegistryError): encode_read_spec_document(value)
        for digest in ('A'*64,'a'*63,1):
            with self.assertRaises(SourceRegistryError): ReadSpecDocumentSnapshot(doc, digest)

    def test_encoder_deterministic_lf_unicode_and_exact_output_cap(self):
        spec = fixture()
        interpretation = replace(spec.interpretation, label='Café source')
        spec = replace(spec, interpretation=interpretation,
                       binding=replace(spec.binding, interpretation_fingerprint=interpretation.fingerprint))
        doc = ReadSpecDocument(2, (spec,))
        raw = encode_read_spec_document(doc)
        self.assertIn('Café'.encode(), raw)
        self.assertTrue(raw.endswith(b'\n'))
        self.assertNotIn(b'\r', raw)
        self.assertEqual(raw.count(b'\n'), 1)
        self.assertEqual(encode_read_spec_document(decode_read_spec_document(raw)), raw)
        with patch(TARGET+'MAX_DOCUMENT_BYTES', len(raw)):
            self.assertEqual(encode_read_spec_document(doc), raw)
        with patch(TARGET+'MAX_DOCUMENT_BYTES', len(raw)-1), self.assertRaises(SourceRegistryError):
            encode_read_spec_document(doc)

    def test_public_decoder_reuses_closed_acceptance_and_never_repairs_fingerprints(self):
        original = wire(document())
        bad = [original.replace(b'"generation":1',b'"generation":true'),
               original.replace(b'"generation":1',b'"generation":1.0'),
               original.replace(b'"generation":1',b'"generation":NaN'),
               original.replace(b'"generation":1',b'"generation":1e999'),
               original.replace(b'"generation":1',b'"generation":1,"generation":1'),
               original.replace(b'"label":',b'"label":"duplicate","label":'),
               b'\xff', b'[]', original+b'x', original+b' '*(MAX_DOCUMENT_BYTES+1)]
        changed = document(); changed['specs'][0]['binding_fingerprint'] = '0'*64
        bad.append(wire(changed))
        changed = document(); changed['specs'][0]['binding']['account']['credential']['value'] = 'not-allowed'
        bad.append(wire(changed))
        for raw in bad:
            with self.subTest(size=len(raw)), self.assertRaises(SourceRegistryError):
                decode_read_spec_document(raw)

    def test_existing_global_account_consistency_includes_inactive_copies(self):
        first = fixture()
        second = replace(first, binding=replace(first.binding, source_id=UUID(int=12),
            provider_source_key='other', account=replace(first.binding.account, account_version=2),
            resource=replace(first.binding.resource, resource_id=str(UUID(int=12)), collection_id=str(UUID(int=12)))))
        raw = wire({'schema_version':1,'generation':1,'specs':[entry(first),entry(second)]})
        with self.assertRaises(SourceRegistryError): decode_read_spec_document(raw)
        with self.assertRaises(SourceRegistryError): ReadSpecDocument(1,(first,second))
        with patch(TARGET+'_read_linux_file',return_value=raw), self.assertRaises(SourceRegistryError):
            lookup(ProtectedReadSpecRegistry('/secure/spec.json'))

    def test_max64_complete_and65_rejected_without_truncation(self):
        specs = tuple(RegistryEnumerationTests.active_spec(100+n) for n in range(64))
        self.assertEqual(len(decode_read_spec_document(encode_read_spec_document(ReadSpecDocument(1,specs))).specs),64)
        with self.assertRaises(SourceRegistryError): ReadSpecDocument(1,specs+(specs[0],))
        padded = wire({'schema_version':1,'generation':1,'specs':[]})
        padded += b' '*(MAX_DOCUMENT_BYTES-len(padded))
        self.assertEqual(decode_read_spec_document(padded), ReadSpecDocument(1,()))
        with self.assertRaises(SourceRegistryError): decode_read_spec_document(padded+b' ')

    def test_snapshot_one_read_actual_raw_hash_not_reencoded_hash_and_no_authority(self):
        raw = json.dumps(document(), indent=2).encode()
        registry = ProtectedReadSpecRegistry('/secure/spec.json')
        with patch(TARGET+'_read_linux_file',return_value=raw) as reader:
            snapshot = registry.snapshot_document_current(now=NOW)
        reader.assert_called_once_with('/secure/spec.json')
        self.assertEqual(snapshot.raw_sha256, hashlib.sha256(raw).hexdigest())
        self.assertNotEqual(snapshot.raw_sha256, hashlib.sha256(encode_read_spec_document(snapshot.document)).hexdigest())
        self.assertEqual(snapshot.document.specs[0].binding.source_id, UUID(int=4))

    def test_snapshot_mixed_lookup_highwater_replacement_removal_and_no_fallback(self):
        registry = ProtectedReadSpecRegistry('/secure/spec.json')
        first = wire(document(2)); empty = wire({'schema_version':1,'generation':3,'specs':[]})
        with patch(TARGET+'_read_linux_file',side_effect=[first,wire(document(1)),first+b' ',empty,b'bad',FileNotFoundError()]):
            snapshot = registry.snapshot_document_current(now=NOW)
            self.assertEqual(snapshot.document.generation,2)
            with self.assertRaisesRegex(SourceRegistryError,'generation_changed'): lookup(registry)
            with self.assertRaisesRegex(SourceRegistryError,'generation_changed'):
                registry.snapshot_document_current(now=NOW)
            self.assertEqual(registry.snapshot_document_current(now=NOW).document.specs,())
            with self.assertRaises(SourceRegistryError): registry.snapshot_document_current(now=NOW)
            with self.assertRaises(FileNotFoundError): registry.snapshot_document_current(now=NOW)
        with patch(TARGET+'_read_linux_file',return_value=first):
            with self.assertRaisesRegex(SourceRegistryError,'generation_changed'): lookup(registry)

    def test_snapshot_invalid_clock_and_platform_before_content_constructor_zero_io(self):
        with patch(TARGET+'_read_linux_file') as reader:
            registry = ProtectedReadSpecRegistry('/secure/spec.json')
            reader.assert_not_called()
            for now in (None,NOW.replace(tzinfo=None),'not-a-clock'):
                with self.assertRaises(SourceRegistryError): registry.snapshot_document_current(now=now)
            reader.assert_not_called()
        with patch(TARGET+'sys.platform','win32'), patch(TARGET+'os.open') as opener:
            with self.assertRaisesRegex(SourceRegistryError,'platform_unavailable'):
                registry.snapshot_document_current(now=NOW)
            opener.assert_not_called()


class LinuxFileMetadataTests(unittest.TestCase):
    def test_group_read_traverse_and_inode_verified_full_chain(self):
        fs = FakeLinuxFiles(b'{"example":1}')
        with fs.installed():
            self.assertEqual(_read_linux_file('/secure/spec.json'), fs.raw)
        self.assertEqual(len(fs.opens), 6)
        self.assertEqual(len(fs.closed), 6)
        self.assertTrue(all(flags & 2 for _, flags in fs.opens))  # NOFOLLOW every component.

    def test_readonly_group_layout_and_acl_defaults_fail_closed(self):
        fs = FakeLinuxFiles(b'{}')
        fs.nodes['/secure'].st_mode=stat.S_IFDIR|0o550
        fs.nodes['/secure/spec.json'].st_mode=stat.S_IFREG|0o440
        with fs.installed():
            self.assertEqual(_read_linux_file('/secure/spec.json'), b'{}')
        fs = FakeLinuxFiles();fs.acls['/secure']=['system.posix_acl_default']
        with fs.installed(), self.assertRaises(SourceRegistryError):
            _read_linux_file('/secure/spec.json')

    def test_root_only_not_runtime_readable_and_posix_owner_precedence(self):
        node = FakeLinuxFiles.metadata(stat.S_IFREG | 0o040, 1, gid=10001)
        self.assertFalse(_runtime_permits(node, 4, uid=0, groups=(10001,)))
        self.assertTrue(_runtime_permits(node, 4, uid=10001, groups=(10001,)))
        for path, mode in (('/secure', stat.S_IFDIR | 0o700),
                           ('/secure/spec.json', stat.S_IFREG | 0o600)):
            fs = FakeLinuxFiles();fs.nodes[path].st_mode = mode
            with fs.installed(), self.assertRaisesRegex(SourceRegistryError, 'runtime_unreadable'):
                _read_linux_file('/secure/spec.json')

    def test_permissions_acl_symlink_nonregular_hardlink_owner_and_gid_reject(self):
        variants = [('/secure', 'st_mode', stat.S_IFDIR | 0o770),
            ('/', 'st_mode', stat.S_IFDIR | 0o777),
            ('/secure/spec.json', 'st_mode', stat.S_IFREG | 0o644),
            ('/secure/spec.json', 'st_mode', stat.S_IFLNK | 0o640),
            ('/secure/spec.json', 'st_mode', stat.S_IFIFO | 0o640),
            ('/secure/spec.json', 'st_nlink', 2), ('/secure/spec.json', 'st_uid', 10001),
            ('/secure/spec.json', 'st_gid', 999)]
        for path, name, value in variants:
            fs=FakeLinuxFiles();setattr(fs.nodes[path],name,value)
            with fs.installed(), self.assertRaises(SourceRegistryError):
                _read_linux_file('/secure/spec.json')
        for path in ('/', '/secure', '/secure/spec.json'):
            fs=FakeLinuxFiles();fs.acls[path]=['system.posix_acl_access']
            with fs.installed(), self.assertRaises(SourceRegistryError):
                _read_linux_file('/secure/spec.json')

    def test_file_or_ancestor_replacement_and_growth_during_read_denied(self):
        for path, field in (('/secure/spec.json', 'st_ino'), ('/secure', 'st_ino'),
                            ('/secure/spec.json', 'st_ctime_ns')):
            fs=FakeLinuxFiles(b'{}')
            fs.after_read=lambda path=path,field=field: setattr(fs.nodes[path],field,999)
            with fs.installed(), self.assertRaisesRegex(SourceRegistryError, 'file_changed'):
                _read_linux_file('/secure/spec.json')
        fs=FakeLinuxFiles(b'{}');fs.nodes['/secure/spec.json'].st_size=1
        with fs.installed(), self.assertRaises(SourceRegistryError):
            _read_linux_file('/secure/spec.json')

    def test_missing_oversize_and_acl_inspection_fault_no_content_result(self):
        fs=FakeLinuxFiles();fs.nodes['/secure/spec.json'].st_size=MAX_DOCUMENT_BYTES+1
        with fs.installed(), self.assertRaises(SourceRegistryError):
            _read_linux_file('/secure/spec.json')
        fs=FakeLinuxFiles();del fs.nodes['/secure/spec.json']
        with fs.installed(), self.assertRaisesRegex(SourceRegistryError, 'file_unavailable'):
            _read_linux_file('/secure/spec.json')
        fs=FakeLinuxFiles()
        with fs.installed(), patch(TARGET+'os.listxattr', side_effect=OSError('synthetic ACL unavailable')):
            with self.assertRaisesRegex(SourceRegistryError, 'file_unavailable'):
                _read_linux_file('/secure/spec.json')


if __name__ == '__main__':
    unittest.main()

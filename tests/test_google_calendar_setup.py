"""Actual lease/AESGCM/codec/publication with synthetic POSIX FD operations."""
from dataclasses import replace
from datetime import timedelta
import hashlib
import json
import stat
import unittest
from unittest.mock import patch
from uuid import UUID
from uuid import uuid4

from home_mcp_server import google_calendar_setup as setup
from home_mcp_server.security import google_token_file as tf, protected_files as pf
from home_mcp_server.security.contracts import SecretValue
from home_mcp_server.security.mounted_secrets import mounted_secret_filename
from home_mcp_server import source_read_registry as registry
from tests.security.test_google_token_file import FakePosix, Node, KEY, NOW, SCOPES
from tests.test_source_read_bindings import fixture
from home_mcp_server.integrations.calendar.google_oauth_contracts import (
    GoogleAccountMetadata, CalendarChoice, CalendarChoiceBatch, GoogleCalendarRole,
)


class PublicationPosix(FakePosix):
    def __init__(self):
        super().__init__()
        self.nodes['/sources']=Node(10,stat.S_IFDIR|0o750)
        self.nodes['/bearers']=Node(11,stat.S_IFDIR|0o750)
        self.publication_fault=None;self.after_registry_replace=None

    def stat(self,name,*,dir_fd,follow_symlinks):
        if self.path(name,dir_fd) not in self.nodes:raise FileNotFoundError('public missing fixture file')
        return super().stat(name,dir_fd=dir_fd,follow_symlinks=follow_symlinks)

    def fchmod(self,fd,mode):
        self.fds[fd][1].mode=stat.S_IFREG|mode;self.fds[fd][1].stamp+=1

    def write(self,fd,data):
        path=self.fds[fd][0]
        if self.publication_fault=='zero_bearer' and path.startswith('/bearers/'):
            return 0
        if self.publication_fault=='ack_write' and path.startswith('/vault/.google-token-'):
            raise OSError('PUBLIC_DUMMY_ACK_ERROR')
        return super().write(fd,data)

    def fsync(self,fd):
        path=self.fds[fd][0]
        if self.publication_fault=='bearer_fsync' and path.startswith('/bearers/'):
            raise OSError('PUBLIC_DUMMY_SECRET_ERROR')
        return super().fsync(fd)

    def replace(self,old,new,*,src_dir_fd,dst_dir_fd):
        destination=self.path(new,dst_dir_fd)
        self.log.append(('rename_target',destination))
        super().replace(old,new,src_dir_fd=src_dir_fd,dst_dir_fd=dst_dir_fd)
        if destination=='/sources/current.json':
            if self.after_registry_replace:
                self.after_registry_replace()
            if self.publication_fault=='rename_after':
                raise OSError('PUBLIC_DUMMY_RENAME_ERROR')


class GooglePublicationTests(unittest.TestCase):
    def setUp(self):
        self.fs=PublicationPosix();self.now=NOW
        self.enterContext(patch.object(setup,'os',self.fs))
        self.enterContext(patch.object(tf,'os',self.fs))
        self.enterContext(patch.object(registry,'os',self.fs))
        self.enterContext(patch.object(pf,'os',self.fs))
        self.enterContext(patch.object(setup.sys,'platform','linux'))
        self.enterContext(patch.object(tf,'_flock',side_effect=self.fs.flock))
        self.enterContext(patch.object(tf,'read_protected_linux_file',return_value=KEY))
        self.socket=self.enterContext(patch('socket.socket.connect',side_effect=AssertionError('No network')))
        self.dns=self.enterContext(patch('socket.getaddrinfo',side_effect=AssertionError('No DNS')))
        spec=fixture()
        account=replace(spec.binding.account,active=True,provider_account_key='public-subject',
            credential=replace(spec.binding.account.credential,provider='mounted-versioned',opaque_id='public-bearer'))
        self.spec=replace(spec,binding=replace(spec.binding,active=True,account=account,
            resource=replace(spec.binding.resource,owner_principal_id=UUID(int=999))))
        second=replace(self.spec,binding=replace(self.spec.binding,source_id=UUID(int=5),active=False,
            provider_source_key='public-second-calendar',resource=replace(self.spec.binding.resource,
            resource_id=str(UUID(int=5)),collection_id=str(UUID(int=5)))))
        foreign=replace(self.spec,binding=replace(self.spec.binding,source_id=UUID(int=50),active=False,
            account=replace(account,account_id=UUID(int=60),household_id=UUID(int=99),active=False),
            resource=replace(self.spec.binding.resource,household_id=UUID(int=99),
                             resource_id=str(UUID(int=50)),collection_id=str(UUID(int=50)))))
        self.original=registry.ReadSpecDocument(7,(foreign,second,self.spec))
        self.raw=registry.encode_read_spec_document(self.original)
        self.fs.nodes['/sources/current.json']=Node(12,stat.S_IFREG|0o440,data=self.raw)
        self.identity=tf.GoogleTokenIdentity(account.household_id,account.account_id,
            'public-client.apps.example.invalid','public-subject',SCOPES)
        self.snapshot=registry.ReadSpecDocumentSnapshot(self.original,hashlib.sha256(self.raw).hexdigest())
        self.plan=setup.prepare_refresh_publication(self.snapshot,identity=self.identity,
            published_access_version=1,reserved_access_version=2)
        self.store=tf.GoogleTokenFile('/vault','/keys/public-key',self.identity,enabled=True)
        first=tf.GoogleTokenRecord(1,self.identity,SecretValue(b'public-refresh'),SecretValue(b'public-old-access'),
            NOW,NOW+timedelta(hours=1),tf.TokenPhase.PUBLISH_PENDING,None,1,0,
            tf.PendingAccessPublication(UUID(int=101),1,6,'a'*64,'b'*64))
        with self.store.locked() as lease:
            lease.replace(expected_record_version=None,next_record=first)
            ready=replace(first,record_version=2,phase=tf.TokenPhase.READY,pending=None,published_access_version=1)
            lease.replace(expected_record_version=1,next_record=ready)
            refreshing=replace(ready,record_version=3,phase=tf.TokenPhase.REFRESHING,access_version_highwater=2,
                pending=tf.PendingAccessPublication(UUID(int=102),2,7,self.snapshot.raw_sha256))
            lease.replace(expected_record_version=2,next_record=refreshing)
            pending=replace(refreshing,record_version=4,phase=tf.TokenPhase.PUBLISH_PENDING,
                access_token=SecretValue(b'public-new-access'),
                pending=replace(refreshing.pending,publication_digest=self.plan.registry_sha256))
            lease.replace(expected_record_version=3,next_record=pending)
        self.pending=pending;self.fs.log=[]

    def tearDown(self):
        self.socket.assert_not_called();self.dns.assert_not_called()
        self.assertFalse(self.fs.fds)

    def publish(self,**changes):
        args=dict(registry_path='/sources/current.json',mounted_secret_root='/bearers',
                  expected_identity=self.identity,clock=lambda:self.now,enabled=True)
        args.update(changes)
        with self.store.locked() as lease:return setup.publish_pending(lease,**args)

    def load(self):
        with self.store.locked() as lease:return lease.load()

    def test_publish_real_encrypted_lease_all_account_specs_and_foreign_preserved(self):
        result=self.publish()
        self.assertEqual((result.version,result.generation),(2,8))
        current=registry.decode_read_spec_document(self.fs.nodes['/sources/current.json'].data)
        for old in self.original.specs:
            new=next(s for s in current.specs if s.binding.source_id==old.binding.source_id)
            if old.binding.account.account_id==self.identity.account_id:
                self.assertEqual(new.binding.account.credential.version,2)
                self.assertEqual(new.binding.account.account_version,old.binding.account.account_version+1)
                self.assertEqual(new.binding.binding_version,old.binding.binding_version+1)
                self.assertEqual(new.binding.active,old.binding.active)
                self.assertEqual(new.binding.resource,old.binding.resource)
            else:self.assertEqual(old,new)
        record=self.load();self.assertIs(record.phase,tf.TokenPhase.READY)
        self.assertIsNone(record.pending);self.assertEqual(record.published_access_version,2)
        self.assertNotIn(b'public-new-access',self.fs.nodes['/vault/google-token.json'].data)
        payload=json.loads(self.fs.nodes['/bearers/'+mounted_secret_filename(self.plan.reference)].data)
        self.assertEqual(payload['reference']['version'],2)
        self.assertEqual(self.fs.nodes['/sources/current.json'].data,self.plan.registry_bytes)

    def test_disabled_and_unsupported_platform_before_lease_load_or_writes(self):
        lease=tf.LockedGoogleTokenFile(self.store)
        with patch.object(lease,'load',side_effect=AssertionError('No lease load')):
            with self.assertRaisesRegex(setup.AccessPublicationError,'disabled'):
                setup.publish_pending(lease,registry_path='/sources/current.json',mounted_secret_root='/bearers',
                                      expected_identity=self.identity,clock=lambda:NOW)
            with patch.object(setup.sys,'platform','win32'),self.assertRaisesRegex(setup.AccessPublicationError,'platform_unavailable'):
                setup.publish_pending(lease,registry_path='/sources/current.json',mounted_secret_root='/bearers',
                    expected_identity=self.identity,clock=lambda:NOW,enabled=True)

    def test_expired_future_issued_and_identity_client_scopes_mismatch_before_output(self):
        for instant in (NOW-timedelta(seconds=1),NOW+timedelta(hours=1)):
            self.now=instant
            with self.assertRaisesRegex(setup.AccessPublicationError,'expired'):self.publish()
        self.now=NOW
        for identity in (replace(self.identity,client_id='different-public-client'),
                         replace(self.identity,provider_subject='different-public-subject'),
                         replace(self.identity,approved_scopes=tuple(sorted(('openid','https://www.googleapis.com/auth/calendar.readonly'))))):
            with self.assertRaisesRegex(setup.AccessPublicationError,'record_conflict'):self.publish(expected_identity=identity)
        self.assertFalse(any(p.startswith('/bearers/') for p in self.fs.nodes))
        self.assertEqual(self.fs.nodes['/sources/current.json'].data,self.raw)

    def test_base_digest_or_current_generation_conflict_no_partial_registry(self):
        self.fs.nodes['/sources/current.json'].data=self.raw+b' '
        with self.assertRaisesRegex(setup.AccessPublicationError,'registry_conflict'):self.publish()
        self.assertFalse(any(p.startswith('/bearers/') for p in self.fs.nodes))

    def test_same_existing_exact_bearer_resume_and_different_bytes_never_overwritten(self):
        self.fs.publication_fault='bearer_fsync'
        with self.assertRaises(setup.AccessPublicationError):self.publish()
        path='/bearers/'+mounted_secret_filename(self.plan.reference)
        original=self.fs.nodes[path].data
        self.fs.publication_fault=None
        self.assertEqual(self.publish().version,2)
        self.assertEqual(self.fs.nodes[path].data,original)

    def test_existing_conflicting_filename_rejects_and_retains_original(self):
        path='/bearers/'+mounted_secret_filename(self.plan.reference)
        self.fs.nodes[path]=Node(400,stat.S_IFREG|0o440,data=b'{"public":"conflict"}')
        with self.assertRaisesRegex(setup.AccessPublicationError,'immutable_conflict'):self.publish()
        self.assertEqual(self.fs.nodes[path].data,b'{"public":"conflict"}')
        self.assertEqual(self.fs.nodes['/sources/current.json'].data,self.raw)
        self.assertIs(self.load().phase,tf.TokenPhase.PUBLISH_PENDING)

    def test_crash_after_registry_rename_reconciles_candidate_no_second_registry_write(self):
        self.fs.publication_fault='rename_after'
        with self.assertRaisesRegex(setup.AccessPublicationError,'publication_uncertain'):self.publish()
        self.assertEqual(self.fs.nodes['/sources/current.json'].data,self.plan.registry_bytes)
        self.assertIs(self.load().phase,tf.TokenPhase.PUBLISH_PENDING)
        count=sum(v==('rename_target','/sources/current.json') for v in self.fs.log)
        self.fs.publication_fault=None
        self.assertEqual(self.publish().generation,8)
        self.assertEqual(sum(v==('rename_target','/sources/current.json') for v in self.fs.log),count)

    def test_expiry_after_registry_write_retains_pending_for_operator_attention(self):
        self.fs.after_registry_replace=lambda:setattr(self,'now',NOW+timedelta(hours=1))
        with self.assertRaisesRegex(setup.AccessPublicationError,'access_expired'):self.publish()
        self.assertIs(self.load().phase,tf.TokenPhase.PUBLISH_PENDING)

    def test_zero_bearer_write_never_publishes_or_overwrites_partial_on_retry(self):
        self.fs.publication_fault='zero_bearer'
        with self.assertRaises(setup.AccessPublicationError):self.publish()
        path='/bearers/'+mounted_secret_filename(self.plan.reference)
        self.assertEqual(self.fs.nodes[path].data,b'')
        self.fs.publication_fault=None
        with self.assertRaises(setup.AccessPublicationError):self.publish()
        self.assertEqual(self.fs.nodes['/sources/current.json'].data,self.raw)

    def test_short_writes_complete_and_prior_version_bytes_never_touched(self):
        old='/bearers/'+mounted_secret_filename(self.spec.binding.account.credential)
        self.fs.nodes[old]=Node(700,stat.S_IFREG|0o440,data=b'public-old-immutable-version')
        self.fs.short_write=7
        self.assertEqual(self.publish().version,2)
        self.assertEqual(self.fs.nodes[old].data,b'public-old-immutable-version')

    def test_acknowledgement_failure_recovery_uses_already_published_candidate(self):
        self.fs.publication_fault='ack_write'
        with self.assertRaises(tf.TokenFileError):self.publish()
        self.assertEqual(self.fs.nodes['/sources/current.json'].data,self.plan.registry_bytes)
        self.assertIs(self.load().phase,tf.TokenPhase.PUBLISH_PENDING)
        self.fs.publication_fault=None
        count=sum(v==('rename_target','/sources/current.json') for v in self.fs.log)
        self.assertEqual(self.publish().version,2)
        self.assertEqual(sum(v==('rename_target','/sources/current.json') for v in self.fs.log),count)

    def test_encrypted_pending_wrong_candidate_digest_is_not_repaired(self):
        with self.store.locked() as lease:
            blocked=replace(self.pending,record_version=5,phase=tf.TokenPhase.BLOCKED,
                failure_kind=tf.TokenFailure.AMBIGUOUS)
            lease.replace(expected_record_version=4,next_record=blocked)
            wrong=replace(blocked,record_version=6,phase=tf.TokenPhase.PUBLISH_PENDING,
                failure_kind=None,access_version_highwater=3,
                pending=tf.PendingAccessPublication(UUID(int=103),3,7,self.snapshot.raw_sha256,'0'*64))
            lease.replace(expected_record_version=5,next_record=wrong)
        with self.assertRaisesRegex(setup.AccessPublicationError,'candidate_conflict'):self.publish()
        self.assertFalse(any(p.startswith('/bearers/') for p in self.fs.nodes))
        self.assertEqual(self.fs.nodes['/sources/current.json'].data,self.raw)

    def test_unprotected_parent_or_bearer_symlink_and_no_raw_error_context(self):
        self.fs.nodes['/bearers'].mode=stat.S_IFDIR|0o770
        with self.assertRaises(setup.AccessPublicationError) as got:self.publish()
        self.assertIsNone(got.exception.__context__);self.assertIsNone(got.exception.__cause__)
        self.assertNotIn('/bearers',str(got.exception))
        self.fs.nodes['/bearers'].mode=stat.S_IFDIR|0o750
        path='/bearers/'+mounted_secret_filename(self.plan.reference)
        self.fs.nodes[path]=Node(400,stat.S_IFLNK|0o440,data=b'public')
        with self.assertRaises(setup.AccessPublicationError):self.publish()
        self.assertEqual(self.fs.nodes[path].data,b'public')

    def test_registry_temp_collision_is_not_deleted_and_pending_stays(self):
        original=self.fs.urandom
        self.fs.urandom=lambda n:b'q'*16 if n==16 else original(n)
        path='/sources/.google-source-'+(b'q'*16).hex()
        self.fs.nodes[path]=Node(800,stat.S_IFREG|0o440,data=b'public-preexisting-temp')
        with self.assertRaises(setup.AccessPublicationError):self.publish()
        self.assertEqual(self.fs.nodes[path].data,b'public-preexisting-temp')
        self.assertIs(self.load().phase,tf.TokenPhase.PUBLISH_PENDING)

    def test_pure_plan_rejects_unreserved_versions_unknown_identity_and_initial_creation(self):
        for published,reserved in ((0,1),(1,1),(True,2),(2,3)):
            with self.assertRaises(setup.AccessPublicationError):
                setup.prepare_refresh_publication(self.snapshot,identity=self.identity,
                    published_access_version=published,reserved_access_version=reserved)
        with self.assertRaises(setup.AccessPublicationError):
            setup.prepare_refresh_publication(self.snapshot,identity=replace(self.identity,account_id=UUID(int=9999)),
                published_access_version=1,reserved_access_version=2)
        self.assertEqual(self.fs.nodes['/sources/current.json'].data,self.raw)


class InitialPublicationTests(unittest.TestCase):
    def setUp(self):
        # Reuse ONLY the synthetic existing-registry fixture, not its test cases.
        GooglePublicationTests.setUp(self)
        self.fs.nodes['/operator']=Node(900,stat.S_IFDIR|0o750)
        self.fs.nodes['/newvault']=Node(901,stat.S_IFDIR|0o700)
        self.identity=tf.GoogleTokenIdentity(self.spec.binding.account.household_id,uuid4(),
            'public-client.apps.example.invalid','initial-public-subject',SCOPES)
        self.store=tf.GoogleTokenFile('/newvault','/keys/public-key',self.identity,enabled=True)
        account=GoogleAccountMetadata(self.identity.account_id,self.identity.household_id,self.identity.provider_subject,1)
        self.choices=CalendarChoiceBatch(account,(
            CalendarChoice(account,'first@example.invalid','First calendar','UTC',GoogleCalendarRole.READER),
            CalendarChoice(account,'second@example.invalid','Second calendar','America/New_York',GoogleCalendarRole.OWNER)))
        self.plan=self.make_plan()
        self.profile=setup.ConnectionProfile(self.identity,setup.InitialConnectionCandidate(uuid4(),
            self.original.generation,self.snapshot.raw_sha256,registry.decode_read_spec_document(self.plan.registry_bytes)))
        self.profile_path='/operator/connection.json'
        with self.store.locked() as lease:
            self.profile_hash=setup.write_connection_profile(lease,self.profile,fixed_path=self.profile_path,
                expected_raw_sha256=None,expected_identity=self.identity,enabled=True)

    def tearDown(self):GooglePublicationTests.tearDown(self)

    def make_plan(self,**changes):
        args=dict(identity=self.identity,choices=self.choices,selected_calendar_ids=('first@example.invalid',),
            custodian_principal_id=UUID(int=3),source_sharing_scope=setup.SharingScope.HOUSEHOLD,
            source_owner_principal_id=None,week_start=1,reserved_access_version=1)
        args.update(changes)
        return setup.plan_initial_publication(self.snapshot,**args)

    def save_pending(self):
        p=self.profile.pending_initial
        record=tf.GoogleTokenRecord(1,self.identity,SecretValue(b'public-initial-refresh'),SecretValue(b'public-initial-access'),
            NOW,NOW+timedelta(hours=1),tf.TokenPhase.PUBLISH_PENDING,None,1,0,
            tf.PendingAccessPublication(p.operation_id,1,p.expected_registry_generation,p.expected_registry_digest,self.plan.registry_sha256))
        with self.store.locked() as lease:lease.replace(expected_record_version=None,next_record=record)
        return record

    def publish(self,**changes):
        args=dict(registry_path='/sources/current.json',mounted_secret_root='/bearers',expected_identity=self.identity,
                  clock=lambda:self.now,enabled=True,connection_profile_path=self.profile_path)
        args.update(changes)
        with self.store.locked() as lease:return setup.publish_pending(lease,**args)

    def load(self):
        with self.store.locked() as lease:return lease.load()

    def test_initial_profile_before_encrypted_record_is_not_connected_or_publishable(self):
        loaded=setup.read_connection_profile(self.profile_path,expected_household_id=self.identity.household_id,
            expected_client_id=self.identity.client_id,expected_scopes=SCOPES,enabled=True)
        self.assertEqual(loaded,self.profile)
        self.assertIsNone(self.load())
        with self.assertRaisesRegex(setup.AccessPublicationError,'record_conflict'):self.publish()
        self.assertEqual(self.fs.nodes['/sources/current.json'].data,self.raw)
        with self.store.locked() as lease,self.assertRaises(setup.AccessPublicationError):
            setup.write_connection_profile(lease,self.profile,fixed_path=self.profile_path,
                expected_raw_sha256=self.profile_hash,expected_identity=self.identity,enabled=True)

    def test_initial_publish_preserves_all_old_specs_and_adds_only_inactive_hidden_account(self):
        self.save_pending();result=self.publish()
        self.assertEqual((result.version,result.generation),(1,8))
        candidate=registry.decode_read_spec_document(self.fs.nodes['/sources/current.json'].data)
        for old in self.original.specs:self.assertIn(old,candidate.specs)
        added=[s for s in candidate.specs if s.binding.account.account_id==self.identity.account_id]
        self.assertEqual(len(added),1)
        for s in added:
            self.assertFalse(s.binding.active);self.assertFalse(s.binding.account.active)
            self.assertIs(s.binding.resource.sharing_scope,setup.SharingScope.HOUSEHOLD)
            self.assertIsNone(s.binding.resource.owner_principal_id)
            self.assertEqual(s.binding.source_id.version,4)
            self.assertEqual(s.binding.account.credential.owner_principal_id,UUID(int=3))
        self.assertIs(self.load().phase,tf.TokenPhase.READY)

    def test_cleanup_retains_identity_and_requires_actual_ready_record(self):
        self.save_pending()
        clean=setup.ConnectionProfile(self.identity)
        with self.store.locked() as lease,self.assertRaises(setup.AccessPublicationError):
            setup.write_connection_profile(lease,clean,fixed_path=self.profile_path,
                expected_raw_sha256=self.profile_hash,expected_identity=self.identity,enabled=True)
        self.publish()
        with self.store.locked() as lease:
            digest=setup.write_connection_profile(lease,clean,fixed_path=self.profile_path,
                expected_raw_sha256=self.profile_hash,expected_identity=self.identity,enabled=True)
        self.assertNotEqual(digest,self.profile_hash)
        loaded=setup.read_connection_profile(self.profile_path,expected_household_id=self.identity.household_id,
            expected_client_id=self.identity.client_id,expected_scopes=SCOPES,enabled=True)
        self.assertEqual(loaded.identity,self.identity);self.assertIsNone(loaded.pending_initial)

    def test_profile_codec_closed_schema_duplicates_no_secret_or_path_selectors(self):
        raw=setup.encode_connection_profile(self.profile)
        self.assertEqual(len(raw)<=1_048_576,True)
        self.assertNotIn(b'public-initial-refresh',raw)
        for changed in (raw.replace(b'"schema_version":1',b'"schema_version":1,"schema_version":1'),
                        raw.replace(b'"schema_version":1',b'"schema_version":NaN'),b'\xff',raw+b' '*(1_048_577)):
            with self.assertRaises(setup.AccessPublicationError):
                setup.decode_connection_profile(changed,expected_household_id=self.identity.household_id,
                    expected_client_id=self.identity.client_id,expected_scopes=SCOPES)
        for key in ('token','key_file','client_secret','registry_path'):
            obj=json.loads(raw);obj[key]='public-forbidden'
            with self.assertRaises(setup.AccessPublicationError):
                setup.decode_connection_profile(json.dumps(obj).encode(),expected_household_id=self.identity.household_id,
                    expected_client_id=self.identity.client_id,expected_scopes=SCOPES)
        with self.assertRaises(setup.AccessPublicationError):
            setup.decode_connection_profile(raw,expected_household_id=self.identity.household_id,
                expected_client_id='other-public-client',expected_scopes=SCOPES)

    def test_unknown_duplicate_empty_selection_nonfresh_account_and_scope_rejected(self):
        for selected in ((),('absent@example.invalid',),('first@example.invalid',)*2,('primary',),([],)):
            with self.assertRaises(setup.AccessPublicationError):self.make_plan(selected_calendar_ids=selected)
        with self.assertRaises(setup.AccessPublicationError):
            self.make_plan(source_sharing_scope=setup.SharingScope.PRIVATE)
        with self.assertRaises(setup.AccessPublicationError):self.make_plan(source_owner_principal_id=UUID(int=3))
        with self.assertRaises(setup.AccessPublicationError):
            self.make_plan(identity=replace(self.identity,account_id=UUID(int=3)))
        with self.assertRaises(setup.AccessPublicationError):
            self.make_plan(choices=replace(self.choices,account=replace(self.choices.account,account_version=2),
                choices=tuple(replace(c,account=replace(c.account,account_version=2)) for c in self.choices.choices)))

    def test_fresh_sources_for_explicit_selections_and_complete_source_cap(self):
        plan=self.make_plan(selected_calendar_ids=('first@example.invalid','second@example.invalid'))
        doc=registry.decode_read_spec_document(plan.registry_bytes)
        ids={s.binding.source_id for s in doc.specs if s.binding.account.account_id==self.identity.account_id}
        self.assertEqual(len(ids),2);self.assertFalse(ids&{s.binding.source_id for s in self.original.specs})
        with patch.object(setup,'uuid4',return_value=self.spec.binding.source_id),self.assertRaises(setup.AccessPublicationError):
            self.make_plan()
        extra=[]
        for n in range(64):
            sid=UUID(int=1000+n)
            extra.append(replace(self.spec,binding=replace(self.spec.binding,source_id=sid,
                provider_source_key='public-'+str(n),resource=replace(self.spec.binding.resource,
                    resource_id=str(sid),collection_id=str(sid)))))
        full=registry.ReadSpecDocument(7,tuple(extra))
        self.snapshot=registry.ReadSpecDocumentSnapshot(full,'a'*64)
        with self.assertRaises(registry.SourceRegistryError):self.make_plan()

    def test_orphan_profile_unknown_existing_digest_and_unsupported_are_fail_closed(self):
        original=self.fs.nodes[self.profile_path].data
        with self.store.locked() as lease,self.assertRaises(setup.AccessPublicationError):
            setup.write_connection_profile(lease,self.profile,fixed_path=self.profile_path,
                expected_raw_sha256=None,expected_identity=self.identity,enabled=True)
        self.assertEqual(self.fs.nodes[self.profile_path].data,original)
        with patch.object(setup,'read_protected_linux_file',side_effect=AssertionError('No read')):
            with self.assertRaisesRegex(setup.AccessPublicationError,'disabled'):
                setup.read_connection_profile(self.profile_path,expected_household_id=self.identity.household_id,
                    expected_client_id=self.identity.client_id,expected_scopes=SCOPES)

    def test_pending_digest_and_old_entry_substitution_reject_before_bearer(self):
        self.save_pending()
        profile=json.loads(self.fs.nodes[self.profile_path].data)
        profile['pending_initial']['candidate']['generation']=9
        self.fs.nodes[self.profile_path].data=json.dumps(profile).encode()
        with self.assertRaises(setup.AccessPublicationError):self.publish()
        self.assertFalse(any(p.startswith('/bearers/') for p in self.fs.nodes))

    def test_initial_rename_uncertainty_reconciles_authenticated_candidate_only(self):
        self.save_pending();self.fs.publication_fault='rename_after'
        with self.assertRaisesRegex(setup.AccessPublicationError,'publication_uncertain'):self.publish()
        self.assertIs(self.load().phase,tf.TokenPhase.PUBLISH_PENDING)
        self.fs.publication_fault=None
        count=sum(v==('rename_target','/sources/current.json') for v in self.fs.log)
        self.assertEqual(self.publish().version,1)
        self.assertEqual(sum(v==('rename_target','/sources/current.json') for v in self.fs.log),count)

    def test_initial_expiry_and_missing_descriptor_never_publish(self):
        self.save_pending();self.now=NOW+timedelta(hours=1)
        with self.assertRaisesRegex(setup.AccessPublicationError,'expired'):self.publish()
        self.now=NOW
        with self.assertRaisesRegex(setup.AccessPublicationError,'invalid_profile'):self.publish(connection_profile_path=None)
        self.assertFalse(any(p.startswith('/bearers/') for p in self.fs.nodes))

    def test_restart_profile_identity_must_authenticate_real_encrypted_token_record(self):
        self.save_pending()
        profile=setup.read_connection_profile(self.profile_path,expected_household_id=self.identity.household_id,
            expected_client_id=self.identity.client_id,expected_scopes=SCOPES,enabled=True)
        restarted=tf.GoogleTokenFile('/newvault','/keys/public-key',profile.identity,enabled=True)
        with restarted.locked() as lease:self.assertEqual(lease.load().identity,self.identity)
        altered=replace(profile,identity=replace(profile.identity,provider_subject='public-tampered-sub'))
        self.fs.nodes[self.profile_path].data=setup.encode_connection_profile(altered)
        hint=setup.read_connection_profile(self.profile_path,expected_household_id=self.identity.household_id,
            expected_client_id=self.identity.client_id,expected_scopes=SCOPES,enabled=True)
        bad=tf.GoogleTokenFile('/newvault','/keys/public-key',hint.identity,enabled=True)
        with bad.locked() as lease,self.assertRaises(tf.TokenFileError):lease.load()
        self.assertEqual(self.fs.nodes['/sources/current.json'].data,self.raw)

    def test_matching_pending_digest_cannot_omit_an_existing_foreign_spec(self):
        p=self.profile.pending_initial
        bad=registry.ReadSpecDocument(p.candidate.generation,tuple(s for s in p.candidate.specs
            if s.binding.account.household_id==self.identity.household_id))
        raw=registry.encode_read_spec_document(bad)
        self.plan=setup.AccessPublicationPlan(self.plan.reference,raw,hashlib.sha256(raw).hexdigest())
        self.profile=replace(self.profile,pending_initial=replace(p,candidate=bad))
        self.fs.nodes[self.profile_path].data=setup.encode_connection_profile(self.profile)
        self.save_pending()
        with self.assertRaisesRegex(setup.AccessPublicationError,'candidate_conflict'):self.publish()
        self.assertEqual(self.fs.nodes['/sources/current.json'].data,self.raw)
        self.assertFalse(any(n.startswith('/bearers/') for n in self.fs.nodes))

    def test_matching_pending_digest_cannot_activate_new_sources(self):
        p=self.profile.pending_initial;specs=[]
        for s in p.candidate.specs:
            if s.binding.account.account_id==self.identity.account_id:
                s=replace(s,binding=replace(s.binding,active=True,account=replace(s.binding.account,active=True)))
            specs.append(s)
        bad=registry.ReadSpecDocument(p.candidate.generation,tuple(specs))
        raw=registry.encode_read_spec_document(bad)
        self.plan=setup.AccessPublicationPlan(self.plan.reference,raw,hashlib.sha256(raw).hexdigest())
        self.profile=replace(self.profile,pending_initial=replace(p,candidate=bad))
        self.fs.nodes[self.profile_path].data=setup.encode_connection_profile(self.profile)
        self.save_pending()
        with self.assertRaisesRegex(setup.AccessPublicationError,'candidate_conflict'):self.publish()
        self.assertFalse(any(n.startswith('/bearers/') for n in self.fs.nodes))

    def test_previously_burned_first_reservation_is_not_reused(self):
        first=self.save_pending()
        plan=self.make_plan(reserved_access_version=2)
        p=setup.InitialConnectionCandidate(uuid4(),7,self.snapshot.raw_sha256,registry.decode_read_spec_document(plan.registry_bytes))
        profile=setup.ConnectionProfile(self.identity,p)
        with self.store.locked() as lease:
            blocked=replace(first,record_version=2,phase=tf.TokenPhase.BLOCKED,failure_kind=tf.TokenFailure.AMBIGUOUS)
            lease.replace(expected_record_version=1,next_record=blocked)
            next_record=replace(blocked,record_version=3,phase=tf.TokenPhase.PUBLISH_PENDING,failure_kind=None,
                access_version_highwater=2,pending=tf.PendingAccessPublication(p.operation_id,2,7,self.snapshot.raw_sha256,plan.registry_sha256))
            lease.replace(expected_record_version=2,next_record=next_record)
            setup.write_connection_profile(lease,profile,fixed_path=self.profile_path,
                expected_raw_sha256=self.profile_hash,expected_identity=self.identity,enabled=True)
        self.assertEqual(self.publish().version,2)
        self.assertEqual(self.load().published_access_version,2)

    def test_whole_descriptor_cap_rejects_valid_near_limit_candidate_without_truncation(self):
        template=self.original.specs[0]
        def document(length):
            transport=setup.TransportSpec('public-large-profile',tuple(
                'https://public-'+str(n)+'.example.invalid/'+'x'*length for n in range(8)))
            specs=[]
            for n in range(32):
                sid=UUID(int=2000+n)
                b=replace(template.binding,source_id=sid,provider_source_key='public-large-'+str(n),
                    transport_fingerprint=transport.fingerprint,resource=replace(template.binding.resource,
                        resource_id=str(sid),collection_id=str(sid)))
                specs.append(replace(template,binding=b,transport=transport))
            return registry.ReadSpecDocument(8,tuple(specs))
        low,high=0,4000;best=None;raw=None
        while low<=high:
            middle=(low+high)//2;candidate=document(middle)
            try:encoded=registry.encode_read_spec_document(candidate)
            except registry.SourceRegistryError:high=middle-1
            else:best,raw=candidate,encoded;low=middle+1
        self.assertIsNotNone(best)
        self.assertLess(1_048_576-len(raw),256)
        profile=replace(self.profile,pending_initial=replace(self.profile.pending_initial,candidate=best))
        with self.assertRaisesRegex(setup.AccessPublicationError,'profile_too_large'):
            setup.encode_connection_profile(profile)
        self.assertEqual(self.fs.nodes['/sources/current.json'].data,self.raw)


class ActivationTests(unittest.TestCase):
    # Reuse public dummy setup helpers, not any inherited old test methods.
    make_plan=InitialPublicationTests.make_plan
    save_pending=InitialPublicationTests.save_pending
    publish=InitialPublicationTests.publish
    load=InitialPublicationTests.load

    def setUp(self):
        InitialPublicationTests.setUp(self)
        self.save_pending();self.publish()
        self.activation_raw=self.fs.nodes['/sources/current.json'].data
        self.activation_base=registry.ReadSpecDocumentSnapshot(registry.decode_read_spec_document(self.activation_raw),
            hashlib.sha256(self.activation_raw).hexdigest())
        self.ids=tuple(sorted((s.binding.source_id for s in self.activation_base.document.specs
            if s.binding.account.account_id==self.identity.account_id),key=str))
        self.activation=self.prepare()
        self.token_before=self.fs.nodes['/newvault/google-token.json'].data
        self.bearers_before={p:n.data for p,n in self.fs.nodes.items() if p.startswith('/bearers/')}
        self.fs.log=[]

    def tearDown(self):GooglePublicationTests.tearDown(self)

    def prepare(self,**changes):
        args=dict(identity=self.identity,source_ids=self.ids,published_access_version=1)
        args.update(changes)
        return setup.prepare_calendar_activation(self.activation_base,**args)

    def activate(self,**changes):
        args=dict(registry_path='/sources/current.json',mounted_secret_root='/bearers',
            expected_identity=self.identity,clock=lambda:self.now,enabled=True)
        args.update(changes)
        with self.store.locked() as lease:return setup.publish_calendar_activation(lease,self.activation,**args)

    def test_first_activation_versions_fingerprints_and_exact_foreign_preservation(self):
        candidate=registry.decode_read_spec_document(self.activation.registry_bytes)
        self.assertEqual(candidate.generation,self.activation_base.document.generation+1)
        for before in self.activation_base.document.specs:
            after=next(s for s in candidate.specs if s.binding.source_id==before.binding.source_id)
            if before.binding.account.account_id!=self.identity.account_id:self.assertEqual(before,after);continue
            self.assertTrue(after.binding.active);self.assertTrue(after.binding.account.active)
            self.assertEqual(after.binding.account.account_version,2);self.assertEqual(after.binding.binding_version,2)
            self.assertEqual(after.binding.account.credential,before.binding.account.credential)
            self.assertNotEqual(after.fingerprint,before.fingerprint)
            self.assertEqual(after.interpretation,before.interpretation);self.assertEqual(after.transport,before.transport)

    def test_publish_has_no_token_write_reference_rotation_or_bearer_overwrite(self):
        result=self.activate()
        self.assertEqual((result.version,result.generation),(1,9))
        self.assertEqual(self.fs.nodes['/newvault/google-token.json'].data,self.token_before)
        self.assertEqual({p:n.data for p,n in self.fs.nodes.items() if p.startswith('/bearers/')},self.bearers_before)
        self.assertEqual(self.fs.nodes['/sources/current.json'].data,self.activation.registry_bytes)
        self.assertEqual(self.load().phase,tf.TokenPhase.READY)

    def test_exact_candidate_replay_with_retained_base_is_idempotent(self):
        first=self.activate();renames=sum(e[0]=='rename_target' for e in self.fs.log)
        self.assertEqual(self.activate(),first)
        self.assertEqual(sum(e[0]=='rename_target' for e in self.fs.log),renames)
        self.assertEqual(self.fs.nodes['/newvault/google-token.json'].data,self.token_before)

    def test_active_or_partial_catalogue_never_silently_reenabled(self):
        self.activate();active=registry.decode_read_spec_document(self.fs.nodes['/sources/current.json'].data)
        with self.assertRaises(setup.AccessPublicationError):
            setup.prepare_calendar_activation(registry.ReadSpecDocumentSnapshot(active,self.activation.registry_sha256),
                identity=self.identity,source_ids=self.ids,published_access_version=1)
        for ids in ((),(uuid4(),),self.ids+self.ids):
            with self.assertRaises(setup.AccessPublicationError):self.prepare(source_ids=ids)
        source=next(s for s in self.activation_base.document.specs if s.binding.source_id in self.ids)
        changed=replace(source,binding=replace(source.binding,account=replace(source.binding.account,active=True),active=True))
        doc=replace(self.activation_base.document,specs=tuple(changed if s==source else s for s in self.activation_base.document.specs))
        with self.assertRaises(setup.AccessPublicationError):
            setup.prepare_calendar_activation(registry.ReadSpecDocumentSnapshot(doc,'a'*64),identity=self.identity,
                source_ids=self.ids,published_access_version=1)

    def test_wrong_identity_version_or_candidate_substitution_rejected(self):
        for changes in ({'identity':replace(self.identity,provider_subject='other-public-sub')},
                        {'published_access_version':2}):
            with self.assertRaises(setup.AccessPublicationError):self.prepare(**changes)
        self.activation=replace(self.activation,registry_bytes=b'{}',registry_sha256=hashlib.sha256(b'{}').hexdigest())
        with self.assertRaises(setup.AccessPublicationError):self.activate()
        self.assertEqual(self.fs.nodes['/sources/current.json'].data,self.activation_raw)

    def test_expiry_future_issued_and_disabled_are_before_registry_write(self):
        for now in (NOW+timedelta(hours=2),NOW-timedelta(seconds=1)):
            self.now=now
            with self.assertRaises(setup.AccessPublicationError):self.activate()
            self.assertEqual(self.fs.nodes['/sources/current.json'].data,self.activation_raw)
        with self.assertRaises(setup.AccessPublicationError):self.activate(enabled=False)
        self.assertFalse(any(e[0]=='rename_target' for e in self.fs.log))

    def test_nonready_authenticated_record_rejected_before_write(self):
        old=self.load()
        changed=replace(old,record_version=old.record_version+1,phase=tf.TokenPhase.REFRESHING,access_version_highwater=2,
            pending=tf.PendingAccessPublication(uuid4(),2,8,hashlib.sha256(self.activation_raw).hexdigest()))
        with self.store.locked() as lease:lease.replace(expected_record_version=old.record_version,next_record=changed)
        with self.assertRaises(setup.AccessPublicationError):self.activate()
        self.assertEqual(self.fs.nodes['/sources/current.json'].data,self.activation_raw)

    def test_existing_bearer_payload_tamper_or_missing_never_repaired(self):
        path=next(iter(self.bearers_before));self.fs.nodes[path].data=b'public-conflict'
        with self.assertRaises(setup.AccessPublicationError):self.activate()
        self.assertEqual(self.fs.nodes[path].data,b'public-conflict')
        del self.fs.nodes[path]
        with self.assertRaises(setup.AccessPublicationError):self.activate()
        self.assertNotIn(path,self.fs.nodes)

    def test_base_drift_rejects_preserves_existing_registry(self):
        doc=replace(self.activation_base.document,generation=99)
        raw=registry.encode_read_spec_document(doc);self.fs.nodes['/sources/current.json'].data=raw
        with self.assertRaises(setup.AccessPublicationError):self.activate()
        self.assertEqual(self.fs.nodes['/sources/current.json'].data,raw)

    def test_rename_uncertainty_reconciles_exact_candidate_no_second_replace(self):
        self.fs.publication_fault='rename_after'
        with self.assertRaisesRegex(setup.AccessPublicationError,'activation_uncertain'):self.activate()
        self.assertEqual(self.fs.nodes['/sources/current.json'].data,self.activation.registry_bytes)
        self.fs.publication_fault=None;renames=sum(e[0]=='rename_target' for e in self.fs.log)
        self.assertEqual(self.activate().version,1)
        self.assertEqual(sum(e[0]=='rename_target' for e in self.fs.log),renames)

    def test_late_expiry_after_rename_returns_no_success_and_does_not_change_token(self):
        self.fs.after_registry_replace=lambda:setattr(self,'now',NOW+timedelta(hours=2))
        with self.assertRaisesRegex(setup.AccessPublicationError,'activation_uncertain'):self.activate()
        self.assertEqual(self.fs.nodes['/sources/current.json'].data,self.activation.registry_bytes)
        self.assertEqual(self.fs.nodes['/newvault/google-token.json'].data,self.token_before)

    def test_unsupported_platform_and_unprotected_parent_no_write(self):
        with self.store.locked() as lease:
            with patch.object(setup.sys,'platform','win32'),self.assertRaises(setup.AccessPublicationError):
                setup.publish_calendar_activation(lease,self.activation,registry_path='/sources/current.json',mounted_secret_root='/bearers',
                    expected_identity=self.identity,clock=lambda:self.now,enabled=True)
        self.fs.nodes['/sources'].mode=stat.S_IFDIR|0o777
        with self.assertRaises(Exception):self.activate()
        self.assertEqual(self.fs.nodes['/sources/current.json'].data,self.activation_raw)

    def test_real_refresh_of_inactive_account_then_activation_uses_current_versions(self):
        old=self.load();base=self.activation_base
        refresh_plan=setup.prepare_refresh_publication(base,identity=self.identity,published_access_version=1,reserved_access_version=2)
        refreshing=replace(old,record_version=old.record_version+1,phase=tf.TokenPhase.REFRESHING,access_version_highwater=2,
            pending=tf.PendingAccessPublication(uuid4(),2,base.document.generation,base.raw_sha256))
        with self.store.locked() as lease:
            lease.replace(expected_record_version=old.record_version,next_record=refreshing)
            pending=replace(refreshing,record_version=refreshing.record_version+1,phase=tf.TokenPhase.PUBLISH_PENDING,
                access_token=SecretValue(b'public-refreshed-before-activation'),
                pending=replace(refreshing.pending,publication_digest=refresh_plan.registry_sha256))
            lease.replace(expected_record_version=refreshing.record_version,next_record=pending)
        self.publish()
        raw=self.fs.nodes['/sources/current.json'].data
        base=registry.ReadSpecDocumentSnapshot(registry.decode_read_spec_document(raw),hashlib.sha256(raw).hexdigest())
        self.activation=setup.prepare_calendar_activation(base,identity=self.identity,source_ids=self.ids,published_access_version=2)
        token_before=self.fs.nodes['/newvault/google-token.json'].data
        self.assertEqual(self.activate().version,2)
        active=registry.decode_read_spec_document(self.fs.nodes['/sources/current.json'].data)
        selected=next(s for s in active.specs if s.binding.source_id in self.ids)
        self.assertEqual((selected.binding.account.account_version,selected.binding.binding_version,selected.binding.account.credential.version),(3,3,2))
        self.assertTrue(selected.binding.active)
        self.assertEqual(self.fs.nodes['/newvault/google-token.json'].data,token_before)

    def test_nonfull_current_target_selection_is_rejected_not_truncated(self):
        target=next(s for s in self.activation_base.document.specs if s.binding.source_id in self.ids)
        sid=uuid4()
        extra=replace(target,binding=replace(target.binding,source_id=sid,provider_source_key='extra-public-calendar',
            resource=replace(target.binding.resource,resource_id=str(sid),collection_id=str(sid))))
        doc=replace(self.activation_base.document,specs=self.activation_base.document.specs+(extra,))
        snapshot=registry.ReadSpecDocumentSnapshot(doc,hashlib.sha256(registry.encode_read_spec_document(doc)).hexdigest())
        with self.assertRaises(setup.AccessPublicationError):
            setup.prepare_calendar_activation(snapshot,identity=self.identity,source_ids=self.ids,published_access_version=1)
        both=tuple(sorted(self.ids+(sid,),key=str))
        plan=setup.prepare_calendar_activation(snapshot,identity=self.identity,source_ids=both,published_access_version=1)
        self.assertEqual(len([s for s in registry.decode_read_spec_document(plan.registry_bytes).specs
            if s.binding.account.account_id==self.identity.account_id and s.binding.active]),2)

    def test_expiry_after_last_registry_read_rejects_success(self):
        self.activate()  # exercise exact-candidate replay; no further write expected
        original=registry.ProtectedReadSpecRegistry.snapshot_document_current
        count=0
        def read(instance,**kwargs):
            nonlocal count
            result=original(instance,**kwargs);count+=1
            if count==4:self.now=NOW+timedelta(hours=2)
            return result
        with patch.object(registry.ProtectedReadSpecRegistry,'snapshot_document_current',read):
            with self.assertRaises(setup.AccessPublicationError):self.activate()
        self.assertEqual(count,4)


class ExpiredRecoveryTests(unittest.TestCase):
    publish=GooglePublicationTests.publish
    load=GooglePublicationTests.load

    def setUp(self):
        GooglePublicationTests.setUp(self)
        self.now=NOW+timedelta(hours=2)

    def tearDown(self):GooglePublicationTests.tearDown(self)

    def reconcile(self,**changes):
        args=dict(registry_path='/sources/current.json',mounted_secret_root='/bearers',expected_identity=self.identity,
            clock=lambda:self.now,enabled=True)
        args.update(changes)
        with self.store.locked() as lease:return setup.reconcile_expired_pending(lease,**args)

    def candidate_without_ack(self):
        self.now=NOW;self.fs.publication_fault='ack_write'
        with self.assertRaises(tf.TokenFileError):self.publish()
        self.fs.publication_fault=None;self.now=NOW+timedelta(hours=2)

    def plan_next(self,**changes):
        current=registry.ProtectedReadSpecRegistry('/sources/current.json').snapshot_document_current(now=self.now)
        args=dict(registry_path='/sources/current.json',expected_identity=self.identity,clock=lambda:self.now,enabled=True)
        args.update(changes)
        with self.store.locked() as lease:return setup.prepare_reconsent_publication(lease,current,**args)

    def test_expired_exact_candidate_ack_is_metadata_only_neutral_status(self):
        self.candidate_without_ack();before=self.load()
        source=self.fs.nodes['/sources/current.json'].data;bearers={p:n.data for p,n in self.fs.nodes.items() if p.startswith('/bearers/')}
        result=self.reconcile();after=self.load()
        self.assertIs(result,setup.ExpiredPendingOutcome.EFFECT_RECONCILED)
        self.assertNotIsInstance(result,setup.PublishedAccess)
        self.assertEqual(result.value,'expired_effect_reconciled_new_attempt_required')
        self.assertEqual((after.phase,after.published_access_version,after.access_version_highwater),(tf.TokenPhase.READY,2,2))
        self.assertEqual((after.issued_at,after.expires_at),(before.issued_at,before.expires_at))
        self.assertEqual(after.access_token.reveal(),before.access_token.reveal());self.assertEqual(after.refresh_token.reveal(),before.refresh_token.reveal())
        self.assertEqual(self.fs.nodes['/sources/current.json'].data,source)
        self.assertEqual({p:n.data for p,n in self.fs.nodes.items() if p.startswith('/bearers/')},bearers)
        plan=self.plan_next();self.assertEqual(plan.reference.version,3)
        self.assertTrue(all(s.binding.source_id in {old.binding.source_id for old in self.original.specs}
            for s in registry.decode_read_spec_document(plan.registry_bytes).specs))

    def test_expired_base_burns_reservation_retaining_pending_and_never_publishes(self):
        before=self.load();source=self.fs.nodes['/sources/current.json'].data
        result=self.reconcile();after=self.load()
        self.assertIs(result,setup.ExpiredPendingOutcome.RESERVATION_BURNED)
        self.assertEqual(after.phase,tf.TokenPhase.BLOCKED);self.assertEqual(after.failure_kind,tf.TokenFailure.AMBIGUOUS)
        self.assertEqual(after.pending,before.pending);self.assertEqual(after.published_access_version,1);self.assertEqual(after.access_version_highwater,2)
        self.assertEqual(after.access_token.reveal(),before.access_token.reveal());self.assertEqual(after.expires_at,before.expires_at)
        self.assertEqual(self.fs.nodes['/sources/current.json'].data,source)
        self.assertFalse(any(p.startswith('/bearers/') for p in self.fs.nodes))
        cipher=self.fs.nodes['/vault/google-token.json'].data
        self.assertEqual(self.plan_next().reference.version,3)
        self.assertEqual(self.fs.nodes['/vault/google-token.json'].data,cipher)

    def test_base_matching_orphan_bearer_is_retained_but_conflict_stops(self):
        self.now=NOW;self.fs.publication_fault='bearer_fsync'
        with self.assertRaises(setup.AccessPublicationError):self.publish()
        self.fs.publication_fault=None;self.now=NOW+timedelta(hours=2)
        path=next(p for p in self.fs.nodes if p.startswith('/bearers/'));raw=self.fs.nodes[path].data
        self.fs.nodes[path].data=b'unknown-public-conflict';cipher=self.fs.nodes['/vault/google-token.json'].data
        with self.assertRaises(setup.AccessPublicationError):self.reconcile()
        self.assertEqual(self.fs.nodes['/vault/google-token.json'].data,cipher)
        self.fs.nodes[path].data=raw;self.reconcile();self.assertEqual(self.fs.nodes[path].data,raw)

    def test_candidate_missing_bearer_or_wrong_identity_never_acknowledges(self):
        self.candidate_without_ack();path=next(p for p in self.fs.nodes if p.startswith('/bearers/'))
        del self.fs.nodes[path];cipher=self.fs.nodes['/vault/google-token.json'].data
        with self.assertRaises(setup.AccessPublicationError):self.reconcile()
        with self.assertRaises(setup.AccessPublicationError):self.reconcile(expected_identity=replace(self.identity,provider_subject='wrong-sub'))
        self.assertEqual(self.fs.nodes['/vault/google-token.json'].data,cipher)

    def test_nonexpired_or_neither_registry_or_disabled_returns_attention_without_write(self):
        cipher=self.fs.nodes['/vault/google-token.json'].data;self.now=NOW
        with self.assertRaises(setup.AccessPublicationError):self.reconcile()
        with self.assertRaises(setup.AccessPublicationError):self.reconcile(enabled=False)
        self.now=NOW+timedelta(hours=2)
        self.fs.nodes['/sources/current.json'].data=registry.encode_read_spec_document(replace(self.original,generation=99))
        with self.assertRaises(setup.AccessPublicationError):self.reconcile()
        self.assertEqual(self.fs.nodes['/vault/google-token.json'].data,cipher)

    def test_known_blocked_failure_and_unresolved_pending_cannot_plan_new_attempt(self):
        with self.assertRaises(setup.AccessPublicationError):self.plan_next()
        old=self.load()
        with self.store.locked() as lease:
            blocked=replace(old,record_version=old.record_version+1,phase=tf.TokenPhase.BLOCKED,failure_kind=tf.TokenFailure.INVALID_GRANT)
            lease.replace(expected_record_version=old.record_version,next_record=blocked)
        with self.assertRaises(setup.AccessPublicationError):self.plan_next()
        with self.store.locked() as lease,self.assertRaises(tf.TokenFileError):
            lease.replace(expected_record_version=blocked.record_version,next_record=replace(blocked,record_version=blocked.record_version+1,
                phase=tf.TokenPhase.REFRESHING,failure_kind=None,access_version_highwater=3,
                pending=tf.PendingAccessPublication(uuid4(),3,7,self.snapshot.raw_sha256)))

    def test_expected_snapshot_substitution_and_registry_generation_limit_rejected(self):
        self.reconcile()
        with self.store.locked() as lease,self.assertRaises(setup.AccessPublicationError):
            setup.prepare_reconsent_publication(lease,replace(self.snapshot,raw_sha256='f'*64),registry_path='/sources/current.json',
                expected_identity=self.identity,clock=lambda:self.now,enabled=True)
        self.fs.nodes['/sources/current.json'].data=registry.encode_read_spec_document(replace(self.original,generation=setup.MAX_VERSION))
        with self.assertRaises(setup.AccessPublicationError):self.plan_next()

    def test_wrong_authenticated_pending_digest_on_base_is_not_burned_or_repaired(self):
        old=self.load()
        with self.store.locked() as lease:
            blocked=replace(old,record_version=old.record_version+1,phase=tf.TokenPhase.BLOCKED,failure_kind=tf.TokenFailure.AMBIGUOUS)
            lease.replace(expected_record_version=old.record_version,next_record=blocked)
            wrong=replace(blocked,record_version=blocked.record_version+1,phase=tf.TokenPhase.PUBLISH_PENDING,failure_kind=None,
                access_version_highwater=3,pending=tf.PendingAccessPublication(uuid4(),3,7,self.snapshot.raw_sha256,'f'*64))
            lease.replace(expected_record_version=blocked.record_version,next_record=wrong)
        cipher=self.fs.nodes['/vault/google-token.json'].data
        with self.assertRaises(setup.AccessPublicationError):self.reconcile()
        self.assertEqual(self.fs.nodes['/vault/google-token.json'].data,cipher)


class InitialRecoveryTests(unittest.TestCase):
    make_plan=InitialPublicationTests.make_plan
    save_pending=InitialPublicationTests.save_pending
    publish=InitialPublicationTests.publish
    load=InitialPublicationTests.load

    def setUp(self):
        InitialPublicationTests.setUp(self);self.save_pending();self.now=NOW+timedelta(hours=2)

    def tearDown(self):GooglePublicationTests.tearDown(self)

    def reconcile(self):
        with self.store.locked() as lease:return setup.reconcile_expired_pending(lease,registry_path='/sources/current.json',
            mounted_secret_root='/bearers',expected_identity=self.identity,clock=lambda:self.now,connection_profile_path=self.profile_path,enabled=True)

    def prepare(self,snapshot=None):
        snapshot=snapshot or registry.ProtectedReadSpecRegistry('/sources/current.json').snapshot_document_current(now=self.now)
        with self.store.locked() as lease:return setup.prepare_reconsent_publication(lease,snapshot,registry_path='/sources/current.json',
            expected_identity=self.identity,clock=lambda:self.now,connection_profile_path=self.profile_path,enabled=True)

    def fix_profile(self):
        with self.store.locked() as lease:return setup.reconcile_initial_connection_profile(lease,registry_path='/sources/current.json',
            connection_profile_path=self.profile_path,expected_identity=self.identity,clock=lambda:self.now,enabled=True)

    def new_pending_before_profile(self):
        self.reconcile();plan=self.prepare();old=self.load()
        snapshot=registry.ProtectedReadSpecRegistry('/sources/current.json').snapshot_document_current(now=self.now)
        with self.store.locked() as lease:
            refreshing=replace(old,record_version=old.record_version+1,phase=tf.TokenPhase.REFRESHING,failure_kind=None,
                access_version_highwater=2,pending=tf.PendingAccessPublication(uuid4(),2,snapshot.document.generation,snapshot.raw_sha256))
            lease.replace(expected_record_version=old.record_version,next_record=refreshing)
            pending=replace(refreshing,record_version=refreshing.record_version+1,phase=tf.TokenPhase.PUBLISH_PENDING,
                access_token=SecretValue(b'public-real-new-result-fixture'),issued_at=self.now,expires_at=self.now+timedelta(hours=1),
                pending=replace(refreshing.pending,publication_digest=plan.registry_sha256))
            lease.replace(expected_record_version=refreshing.record_version,next_record=pending)
        return plan

    def test_pub0_base_burn_and_authenticated_template_keep_ids_with_fresh_foreign_rows(self):
        self.reconcile();original=registry.decode_read_spec_document(self.plan.registry_bytes)
        extra=self.original.specs[0];sid=uuid4()
        extra=replace(extra,binding=replace(extra.binding,source_id=sid,provider_source_key='new-public-foreign',
            resource=replace(extra.binding.resource,resource_id=str(sid),collection_id=str(sid))))
        current=replace(self.original,generation=9,specs=self.original.specs+(extra,))
        raw=registry.encode_read_spec_document(current);self.fs.nodes['/sources/current.json'].data=raw
        planned=self.prepare();candidate=registry.decode_read_spec_document(planned.registry_bytes)
        self.assertEqual(planned.reference.version,2);self.assertIn(extra,candidate.specs)
        old=tuple(s for s in original.specs if s.binding.account.account_id==self.identity.account_id)
        new=tuple(s for s in candidate.specs if s.binding.account.account_id==self.identity.account_id)
        self.assertEqual([s.binding.source_id for s in new],[s.binding.source_id for s in old])
        for a,b in zip(old,new):
            self.assertEqual(a.binding.provider_source_key,b.binding.provider_source_key);self.assertEqual(a.interpretation,b.interpretation)
            self.assertEqual(a.binding.resource,b.binding.resource);self.assertFalse(b.binding.active);self.assertEqual(b.binding.account.account_version,1)

    def test_pub0_candidate_ack_keeps_expiry_and_old_activation_still_rejects(self):
        self.now=NOW;original=self.fs.write
        def fail_ack(fd,data):
            if self.fs.fds[fd][0].startswith('/newvault/.google-token-'):raise OSError('public-ack-failure')
            return original(fd,data)
        with patch.object(self.fs,'write',side_effect=fail_ack):
            with self.assertRaises(tf.TokenFileError):self.publish()
        self.now=NOW+timedelta(hours=2)
        self.assertIs(self.reconcile(),setup.ExpiredPendingOutcome.EFFECT_RECONCILED)
        ready=self.load();self.assertEqual(ready.expires_at,NOW+timedelta(hours=1))
        base=registry.ProtectedReadSpecRegistry('/sources/current.json').snapshot_document_current(now=self.now)
        ids=tuple(sorted((s.binding.source_id for s in base.document.specs if s.binding.account.account_id==self.identity.account_id),key=str))
        activation=setup.prepare_calendar_activation(base,identity=self.identity,source_ids=ids,published_access_version=1)
        with self.store.locked() as lease,self.assertRaises(setup.AccessPublicationError):
            setup.publish_calendar_activation(lease,activation,registry_path='/sources/current.json',mounted_secret_root='/bearers',
                expected_identity=self.identity,clock=lambda:self.now,enabled=True)

    def test_crash_new_pending_before_profile_reconstructs_only_matching_digest_and_is_idempotent(self):
        planned=self.new_pending_before_profile();old=self.fs.nodes[self.profile_path].data
        self.assertIs(self.fix_profile(),setup.InitialProfileOutcome.RECONCILED)
        new=self.fs.nodes[self.profile_path].data;self.assertNotEqual(old,new)
        self.assertIs(self.fix_profile(),setup.InitialProfileOutcome.RECONCILED);self.assertEqual(self.fs.nodes[self.profile_path].data,new)
        self.publish();current=registry.decode_read_spec_document(self.fs.nodes['/sources/current.json'].data)
        self.assertEqual(current,registry.decode_read_spec_document(planned.registry_bytes));self.assertEqual(self.load().published_access_version,2)

    def test_pub0_refreshing_without_new_digest_remains_unbound_attention(self):
        self.reconcile();old=self.load();profile=self.fs.nodes[self.profile_path].data
        with self.store.locked() as lease:
            lease.replace(expected_record_version=old.record_version,next_record=replace(old,record_version=old.record_version+1,
                phase=tf.TokenPhase.REFRESHING,failure_kind=None,access_version_highwater=2,
                pending=tf.PendingAccessPublication(uuid4(),2,7,self.snapshot.raw_sha256)))
        with self.assertRaises(setup.AccessPublicationError):self.fix_profile()
        with self.assertRaises(setup.AccessPublicationError):self.prepare()
        self.assertEqual(self.fs.nodes[self.profile_path].data,profile)

    def test_altered_template_or_identity_never_repaired(self):
        self.new_pending_before_profile();old=setup.decode_connection_profile(self.fs.nodes[self.profile_path].data,
            expected_household_id=self.identity.household_id,expected_client_id=self.identity.client_id,expected_scopes=SCOPES)
        doc=old.pending_initial.candidate;target=next(s for s in doc.specs if s.binding.account.account_id==self.identity.account_id)
        changed=replace(target,interpretation=replace(target.interpretation,label='Changed public label'),
            binding=replace(target.binding,interpretation_fingerprint=replace(target.interpretation,label='Changed public label').fingerprint))
        doc=replace(doc,specs=tuple(changed if s==target else s for s in doc.specs))
        self.fs.nodes[self.profile_path].data=setup.encode_connection_profile(replace(old,pending_initial=replace(old.pending_initial,candidate=doc)))
        raw=self.fs.nodes[self.profile_path].data
        with self.assertRaises(setup.AccessPublicationError):self.fix_profile()
        self.assertEqual(self.fs.nodes[self.profile_path].data,raw)

    def test_fresh_base_source_uuid_collision_is_rejected_not_regenerated(self):
        self.reconcile()
        template=registry.decode_read_spec_document(self.plan.registry_bytes)
        selected=next(s for s in template.specs if s.binding.account.account_id==self.identity.account_id)
        extra=self.original.specs[0];sid=selected.binding.source_id
        extra=replace(extra,binding=replace(extra.binding,source_id=sid,provider_source_key='colliding-public-foreign',
            resource=replace(extra.binding.resource,resource_id=str(sid),collection_id=str(sid))))
        doc=replace(self.original,generation=9,specs=self.original.specs+(extra,))
        raw=registry.encode_read_spec_document(doc);self.fs.nodes['/sources/current.json'].data=raw
        with self.assertRaises(setup.AccessPublicationError):self.prepare()
        self.assertEqual(self.fs.nodes['/sources/current.json'].data,raw)

    def test_already_current_new_candidate_rebuilds_profile_without_lost_base_claim(self):
        plan=self.new_pending_before_profile()
        self.fs.nodes['/sources/current.json'].data=plan.registry_bytes
        self.assertIs(self.fix_profile(),setup.InitialProfileOutcome.RECONCILED)
        profile=setup.read_connection_profile(self.profile_path,expected_household_id=self.identity.household_id,
            expected_client_id=self.identity.client_id,expected_scopes=SCOPES,enabled=True)
        self.assertEqual(registry.encode_read_spec_document(profile.pending_initial.candidate),plan.registry_bytes)
        self.assertEqual(self.load().phase,tf.TokenPhase.PUBLISH_PENDING)


if __name__=='__main__':unittest.main(verbosity=2)

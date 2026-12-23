"""Actual operator/SDK/AEAD/publication, public dummy POSIX and lowest wire only."""
from dataclasses import replace
from datetime import timedelta
import hashlib
import json
import logging
import socket
import stat
import subprocess
import sys
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlencode, urlsplit
from uuid import UUID

from home_mcp_server import google_calendar_operator as op, google_calendar_setup as pub, source_read_registry as registry
from home_mcp_server.security import google_token_file as tf, protected_files as pf
from home_mcp_server.security.contracts import SecretValue
from tests.test_google_calendar_setup import PublicationPosix
from tests.security.test_google_token_file import Node, KEY
from tests.test_source_read_bindings import fixture
from tests.integrations.calendar import test_google_setup_flow as flow_fixture


CLIENT = {'installed':{'client_id':'synthetic-client.apps.googleusercontent.com','client_secret':'public-client-secret',
    'auth_uri':'https://accounts.google.com/o/oauth2/auth','token_uri':'https://oauth2.googleapis.com/token'}}
CONFIG = {'schema_version':1,'household_id':str(UUID(int=2)),'custodian_principal_id':str(UUID(int=999)),'week_start':1}


class OperatorPosix(PublicationPosix):
    def lstat(self,path):
        if path not in self.nodes: raise FileNotFoundError()
        return self.info(self.nodes[path])


class CallbackConnection:
    def __init__(self,request): self.request=request; self.reply=b''
    def settimeout(self,value): pass
    def setblocking(self,value): pass
    def recv(self,size,flags=0):
        if flags: return self.request[:size]
        part,self.request=self.request[:size],self.request[size:];return part
    def sendall(self,value): self.reply+=value
    def close(self): pass


class Listener:
    def __init__(self): self.address=None;self.connection=None
    def setsockopt(self,*args): pass
    def bind(self,address): self.address=address
    def getsockname(self): return self.address
    def listen(self,count): pass
    def settimeout(self,value): pass
    def accept(self): return self.connection,('172.18.0.1',12345)
    def close(self): pass


class OperatorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Reuse only the public synthetic RSA/certificate generator, never Flow
        # replacements, account secrets or its old test methods.
        flow_fixture.FlowTests.setUpClass()

    @classmethod
    def tearDownClass(cls): flow_fixture.FlowTests.tearDownClass()

    def setUp(self):
        self.wire = flow_fixture.FlowTests('runTest');self.wire.setUp()
        self.addCleanup(self.wire.doCleanups)
        self.now=self.wire.utc;self.elapsed=0.0
        self.fs=OperatorPosix()
        for module in (op,pub,tf,registry,pf): self.enterContext(patch.object(module,'os',self.fs))
        self.enterContext(patch.object(op.sys,'platform','linux'))
        self.enterContext(patch.object(tf,'_flock',side_effect=self.fs.flock))  # Windows FD model, no native claim
        self.enterContext(patch.object(tf,'read_protected_linux_file',return_value=KEY))
        for name,value in {'CONFIG':'/sources/operator.json','CLIENT':'/sources/client.json',
            'CONNECTION':'/sources/connection.json','TOKENS':'/vault','KEY':'/keys/public-key',
            'REGISTRY':'/sources/current.json','ACCESS':'/bearers'}.items(): self.enterContext(patch.object(op,name,value))
        self.fs.nodes[op.CONFIG]=Node(21,stat.S_IFREG|0o440,data=json.dumps(CONFIG).encode())
        self.fs.nodes[op.CLIENT]=Node(22,stat.S_IFREG|0o440,data=json.dumps(CLIENT).encode())
        self.spec=fixture()
        account=replace(self.spec.binding.account,active=True,provider_account_key='synthetic-sub',
            credential=replace(self.spec.binding.account.credential,provider='mounted-versioned',opaque_id='public-bearer'))
        self.spec=replace(self.spec,binding=replace(self.spec.binding,account=account,active=True))
        self.raw=registry.encode_read_spec_document(registry.ReadSpecDocument(7,(self.spec,)))
        self.fs.nodes[op.REGISTRY]=Node(23,stat.S_IFREG|0o440,data=self.raw)
        self.identity=tf.GoogleTokenIdentity(account.household_id,account.account_id,CLIENT['installed']['client_id'],
            account.provider_account_key,op.SCOPES)
        self.operator=op.GoogleCalendarOperator(enabled=True,clock=lambda:self.elapsed,now=lambda:self.now)
        self.store=tf.GoogleTokenFile(op.TOKENS,op.KEY,self.identity,enabled=True)
        self.wire.profile=replace(self.wire.profile,redirect_uri=op.REDIRECT)

    def tearDown(self):
        self.assertFalse(self.fs.fds)
        self.assertFalse(self.wire.responses)

    def seed_ready(self):
        first=tf.GoogleTokenRecord(1,self.identity,SecretValue(b'public-refresh'),SecretValue(b'public-access'),
            self.now,self.now+timedelta(hours=1),tf.TokenPhase.PUBLISH_PENDING,None,1,0,
            tf.PendingAccessPublication(UUID(int=101),1,6,'a'*64,'b'*64))
        with self.store.locked() as lease:
            lease.replace(expected_record_version=None,next_record=first)
            ready=replace(first,record_version=2,phase=tf.TokenPhase.READY,pending=None,published_access_version=1)
            lease.replace(expected_record_version=1,next_record=ready)
        self.fs.nodes[op.CONNECTION]=Node(24,stat.S_IFREG|0o440,data=pub.encode_connection_profile(pub.ConnectionProfile(self.identity)))
        return ready

    def load(self):
        with self.store.locked() as lease:return lease.load()

    def reply_refresh(self):
        self.wire.responses=[flow_fixture.Response({'access_token':'public-new-access','token_type':'Bearer','expires_in':3600})]

    def test_constructor_and_off_have_zero_protected_or_sdk_work(self):
        self.fs.log=[]
        disabled=op.GoogleCalendarOperator()
        with self.assertRaises(op.GoogleOperatorError): disabled.refresh()
        self.assertEqual(self.fs.log,[]);self.assertEqual(self.wire.connections,[])

    def test_fresh_import_is_sdk_lazy_and_fixed_cli_has_no_path_arguments(self):
        code="import sys; import home_mcp_server.google_calendar_operator as m; assert 'google_auth_oauthlib.flow' not in sys.modules; assert m.main(['refresh','--token','public-dummy'])==2"
        run=subprocess.run([sys.executable,'-B','-W','error','-c',code],capture_output=True,text=True)
        self.assertEqual(run.returncode,0,run.stderr)
        self.assertEqual(run.stdout,'');self.assertNotIn('public-dummy',run.stderr)

    def test_closed_config_and_desktop_client(self):
        for raw in (b'{"schema_version":1,"schema_version":1}',b'{"x":1e999}',b'[]'):
            with self.assertRaises(op.GoogleOperatorError): op.decode_operator_configuration(raw)
        for changed in ({'web':CLIENT['installed']},{'installed':dict(CLIENT['installed'],token_uri='https://example.invalid/token')},
                        {'installed':dict(CLIENT['installed'],client_secret=' bad')},
                        {'installed':dict(CLIENT['installed'],auth_uri=[])},
                        {'installed':dict(CLIENT['installed'],extra='x')}):
            with self.assertRaises(op.GoogleOperatorError): op.decode_desktop_client(json.dumps(changed).encode())
        profile,secret=op.decode_desktop_client(json.dumps(CLIENT).encode())
        self.assertEqual(profile.redirect_uri,op.REDIRECT);self.assertIs(type(secret),SecretValue)
        self.assertNotIn('public-client-secret',repr(secret))

    def test_actual_known_refresh_reserves_before_wire_and_publishes_original_times(self):
        self.seed_ready();old=self.fs.nodes['/vault/google-token.json'].data
        original=self.wire.connect
        def connect(*args,**kwargs):
            self.assertNotEqual(old,self.fs.nodes['/vault/google-token.json'].data)
            return original(*args,**kwargs)
        self.wire.connect=connect  # installed side_effect is bound; replace lowest constructor only
        self.enterContext(patch.object(flow_fixture.wire,'HTTPSConnection',side_effect=connect))
        self.reply_refresh()
        result=self.operator.refresh();record=self.load()
        self.assertEqual(result.access_version,2);self.assertEqual(len(self.wire.connections),1)
        self.assertEqual(record.phase,tf.TokenPhase.READY);self.assertEqual(record.issued_at,self.now)
        self.assertEqual(record.refresh_token.reveal(),b'public-refresh')
        self.assertEqual(record.access_token.reveal(),b'public-new-access')
        doc=registry.decode_read_spec_document(self.fs.nodes[op.REGISTRY].data)
        self.assertEqual(doc.generation,8);self.assertEqual(doc.specs[0].binding.account.credential.version,2)

    def test_preexisting_refreshing_is_blocked_without_post(self):
        ready=self.seed_ready()
        with self.store.locked() as lease:
            lease.replace(expected_record_version=2,next_record=replace(ready,record_version=3,
                phase=tf.TokenPhase.REFRESHING,access_version_highwater=2,
                pending=tf.PendingAccessPublication(UUID(int=333),2,7,hashlib.sha256(self.raw).hexdigest())))
        with self.assertRaises(op.GoogleOperatorError): self.operator.refresh()
        self.assertEqual(self.load().failure_kind,tf.TokenFailure.AMBIGUOUS)
        self.assertEqual(self.wire.connections,[])

    def test_post_failure_remains_ambiguous_and_second_run_never_reposts(self):
        self.seed_ready();self.wire.responses=[flow_fixture.Response({},status=500)]
        with self.assertRaises(Exception):self.operator.refresh()
        self.assertEqual(self.load().phase,tf.TokenPhase.REFRESHING)
        with self.assertRaises(op.GoogleOperatorError):self.operator.refresh()
        self.assertEqual(len(self.wire.connections),1)

    def test_pending_recovery_uses_actual_lease_publisher_without_post(self):
        ready=self.seed_ready();snapshot=registry.ReadSpecDocumentSnapshot(registry.decode_read_spec_document(self.raw),hashlib.sha256(self.raw).hexdigest())
        plan=pub.prepare_refresh_publication(snapshot,identity=self.identity,published_access_version=1,reserved_access_version=2)
        refreshing=replace(ready,record_version=3,phase=tf.TokenPhase.REFRESHING,access_version_highwater=2,
            pending=tf.PendingAccessPublication(UUID(int=333),2,7,snapshot.raw_sha256))
        with self.store.locked() as lease:
            lease.replace(expected_record_version=2,next_record=refreshing)
            lease.replace(expected_record_version=3,next_record=replace(refreshing,record_version=4,phase=tf.TokenPhase.PUBLISH_PENDING,
                pending=replace(refreshing.pending,publication_digest=plan.registry_sha256)))
        self.assertEqual(self.operator.refresh().access_version,2);self.assertEqual(self.wire.connections,[])

    def test_identity_metadata_tampering_never_post(self):
        self.seed_ready()
        profile=pub.ConnectionProfile(replace(self.identity,provider_subject='wrong-subject'))
        self.fs.nodes[op.CONNECTION].data=pub.encode_connection_profile(profile)
        with self.assertRaises(tf.TokenFileError):self.operator.refresh()
        self.assertEqual(self.wire.connections,[])

    def test_ciphertext_tamper_fails_authenticated_load_before_provider(self):
        self.seed_ready();self.fs.nodes['/vault/google-token.json'].data=b'public-corrupt-ciphertext'
        with self.assertRaises(tf.TokenFileError):self.operator.refresh()
        self.assertEqual(self.wire.connections,[])

    def test_immutable_conflict_retains_pending_and_retry_has_zero_new_post(self):
        self.seed_ready();self.reply_refresh()
        from home_mcp_server.security.mounted_secrets import mounted_secret_filename
        ref=replace(self.spec.binding.account.credential,version=2)
        self.fs.nodes['/bearers/'+mounted_secret_filename(ref)]=Node(40,stat.S_IFREG|0o440,data=b'conflicting-public-bearer')
        with self.assertRaises(pub.AccessPublicationError):self.operator.refresh()
        self.assertEqual(self.load().phase,tf.TokenPhase.PUBLISH_PENDING)
        with self.assertRaises(pub.AccessPublicationError):self.operator.refresh()
        self.assertEqual(len(self.wire.connections),1)
        self.assertEqual(self.fs.nodes[op.REGISTRY].data,self.raw)

    def test_expired_pending_recovery_never_posts_or_republishes(self):
        self.seed_ready();self.reply_refresh()
        from home_mcp_server.security.mounted_secrets import mounted_secret_filename
        ref=replace(self.spec.binding.account.credential,version=2)
        self.fs.nodes['/bearers/'+mounted_secret_filename(ref)]=Node(40,stat.S_IFREG|0o440,data=b'conflict')
        with self.assertRaises(pub.AccessPublicationError):self.operator.refresh()
        self.now+=timedelta(hours=3)
        with self.assertRaises(pub.AccessPublicationError):self.operator.refresh()
        self.assertEqual(len(self.wire.connections),1);self.assertEqual(self.load().phase,tf.TokenPhase.PUBLISH_PENDING)

    def test_monotonic_expiry_during_publication_never_acknowledges_ready(self):
        self.seed_ready();self.reply_refresh()
        self.fs.after_registry_replace=lambda:setattr(self,'elapsed',4000.0)
        with self.assertRaises(pub.AccessPublicationError):self.operator.refresh()
        self.assertEqual(self.load().phase,tf.TokenPhase.PUBLISH_PENDING)
        self.assertEqual(len(self.wire.connections),1)
        # Rename already happened; pending reconciles it later, never rollback/CAS.
        self.assertEqual(registry.decode_read_spec_document(self.fs.nodes[op.REGISTRY].data).generation,8)

    def test_async_terminal_adapter_rejected_before_protected_input(self):
        async def adapter(_):return None
        self.fs.log=[]
        with self.assertRaises(op.GoogleOperatorError):self.operator.connect(present_consent=adapter,select_calendars=lambda _:())
        self.assertEqual(self.fs.log,[])

    def test_clock_rollback_rejects_before_next_io(self):
        self.operator._check();self.elapsed=-1
        with self.assertRaises(op.GoogleOperatorError):self.operator.refresh()
        self.assertEqual(self.wire.connections,[])

    def test_orphan_connection_blocks_connect_without_consent(self):
        self.fs.nodes[op.CONNECTION]=Node(25,stat.S_IFREG|0o440,data=b'{}')
        with self.assertRaises(op.GoogleOperatorError):self.operator.connect(present_consent=lambda _:self.fail(),select_calendars=lambda _:self.fail())
        self.assertEqual(self.wire.connections,[])

    def test_real_callback_flow_initial_publication_is_inactive_and_keeps_foreign(self):
        # Actual callback/Flow/OIDC/SDK. Only socket accept/recv and HTTPS wire are synthetic.
        self.spec=replace(self.spec,binding=replace(self.spec.binding,
            account=replace(self.spec.binding.account,provider_account_key='foreign-subject')))
        self.fs.nodes[op.REGISTRY].data=registry.encode_read_spec_document(registry.ReadSpecDocument(7,(self.spec,)))
        listener=Listener()
        def present(url):
            self.assertEqual(listener.address,('0.0.0.0',8765))
            params={k:v[0] for k,v in parse_qs(urlsplit(url).query).items()}
            self.wire.replies(params,pages=[{'kind':'calendar#calendarList','items':[
                {'id':'public-calendar','summary':'Public calendar','timeZone':'UTC','accessRole':'reader'}]}])
            query=urlencode({'state':params['state'],'code':'synthetic-code','iss':'https://accounts.google.com'})
            listener.connection=CallbackConnection(('GET /oauth/callback?'+query+' HTTP/1.1\r\nHost: 127.0.0.1:8765\r\n\r\n').encode())
        with patch('socket.socket',return_value=listener):
            result=self.operator.connect(present_consent=present,select_calendars=lambda batch:tuple(c.provider_calendar_id for c in batch.choices))
        self.assertEqual(result.access_version,1);self.assertNotIn('ready',result.state)
        doc=registry.decode_read_spec_document(self.fs.nodes[op.REGISTRY].data)
        self.assertIn(self.spec,doc.specs)
        new=tuple(s for s in doc.specs if s.binding.source_id!=self.spec.binding.source_id)
        self.assertEqual(len(new),1);self.assertFalse(new[0].binding.active);self.assertFalse(new[0].binding.account.active)
        self.assertIsNone(new[0].binding.resource.owner_principal_id)
        self.assertEqual(len(self.wire.connections),3)
        self.assertIn(b'Cache-Control: no-store',listener.connection.reply)


from tests.security import test_google_operator_provision as provision_fixture
from tests.security import test_calendar_settings as settings_fixture
from home_mcp_server.security import google_operator_provision as provision
from home_mcp_server.security import calendar_access as access
from home_mcp_server.security.factory_config import load_factory_config
from home_mcp_server.integrations.calendar.google_oauth_contracts import GoogleAccountMetadata,CalendarChoice,CalendarChoiceBatch,GoogleCalendarRole
from datetime import datetime,timezone
from uuid import uuid4
import tempfile
from pathlib import Path


class SetupPosix(provision_fixture.OperatorPosix):
    def lstat(self,path):
        if path not in self.nodes:raise FileNotFoundError()
        return self.info(self.nodes[path])
    def link(self,old,new,*,src_dir_fd,dst_dir_fd,follow_symlinks):
        destination=self.path(new,dst_dir_fd)
        if destination in self.nodes:raise FileExistsError()
        node=self.nodes[self.path(old,src_dir_fd)];node.links+=1;self.nodes[destination]=node
    def unlink(self,name,*,dir_fd):
        path=self.path(name,dir_fd)
        if path not in self.nodes:raise FileNotFoundError()
        self.nodes[path].links-=1;del self.nodes[path]


class OperatorSetupTests(unittest.TestCase):
    def setUp(self):
        self.old_logging=logging.root.manager.disable;logging.disable(sys.maxsize)
        self.addCleanup(logging.disable,self.old_logging)
        self.fs=SetupPosix()
        for module in (op,pub,tf,registry,pf,provision):self.enterContext(patch.object(module,'os',self.fs))
        self.enterContext(patch.object(op.sys,'platform','linux'))
        self.enterContext(patch.object(tf,'_flock',side_effect=self.fs.flock))
        self.socket=self.enterContext(patch('socket.socket.connect',side_effect=AssertionError('No outbound sockets')))
        self.dns=self.enterContext(patch('socket.getaddrinfo',side_effect=AssertionError('No DNS')))
        self.payload=settings_fixture.payload()
        self.fs.nodes[op.POLICY_INPUT]=Node(250,stat.S_IFREG|0o644,gid=0,data=json.dumps(self.payload).encode())
        self.now=datetime.now(timezone.utc);self.operator=op.GoogleCalendarOperator(enabled=True,clock=lambda:1.0,now=lambda:self.now)

    def tearDown(self):
        self.socket.assert_not_called();self.dns.assert_not_called();self.assertFalse(self.fs.fds)

    def initialize(self):return self.operator.initialize(select_custodian=lambda members:members[0].principal_id)

    def seed_connection(self):
        self.initialize();config=op.decode_operator_configuration(self.fs.nodes[op.CONFIG].data)
        profile,_=op.decode_desktop_client(self.fs.nodes[op.CLIENT].data)
        self.identity=tf.GoogleTokenIdentity(config.household_id,uuid4(),profile.client_id,'public-verified-fixture-sub',op.SCOPES)
        self.store=tf.GoogleTokenFile(op.TOKENS,op.KEY,self.identity,enabled=True)
        snapshot=registry.ProtectedReadSpecRegistry(op.REGISTRY).snapshot_document_current(now=self.now)
        account=GoogleAccountMetadata(self.identity.account_id,self.identity.household_id,self.identity.provider_subject,1)
        choices=CalendarChoiceBatch(account,(CalendarChoice(account,'public-selected@example.invalid','Selected calendar','UTC',GoogleCalendarRole.READER),))
        plan=pub.plan_initial_publication(snapshot,identity=self.identity,choices=choices,selected_calendar_ids=('public-selected@example.invalid',),
            custodian_principal_id=config.custodian_principal_id,source_sharing_scope=pub.SharingScope.HOUSEHOLD,
            source_owner_principal_id=None,week_start=1)
        pending=tf.PendingAccessPublication(uuid4(),1,snapshot.document.generation,snapshot.raw_sha256,plan.registry_sha256)
        connection=pub.ConnectionProfile(self.identity,pub.InitialConnectionCandidate(pending.operation_id,snapshot.document.generation,
            snapshot.raw_sha256,registry.decode_read_spec_document(plan.registry_bytes)))
        with self.store.locked() as lease:
            pub.write_connection_profile(lease,connection,fixed_path=op.CONNECTION,expected_raw_sha256=None,expected_identity=self.identity,enabled=True)
            record=tf.GoogleTokenRecord(1,self.identity,SecretValue(b'public-refresh-fixture'),SecretValue(b'public-access-fixture'),
                self.now,self.now+timedelta(hours=1),tf.TokenPhase.PUBLISH_PENDING,None,1,0,pending)
            lease.replace(expected_record_version=None,next_record=record)
            pub.publish_pending(lease,registry_path=op.REGISTRY,mounted_secret_root=op.ACCESS,expected_identity=self.identity,
                clock=lambda:self.now,enabled=True,connection_profile_path=op.CONNECTION)

    def choices(self,members,catalogue):
        return tuple(access.CalendarAccessRow(m.principal_id,s.binding.source_id,s.binding.provider_source_key,
            access.CalendarAccessLevel.TITLES,access.CalendarAccessLevel.HIDDEN) for m in members for s in catalogue)

    def test_actual_initialize_bootstrap_and_member_uuid_selection(self):
        result=self.initialize();self.assertEqual(result.state,'storage_initialized_connection_not_verified')
        configured=op.decode_operator_configuration(self.fs.nodes[op.CONFIG].data)
        self.assertEqual(configured.household_id,UUID(self.payload['household']['id']))
        self.assertEqual(str(configured.custodian_principal_id),self.payload['members'][0]['principal_id'])
        self.assertEqual(len(self.fs.nodes[op.KEY].data),32)
        self.assertEqual(registry.decode_read_spec_document(self.fs.nodes[op.REGISTRY].data).specs,())

    def test_initialize_is_disabled_by_default_and_repeat_keeps_all_bytes(self):
        before=dict(self.fs.nodes)
        with self.assertRaises(op.GoogleOperatorError):op.GoogleCalendarOperator().initialize(select_custodian=lambda _:self.fail())
        self.assertEqual(self.fs.nodes,before)
        self.initialize();content={p:n.data for p,n in self.fs.nodes.items()}
        self.operator.initialize(select_custodian=lambda _:self.fail('Existing valid config must not reprompt'))
        self.assertEqual({p:n.data for p,n in self.fs.nodes.items()},content)

    def test_initialize_unknown_config_or_nonmember_fails_without_overwrite(self):
        with self.assertRaises(op.GoogleOperatorError):self.operator.initialize(select_custodian=lambda _:uuid4())
        self.assertNotIn(op.KEY,self.fs.nodes)
        self.initialize();self.fs.nodes[op.CONFIG].data=b'{}'
        with self.assertRaises(op.GoogleOperatorError):self.initialize()
        self.assertEqual(self.fs.nodes[op.CONFIG].data,b'{}')

    def test_actual_prepare_uses_active_catalogue_and_real_policy_compiler(self):
        self.seed_connection();raw=self.fs.nodes[op.REGISTRY].data;token=self.fs.nodes[op.TOKENS+'/google-token.json'].data
        result=self.operator.prepare_sharing(select_rows=self.choices)
        self.assertEqual(result.state,'sharing_prepared_NOT_applied')
        review=op._decode_sharing_review(self.fs.nodes[op.REVIEW].data)
        self.assertEqual(review['registry_change']['state'],'activate')
        candidate=registry.decode_read_spec_document(op._metadata_bytes(review['registry_change']['document']))
        self.assertTrue(all(s.binding.active and s.binding.account.active for s in candidate.specs))
        self.assertEqual(self.fs.nodes[op.REGISTRY].data,raw);self.assertEqual(self.fs.nodes[op.TOKENS+'/google-token.json'].data,token)
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/'policy.json';path.write_bytes(op._metadata_bytes(review['candidate_policy']))
            policy=load_factory_config(path)
            self.assertEqual(policy.policy.version,2);self.assertEqual(len(policy.descriptors.list()),5)
        self.assertEqual({r['normal'] for r in review['rows']},{'titles'})
        self.assertNotIn(b'public-refresh-fixture',self.fs.nodes[op.REVIEW].data)
        self.assertNotIn(b'public-access-fixture',self.fs.nodes[op.REVIEW].data)

    def test_prepare_idempotent_and_stale_policy_plan_can_be_reprepared(self):
        self.seed_connection();self.operator.prepare_sharing(select_rows=self.choices);first=self.fs.nodes[op.REVIEW].data
        self.operator.prepare_sharing(select_rows=self.choices);self.assertEqual(self.fs.nodes[op.REVIEW].data,first)
        self.payload['household']['policy_version']=2;self.fs.nodes[op.POLICY_INPUT].data=json.dumps(self.payload).encode()
        self.operator.prepare_sharing(select_rows=lambda *_:())
        new=op._decode_sharing_review(self.fs.nodes[op.REVIEW].data)
        self.assertNotEqual(self.fs.nodes[op.REVIEW].data,first)
        self.assertEqual(new['candidate_policy']['household']['policy_version'],3)
        self.assertTrue(all(r['normal']=='hidden' for r in new['rows']))

    def test_prepare_expired_access_is_explicit_need_refresh_without_artifact(self):
        self.seed_connection();self.now+=timedelta(hours=2)
        with self.assertRaisesRegex(op.GoogleOperatorError,'need_refresh'):self.operator.prepare_sharing(select_rows=self.choices)
        self.assertNotIn(op.REVIEW,self.fs.nodes)

    def test_wrong_identity_unknown_schema_and_artifact_drift_are_not_overwritten(self):
        self.seed_connection();self.operator.prepare_sharing(select_rows=self.choices)
        self.fs.nodes[op.REVIEW].data=b'{}'
        with self.assertRaises(op.GoogleOperatorError):self.operator.prepare_sharing(select_rows=self.choices)
        self.assertEqual(self.fs.nodes[op.REVIEW].data,b'{}')

    def test_already_active_noncanonical_registry_is_no_change(self):
        self.seed_connection();self.operator.prepare_sharing(select_rows=self.choices)
        review=op._decode_sharing_review(self.fs.nodes[op.REVIEW].data)
        raw=json.dumps(review['registry_change']['document'],indent=2).encode()
        self.fs.nodes[op.REGISTRY].data=raw
        self.operator.prepare_sharing(select_rows=self.choices)
        next_review=op._decode_sharing_review(self.fs.nodes[op.REVIEW].data)
        self.assertEqual(next_review['registry_change'],{'state':'no_change','document':None,'sha256':hashlib.sha256(raw).hexdigest()})
        self.assertEqual(self.fs.nodes[op.REGISTRY].data,raw)

    def test_policy_or_artifact_drift_during_prompt_never_overwritten(self):
        self.seed_connection()
        def drift(members,catalogue):
            self.fs.nodes[op.POLICY_INPUT].data+=b' '
            return self.choices(members,catalogue)
        with self.assertRaises(op.GoogleOperatorError):self.operator.prepare_sharing(select_rows=drift)
        self.assertNotIn(op.REVIEW,self.fs.nodes)
        self.operator.prepare_sharing(select_rows=self.choices)
        def artifact_drift(members,catalogue):
            self.fs.nodes[op.REVIEW].data=b'public-concurrent-change'
            return self.choices(members,catalogue)
        with self.assertRaises(op.GoogleOperatorError):self.operator.prepare_sharing(select_rows=artifact_drift)
        self.assertEqual(self.fs.nodes[op.REVIEW].data,b'public-concurrent-change')

    def test_private_above_normal_and_review_grant_mismatch_rejected(self):
        self.seed_connection()
        def invalid(members,catalogue):
            m,s=members[0],catalogue[0]
            return (access.CalendarAccessRow(m.principal_id,s.binding.source_id,s.binding.provider_source_key,
                access.CalendarAccessLevel.BUSY,access.CalendarAccessLevel.DETAILS),)
        with self.assertRaises(access.CalendarAccessError):self.operator.prepare_sharing(select_rows=invalid)
        self.assertNotIn(op.REVIEW,self.fs.nodes)
        self.operator.prepare_sharing(select_rows=self.choices)
        review=op._decode_sharing_review(self.fs.nodes[op.REVIEW].data)
        review['rows'][0]['normal']='hidden'
        with self.assertRaises(op.GoogleOperatorError):op._decode_sharing_review(op._metadata_bytes(review))

    def test_cli_displays_only_fixed_connection_codes(self):
        import io
        for message in ("calendar.callback_calendars_rejected","calendar.callback_PRIVATE",
                        "calendar.callback_exchange_rejected PRIVATE"):
            err=io.StringIO()
            with patch.object(op.GoogleCalendarOperator,'connect',side_effect=op.CalendarError(message)), patch('sys.stderr',err):
                self.assertEqual(op.main(['connect']),1)
            self.assertNotIn("PRIVATE",err.getvalue())
            if message=="calendar.callback_calendars_rejected":
                self.assertEqual(err.getvalue().strip(),"Home Calendar setup code: CALENDARS_REJECTED")
            else:
                self.assertNotIn("setup code:",err.getvalue())

    def test_real_cli_initialize_and_prepare_prompts_only_human_choices(self):
        import io
        for key in (30, 40, 50):
            member=settings_fixture.member(UUID(int=key))
            self.payload['members'].append(dict(self.payload['members'][0],
                principal_id=str(member.principal_id),membership_id=str(member.membership_id),
                login=member.login,tailscale_login=member.tailscale_login,tailscale_subject=member.tailscale_subject))
        self.fs.nodes[op.POLICY_INPUT].data=json.dumps(self.payload).encode()
        out=io.StringIO()
        with patch('builtins.input',return_value='1'),patch('sys.stdout',out):
            self.assertEqual(op.main(['initialize']),0)
        self.assertIn('storage_initialized_connection_not_verified',out.getvalue())
        self.seed_connection();out=io.StringIO()
        with patch('builtins.input',side_effect=['1,3','PREPARE']),patch('sys.stdout',out):
            self.assertEqual(op.main(['prepare-sharing']),0)
        self.assertEqual(out.getvalue().count('Parent | '),2)
        self.assertEqual(out.getvalue().count('Kid | '),3)
        self.assertIn('sharing_prepared_NOT_applied',out.getvalue())
        self.assertNotIn('public-refresh-fixture',out.getvalue())
        self.assertNotIn('public-access-fixture',out.getvalue())
        reviewed=op._decode_sharing_review(self.fs.nodes[op.REVIEW].data)['rows']
        self.assertEqual(len(reviewed),5)
        parents={self.payload['members'][i]['principal_id'] for i in (0,2)}
        for row in reviewed:
            expected=('details','details') if row['member_id'] in parents else ('titles','hidden')
            self.assertEqual((row['normal'],row['private']),expected)


class OperatorApplyTests(unittest.TestCase):
    initialize=OperatorSetupTests.initialize
    seed_connection=OperatorSetupTests.seed_connection
    choices=OperatorSetupTests.choices

    def setUp(self):
        OperatorSetupTests.setUp(self)
        self.seed_connection();self.operator.prepare_sharing(select_rows=self.choices)
        self.review=op._decode_sharing_review(self.fs.nodes[op.REVIEW].data)
        self.policy_bytes=op._metadata_bytes(self.review['candidate_policy'])
        self.managed_bytes=op._metadata_bytes(self.review['candidate_managed'])
        self.registry_before=self.fs.nodes[op.REGISTRY].data
        self.token_before=self.fs.nodes[op.TOKENS+'/google-token.json'].data
        self.fs.nodes[op.EXCHANGE]=Node(700,stat.S_IFDIR|0o777,gid=0)
        self.fs.log=[]

    def tearDown(self):OperatorSetupTests.tearDown(self)

    def exported(self):return {p:n.data for p,n in self.fs.nodes.items() if p.startswith(op.EXCHANGE+'/')}

    def test_real_apply_activation_and_only_two_validated_exports(self):
        result=self.operator.apply_sharing()
        self.assertEqual(result.state,'sharing_exported_NOT_restarted')
        self.assertEqual(self.exported(),{op.EXCHANGE+'/'+op.EXPORT_POLICY:self.policy_bytes,op.EXCHANGE+'/'+op.EXPORT_MANAGED:self.managed_bytes})
        current=registry.decode_read_spec_document(self.fs.nodes[op.REGISTRY].data)
        self.assertTrue(all(s.binding.active and s.binding.account.active for s in current.specs))
        self.assertEqual(hashlib.sha256(self.fs.nodes[op.REGISTRY].data).hexdigest(),self.review['registry_change']['sha256'])
        self.assertEqual(self.fs.nodes[op.TOKENS+'/google-token.json'].data,self.token_before)
        self.assertNotIn(b'public-access-fixture',b''.join(self.exported().values()))
        self.assertNotIn(b'public-refresh-fixture',b''.join(self.exported().values()))

    def test_candidate_policy_manifest_pair_replay_is_idempotent_without_version_increment(self):
        self.operator.apply_sharing()
        self.fs.nodes[op.POLICY_INPUT].data=self.policy_bytes
        self.fs.nodes[op.MANAGED_INPUT]=Node(701,stat.S_IFREG|0o644,gid=0,data=self.managed_bytes)
        raw=self.fs.nodes[op.REGISTRY].data;self.fs.log=[]
        self.assertEqual(self.operator.apply_sharing().state,'sharing_exported_NOT_restarted')
        self.assertEqual(self.fs.nodes[op.REGISTRY].data,raw)
        self.assertFalse(any(e[0] in {'data_write','replace'} for e in self.fs.log))
        self.assertEqual(json.loads(self.exported()[op.EXCHANGE+'/'+op.EXPORT_POLICY])['household']['policy_version'],2)

    def test_mixed_base_candidate_pairs_are_zero_write_zero_activation(self):
        old=self.fs.nodes[op.POLICY_INPUT].data
        self.fs.nodes[op.MANAGED_INPUT]=Node(702,stat.S_IFREG|0o644,gid=0,data=self.managed_bytes)
        with self.assertRaises(op.GoogleOperatorError):self.operator.apply_sharing()
        del self.fs.nodes[op.MANAGED_INPUT];self.fs.nodes[op.POLICY_INPUT].data=self.policy_bytes
        with self.assertRaises(op.GoogleOperatorError):self.operator.apply_sharing()
        self.assertEqual(self.fs.nodes[op.REGISTRY].data,self.registry_before);self.assertEqual(self.exported(),{})
        self.assertFalse(any(e[0] in {'data_write','replace'} for e in self.fs.log))
        self.fs.nodes[op.POLICY_INPUT].data=old

    def test_both_exports_preflight_rejects_unknown_second_file_before_activation(self):
        self.fs.nodes[op.EXCHANGE+'/'+op.EXPORT_MANAGED]=Node(703,stat.S_IFREG|0o777,gid=0,data=b'unknown-user-file')
        with self.assertRaises(op.GoogleOperatorError):self.operator.apply_sharing()
        self.assertEqual(self.fs.nodes[op.REGISTRY].data,self.registry_before)
        self.assertNotIn(op.EXCHANGE+'/'+op.EXPORT_POLICY,self.fs.nodes)
        self.assertEqual(self.fs.nodes[op.EXCHANGE+'/'+op.EXPORT_MANAGED].data,b'unknown-user-file')

    def test_expired_or_stale_policy_counter_never_exports_or_activates(self):
        self.now+=timedelta(hours=2)
        with self.assertRaisesRegex(op.GoogleOperatorError,'need_refresh'):self.operator.apply_sharing()
        self.now-=timedelta(hours=2);changed=json.loads(self.fs.nodes[op.POLICY_INPUT].data);changed['household']['policy_version']=3
        self.fs.nodes[op.POLICY_INPUT].data=json.dumps(changed).encode()
        with self.assertRaises(op.GoogleOperatorError):self.operator.apply_sharing()
        self.assertEqual(self.exported(),{});self.assertEqual(self.fs.nodes[op.REGISTRY].data,self.registry_before)

    def test_already_active_nochange_raw_registry_never_replaced(self):
        raw=json.dumps(self.review['registry_change']['document'],indent=2).encode()
        self.fs.nodes[op.REGISTRY].data=raw
        self.operator.prepare_sharing(select_rows=self.choices)
        self.fs.log=[];self.operator.apply_sharing()
        self.assertEqual(self.fs.nodes[op.REGISTRY].data,raw)
        self.assertFalse(any(e[0]=='replace' for e in self.fs.log))

    def test_partial_export_failure_keeps_stopped_contract_and_never_repairs_partial(self):
        original=self.fs.write
        def write(fd,data):
            path=self.fs.fds[fd][0]
            if path==op.EXCHANGE+'/'+op.EXPORT_MANAGED:
                original(fd,data[:3]);raise OSError('public-model-write-failure')
            return original(fd,data)
        with patch.object(self.fs,'write',side_effect=write):
            with self.assertRaises(OSError):self.operator.apply_sharing()
        self.assertEqual(self.fs.nodes[op.EXCHANGE+'/'+op.EXPORT_POLICY].data,self.policy_bytes)
        partial=self.fs.nodes[op.EXCHANGE+'/'+op.EXPORT_MANAGED].data
        self.assertEqual(partial,self.managed_bytes[:3])
        with self.assertRaises(op.GoogleOperatorError):self.operator.apply_sharing()
        self.assertEqual(self.fs.nodes[op.EXCHANGE+'/'+op.EXPORT_MANAGED].data,partial)
        self.assertEqual(hashlib.sha256(self.fs.nodes[op.REGISTRY].data).hexdigest(),self.review['registry_change']['sha256'])

    def test_expiry_after_last_export_returns_no_success(self):
        original=self.fs.fsync
        def sync(fd):
            original(fd)
            if self.fs.fds[fd][0]==op.EXCHANGE+'/'+op.EXPORT_MANAGED:self.now+=timedelta(hours=2)
        with patch.object(self.fs,'fsync',side_effect=sync):
            with self.assertRaisesRegex(op.GoogleOperatorError,'need_refresh'):self.operator.apply_sharing()
        self.assertEqual(self.fs.nodes[op.TOKENS+'/google-token.json'].data,self.token_before)

    def test_policy_drift_during_export_preflight_is_before_activation(self):
        original=self.fs.open
        def open_file(name,*args,**kwargs):
            if name==op.EXPORT_POLICY:self.fs.nodes[op.POLICY_INPUT].data+=b' '
            return original(name,*args,**kwargs)
        with patch.object(self.fs,'open',side_effect=open_file):
            with self.assertRaises(op.GoogleOperatorError):self.operator.apply_sharing()
        self.assertEqual(self.fs.nodes[op.REGISTRY].data,self.registry_before)
        self.assertEqual(self.exported(),{})

    def test_bootstrap_r3_consumer_models_kernel_ro_and_rewind_for_ntfs_input(self):
        # No helper modification: consumer uses actual new RO/lseek public FD model.
        self.fs.nodes['/operator-input/desktop-client.json'].mode=stat.S_IFREG|0o777
        self.initialize()
        self.assertTrue(any(e[0]=='lseek' for e in self.fs.log))
        self.assertTrue(any(e[0]=='fstatvfs' and e[2]==self.fs.ST_RDONLY for e in self.fs.log))
        self.assertEqual(stat.S_IMODE(self.fs.nodes[op.CLIENT].mode),0o440)

    def test_nochange_apply_rejects_tampered_immutable_credential_before_export(self):
        raw=json.dumps(self.review['registry_change']['document'],indent=2).encode()
        self.fs.nodes[op.REGISTRY].data=raw
        self.operator.prepare_sharing(select_rows=self.choices)
        bearer=next(p for p in self.fs.nodes if p.startswith(op.ACCESS+'/'))
        doc=json.loads(self.fs.nodes[bearer].data);doc['value_base64']='cHVibGljLWRpZmZlcmVudC1hY2Nlc3M='
        self.fs.nodes[bearer].data=json.dumps(doc).encode()
        with self.assertRaises(op.GoogleOperatorError):self.operator.apply_sharing()
        self.assertEqual(self.exported(),{});self.assertEqual(self.fs.nodes[op.REGISTRY].data,raw)

    def test_symlink_or_hardlinked_export_rejected_before_activation(self):
        path=op.EXCHANGE+'/'+op.EXPORT_POLICY
        self.fs.nodes[path]=Node(704,stat.S_IFLNK|0o777,gid=0,data=self.policy_bytes)
        with self.assertRaises(OSError):self.operator.apply_sharing()
        self.fs.nodes[path]=Node(705,stat.S_IFREG|0o777,gid=0,links=2,data=self.policy_bytes)
        with self.assertRaises(op.GoogleOperatorError):self.operator.apply_sharing()
        self.assertEqual(self.fs.nodes[op.REGISTRY].data,self.registry_before)


class OperatorRecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):flow_fixture.FlowTests.setUpClass()
    @classmethod
    def tearDownClass(cls):flow_fixture.FlowTests.tearDownClass()
    setUp=OperatorTests.setUp
    tearDown=OperatorTests.tearDown
    seed_ready=OperatorTests.seed_ready
    load=OperatorTests.load
    reply_refresh=OperatorTests.reply_refresh

    def reconnect(self,claims=None,pages=None,token_changes=None,expire_on_list=False):
        listener=Listener();before=[]
        def present(url):
            self.assertEqual(listener.address,('0.0.0.0',8765))
            before.append(self.fs.nodes['/vault/google-token.json'].data)
            params={k:v[0] for k,v in parse_qs(urlsplit(url).query).items()}
            selected=self.spec.binding.provider_source_key
            self.wire.replies(params,claims=claims,token_changes=token_changes,pages=pages or [{'kind':'calendar#calendarList','items':[
                {'id':selected,'summary':'Provider changed label','timeZone':'UTC','accessRole':'reader'}]}])
            if claims is not None:self.wire.responses=self.wire.responses[:2]  # expected OIDC rejection before CalendarList
            if token_changes is not None:self.wire.responses=self.wire.responses[:1]  # incomplete scope rejected before cert/list
            if expire_on_list:self.wire.responses[-1].on_read=lambda:setattr(self,'elapsed',4000.0)
            query=urlencode({'state':params['state'],'code':'new-synthetic-code','iss':'https://accounts.google.com'})
            listener.connection=CallbackConnection(('GET /oauth/callback?'+query+' HTTP/1.1\r\nHost: 127.0.0.1:8765\r\n\r\n').encode())
        original=self.wire.connect
        def connect(host,**kwargs):
            if host=='oauth2.googleapis.com':
                self.assertNotEqual(before[0],self.fs.nodes['/vault/google-token.json'].data)
            return original(host,**kwargs)
        with patch('socket.socket',return_value=listener),patch.object(flow_fixture.wire,'HTTPSConnection',side_effect=connect):
            return self.operator.reconnect(present_consent=present)

    def pending(self):
        old=self.seed_ready();base=registry.ReadSpecDocumentSnapshot(registry.decode_read_spec_document(self.raw),hashlib.sha256(self.raw).hexdigest())
        plan=pub.prepare_refresh_publication(base,identity=self.identity,published_access_version=1,reserved_access_version=2)
        with self.store.locked() as lease:
            refreshing=replace(old,record_version=3,phase=tf.TokenPhase.REFRESHING,access_version_highwater=2,
                pending=tf.PendingAccessPublication(uuid4(),2,7,base.raw_sha256))
            lease.replace(expected_record_version=2,next_record=refreshing)
            pending=replace(refreshing,record_version=4,phase=tf.TokenPhase.PUBLISH_PENDING,pending=replace(refreshing.pending,publication_digest=plan.registry_sha256))
            lease.replace(expected_record_version=3,next_record=pending)
        return plan

    def test_expired_pending_returns_neutral_then_next_explicit_refresh_posts_once(self):
        self.pending();self.now+=timedelta(hours=2)
        result=self.operator.refresh()
        self.assertEqual(result.state,'expired_unpublished_reservation_burned_new_attempt_required')
        self.assertEqual(self.wire.connections,[]);self.assertEqual(self.load().phase,tf.TokenPhase.BLOCKED)
        self.reply_refresh();result=self.operator.refresh()
        self.assertEqual(result.access_version,3);self.assertEqual(len(self.wire.connections),1)
        self.assertEqual(self.load().phase,tf.TokenPhase.READY)

    def test_expired_already_published_candidate_ack_then_new_refresh_uses_latest_counter(self):
        self.pending();original=self.fs.write
        def fail_ack(fd,data):
            if self.fs.fds[fd][0].startswith('/vault/.google-token-'):raise OSError('public-ack-failure')
            return original(fd,data)
        with patch.object(self.fs,'write',side_effect=fail_ack):
            with self.assertRaises(tf.TokenFileError):self.operator.refresh()
        raw=self.fs.nodes[op.REGISTRY].data;self.now+=timedelta(hours=2)
        result=self.operator.refresh()
        self.assertEqual((result.state,result.access_version),('expired_effect_reconciled_new_attempt_required',2))
        self.assertEqual(self.wire.connections,[]);self.assertEqual(self.fs.nodes[op.REGISTRY].data,raw)
        self.reply_refresh();self.assertEqual(self.operator.refresh().access_version,3)
        self.assertEqual(len(self.wire.connections),1)

    def test_fresh_pending_reconnect_only_resumes_without_consent_or_post(self):
        self.pending()
        result=self.operator.reconnect(present_consent=lambda _:self.fail('Fresh pending must resume, not prompt'))
        self.assertEqual(result.access_version,2);self.assertEqual(self.wire.connections,[])

    def test_real_reconnect_preserves_ids_interpretation_flags_and_persists_before_publish(self):
        self.seed_ready();old=self.spec
        original=pub.publish_pending;observed=[]
        def publish(lease,**kwargs):
            record=lease.load();observed.append(record.phase)
            self.assertEqual(record.refresh_token.reveal(),b'synthetic-refresh')
            self.assertEqual(record.access_token.reveal(),b'synthetic-access')
            return original(lease,**kwargs)
        with patch.object(pub,'publish_pending',side_effect=publish):result=self.reconnect()
        self.assertEqual(result.access_version,2);self.assertEqual(observed,[tf.TokenPhase.PUBLISH_PENDING])
        new=registry.decode_read_spec_document(self.fs.nodes[op.REGISTRY].data).specs[0]
        self.assertEqual(new.binding.source_id,old.binding.source_id);self.assertEqual(new.binding.resource,old.binding.resource)
        self.assertEqual(new.binding.provider_source_key,old.binding.provider_source_key)
        self.assertEqual(new.interpretation,old.interpretation);self.assertEqual(new.binding.active,old.binding.active)
        self.assertEqual(new.binding.account.credential.owner_principal_id,old.binding.account.credential.owner_principal_id)
        self.assertEqual(self.load().identity,self.identity);self.assertEqual(len(self.wire.connections),3)

    def test_real_wrong_subject_does_not_rebind_or_publish_and_leaves_refreshing(self):
        self.seed_ready()
        with self.assertRaises(Exception):self.reconnect(claims={'sub':'different-google-sub'})
        self.assertEqual(self.load().phase,tf.TokenPhase.REFRESHING)
        self.assertEqual(self.load().identity,self.identity);self.assertEqual(self.fs.nodes[op.REGISTRY].data,self.raw)
        self.assertEqual(len(self.wire.connections),2)

    def test_partial_complete_choice_batch_rejects_without_silent_source_drop(self):
        self.seed_ready()
        with self.assertRaises(op.GoogleOperatorError):self.reconnect(pages=[{'kind':'calendar#calendarList','items':[
            {'id':'other-calendar','summary':'Other','timeZone':'UTC','accessRole':'reader'}]}])
        self.assertEqual(self.load().phase,tf.TokenPhase.REFRESHING);self.assertEqual(self.fs.nodes[op.REGISTRY].data,self.raw)
        self.assertEqual(len(self.wire.connections),3)

    def test_lost_response_refresh_never_retries_but_explicit_reconnect_can_reconsent(self):
        old=self.seed_ready()
        with self.store.locked() as lease:lease.replace(expected_record_version=2,next_record=replace(old,record_version=3,
            phase=tf.TokenPhase.REFRESHING,access_version_highwater=2,pending=tf.PendingAccessPublication(uuid4(),2,7,hashlib.sha256(self.raw).hexdigest())))
        with self.assertRaises(op.GoogleOperatorError):self.operator.refresh()
        with self.assertRaises(op.GoogleOperatorError):self.operator.refresh()
        self.assertEqual(self.wire.connections,[])
        result=self.reconnect();self.assertEqual(result.access_version,3);self.assertEqual(len(self.wire.connections),3)

    def test_known_blocked_failure_is_not_relabelled_or_reserved(self):
        old=self.seed_ready()
        with self.store.locked() as lease:lease.replace(expected_record_version=2,next_record=replace(old,record_version=3,
            phase=tf.TokenPhase.BLOCKED,failure_kind=tf.TokenFailure.INVALID_GRANT))
        cipher=self.fs.nodes['/vault/google-token.json'].data
        with self.assertRaises(pub.AccessPublicationError):self.operator.reconnect(present_consent=lambda _:self.fail())
        with self.assertRaises(op.GoogleOperatorError):self.operator.refresh()
        self.assertEqual(self.fs.nodes['/vault/google-token.json'].data,cipher);self.assertEqual(self.wire.connections,[])

    def test_reconnect_scope_change_fails_before_certificate_or_calendar_fetch(self):
        self.seed_ready()
        with self.assertRaises(Exception):self.reconnect(token_changes={'scope':'https://www.googleapis.com/auth/calendar.events.readonly'})
        self.assertEqual(len(self.wire.connections),1);self.assertEqual(self.load().phase,tf.TokenPhase.REFRESHING)
        self.assertEqual(self.fs.nodes[op.REGISTRY].data,self.raw)

    def test_reconnect_original_monotonic_expiry_during_choices_never_persists_result(self):
        self.seed_ready()
        with self.assertRaises(Exception):self.reconnect(expire_on_list=True)
        record=self.load();self.assertEqual(record.phase,tf.TokenPhase.REFRESHING)
        self.assertEqual(record.access_token.reveal(),b'public-access')
        self.assertEqual(self.fs.nodes[op.REGISTRY].data,self.raw)

    def test_ordinary_refresh_requires_actual_retained_pending_digest_not_ambiguous_label(self):
        old=self.seed_ready()
        with self.store.locked() as lease:
            refreshing=replace(old,record_version=3,phase=tf.TokenPhase.REFRESHING,access_version_highwater=2,
                pending=tf.PendingAccessPublication(uuid4(),2,7,hashlib.sha256(self.raw).hexdigest()))
            lease.replace(expected_record_version=2,next_record=refreshing)
            pending=replace(refreshing,record_version=4,phase=tf.TokenPhase.PUBLISH_PENDING,
                pending=replace(refreshing.pending,publication_digest='f'*64))
            lease.replace(expected_record_version=3,next_record=pending)
            lease.replace(expected_record_version=4,next_record=replace(pending,record_version=5,phase=tf.TokenPhase.BLOCKED,
                failure_kind=tf.TokenFailure.AMBIGUOUS))
        cipher=self.fs.nodes['/vault/google-token.json'].data
        with self.assertRaises(op.GoogleOperatorError):self.operator.refresh()
        self.assertEqual(self.wire.connections,[]);self.assertEqual(self.fs.nodes['/vault/google-token.json'].data,cipher)


class InitialOperatorRecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):flow_fixture.FlowTests.setUpClass()
    @classmethod
    def tearDownClass(cls):flow_fixture.FlowTests.tearDownClass()
    setUp=OperatorSetupTests.setUp
    tearDown=OperatorSetupTests.tearDown
    initialize=OperatorSetupTests.initialize
    seed_connection=OperatorSetupTests.seed_connection
    choices=OperatorSetupTests.choices

    def stale_profile_new_pending(self):
        # Actual profile and record initially published; retain inactive template
        # then create the real storage transitions for a pub0 pending crash.
        self.initialize();config=op.decode_operator_configuration(self.fs.nodes[op.CONFIG].data)
        profile,_=op.decode_desktop_client(self.fs.nodes[op.CLIENT].data)
        self.identity=tf.GoogleTokenIdentity(config.household_id,uuid4(),profile.client_id,'public-initial-sub',op.SCOPES)
        self.store=tf.GoogleTokenFile(op.TOKENS,op.KEY,self.identity,enabled=True)
        base=registry.ProtectedReadSpecRegistry(op.REGISTRY).snapshot_document_current(now=self.now)
        account=GoogleAccountMetadata(self.identity.account_id,self.identity.household_id,self.identity.provider_subject,1)
        choices=CalendarChoiceBatch(account,(CalendarChoice(account,'public-initial-calendar','Initial','UTC',GoogleCalendarRole.READER),))
        plan=pub.plan_initial_publication(base,identity=self.identity,choices=choices,selected_calendar_ids=('public-initial-calendar',),
            custodian_principal_id=config.custodian_principal_id,source_sharing_scope=pub.SharingScope.HOUSEHOLD,source_owner_principal_id=None,week_start=1)
        pending=tf.PendingAccessPublication(uuid4(),1,base.document.generation,base.raw_sha256,plan.registry_sha256)
        connection=pub.ConnectionProfile(self.identity,pub.InitialConnectionCandidate(pending.operation_id,base.document.generation,base.raw_sha256,
            registry.decode_read_spec_document(plan.registry_bytes)))
        with self.store.locked() as lease:
            pub.write_connection_profile(lease,connection,fixed_path=op.CONNECTION,expected_raw_sha256=None,expected_identity=self.identity,enabled=True)
            old=tf.GoogleTokenRecord(1,self.identity,SecretValue(b'public-first-refresh'),SecretValue(b'public-first-access'),self.now,
                self.now+timedelta(hours=1),tf.TokenPhase.PUBLISH_PENDING,None,1,0,pending)
            lease.replace(expected_record_version=None,next_record=old)
        self.now+=timedelta(hours=2)
        with self.store.locked() as lease:
            pub.reconcile_expired_pending(lease,registry_path=op.REGISTRY,mounted_secret_root=op.ACCESS,expected_identity=self.identity,
                clock=lambda:self.now,connection_profile_path=op.CONNECTION,enabled=True)
            plan=pub.prepare_reconsent_publication(lease,base,registry_path=op.REGISTRY,expected_identity=self.identity,
                clock=lambda:self.now,connection_profile_path=op.CONNECTION,enabled=True)
            old=lease.load();new_pending=tf.PendingAccessPublication(uuid4(),2,base.document.generation,base.raw_sha256)
            refreshing=replace(old,record_version=old.record_version+1,phase=tf.TokenPhase.REFRESHING,failure_kind=None,
                access_version_highwater=2,pending=new_pending)
            lease.replace(expected_record_version=old.record_version,next_record=refreshing)
            updated=replace(refreshing,record_version=refreshing.record_version+1,phase=tf.TokenPhase.PUBLISH_PENDING,
                access_token=SecretValue(b'public-recorded-new-access'),issued_at=self.now,expires_at=self.now+timedelta(hours=1),
                pending=replace(new_pending,publication_digest=plan.registry_sha256))
            lease.replace(expected_record_version=refreshing.record_version,next_record=updated)
        return plan

    def test_expired_pub0_stale_profile_repaired_metadata_then_burns_without_post(self):
        plan=self.stale_profile_new_pending();self.now+=timedelta(hours=2)
        result=self.operator.refresh()
        self.assertEqual(result.state,'expired_unpublished_reservation_burned_new_attempt_required')
        with self.store.locked() as lease:
            record=lease.load();self.assertEqual(record.phase,tf.TokenPhase.BLOCKED);self.assertEqual(record.access_version_highwater,2)
        fixed=pub.read_connection_profile(op.CONNECTION,expected_household_id=self.identity.household_id,
            expected_client_id=self.identity.client_id,expected_scopes=op.SCOPES,enabled=True)
        self.assertEqual(registry.encode_read_spec_document(fixed.pending_initial.candidate),plan.registry_bytes)
        self.assertEqual(registry.decode_read_spec_document(self.fs.nodes[op.REGISTRY].data).specs,())
        self.assertFalse(any(p.startswith(op.ACCESS+'/') for p in self.fs.nodes))

    def actual_wire(self):
        wire=flow_fixture.FlowTests('runTest');wire.setUp();self.addCleanup(wire.doCleanups)
        profile,_=op.decode_desktop_client(self.fs.nodes[op.CLIENT].data)
        wire.profile=profile;wire.utc=self.now
        return wire

    def past_pending(self):
        self.now=datetime.now(timezone.utc)-timedelta(hours=4)
        plan=self.stale_profile_new_pending()
        self.now=datetime.now(timezone.utc)  # forward time; expired old access is NEVER published
        self.assertEqual(self.operator.refresh().state,'expired_unpublished_reservation_burned_new_attempt_required')
        return plan

    def test_next_explicit_pub0_known_refresh_uses_new_result_and_preserves_source_ids(self):
        old_plan=self.past_pending();wire=self.actual_wire()
        wire.responses=[flow_fixture.Response({'access_token':'public-new-known-access','token_type':'Bearer','expires_in':3600})]
        result=self.operator.refresh()
        self.assertEqual(result.access_version,3);self.assertEqual(len(wire.connections),1);self.assertEqual(wire.responses,[])
        old=registry.decode_read_spec_document(old_plan.registry_bytes)
        current=registry.decode_read_spec_document(self.fs.nodes[op.REGISTRY].data)
        self.assertEqual([s.binding.source_id for s in old.specs],[s.binding.source_id for s in current.specs])
        self.assertTrue(all(not s.binding.active and not s.binding.account.active for s in current.specs))
        with self.store.locked() as lease:self.assertEqual(lease.load().access_token.reveal(),b'public-new-known-access')

    def test_explicit_pub0_real_reconnect_preserves_authenticated_template(self):
        old_plan=self.past_pending();wire=self.actual_wire();listener=Listener()
        def present(url):
            params={k:v[0] for k,v in parse_qs(urlsplit(url).query).items()}
            wire.replies(params,claims={'sub':self.identity.provider_subject},pages=[{'kind':'calendar#calendarList','items':[
                {'id':'public-initial-calendar','summary':'New provider name','timeZone':'UTC','accessRole':'reader'}]}])
            query=urlencode({'state':params['state'],'code':'new-pub0-code','iss':'https://accounts.google.com'})
            listener.connection=CallbackConnection(('GET /oauth/callback?'+query+' HTTP/1.1\r\nHost: 127.0.0.1:8765\r\n\r\n').encode())
        with patch('socket.socket',return_value=listener):result=self.operator.reconnect(present_consent=present)
        self.assertEqual(result.access_version,3);self.assertEqual(len(wire.connections),3);self.assertEqual(wire.responses,[])
        old=registry.decode_read_spec_document(old_plan.registry_bytes);current=registry.decode_read_spec_document(self.fs.nodes[op.REGISTRY].data)
        self.assertEqual([s.binding.source_id for s in old.specs],[s.binding.source_id for s in current.specs])
        self.assertEqual([s.interpretation for s in old.specs],[s.interpretation for s in current.specs])

    def test_unbound_pub0_refreshing_remains_attention_zero_consent(self):
        self.past_pending()
        with self.store.locked() as lease:
            old=lease.load()
            lease.replace(expected_record_version=old.record_version,next_record=replace(old,record_version=old.record_version+1,
                phase=tf.TokenPhase.REFRESHING,failure_kind=None,access_version_highwater=3,
                pending=tf.PendingAccessPublication(uuid4(),3,1,old.pending.expected_registry_digest)))
        with self.assertRaises(op.GoogleOperatorError):self.operator.reconnect(present_consent=lambda _:self.fail('Must not prompt'))


if __name__=='__main__':unittest.main()

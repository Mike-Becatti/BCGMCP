"""Actual canonical temporary SQLite; fixed clients with lowest fake wire only."""
from dataclasses import replace
from datetime import timedelta
import json
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

from home_mcp_server.ha_read_broker import HomeAssistantReadBroker, HaReadError, HaReadTools
from home_mcp_server.security import (Action, DescriptorRegistry, OwnershipScope, PolicyRule,
    PolicySnapshot, RuleEffect, SharingScope, StartupProfile)
from home_mcp_server.security.contracts import SecretValue
from home_mcp_server.security.factories import create_mcp_security_runtime
from home_mcp_server.security.resource_resolution import reject_single_target_resolution
from home_mcp_server.security.source_bindings import SourceProvider
from home_mcp_server.source_read_bindings import ReadSpec, SourceInterpretation, TransportSpec
from home_mcp_server.source_read_registry import ProtectedReadSpecRegistry
from .security.helpers import NOW, make_descriptor
from .security.test_durable_security import KEY, make_config, make_store
from .test_source_read_bindings import fixture
from .test_source_read_registry import entry, wire


class HaReadBrokerTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.seconds = 10.0; self.generation = 1; self.trace = []; self.hook = None
        self.sessions = []; self.rest = []; self.secret_calls = []; self.config_reads = []
        self.state = 'on'; self.future = False; self.rest_error = False
        self.body_override = None; self.body_reads = []
        self.socket_block = self.enterContext(patch('socket.socket.connect', side_effect=AssertionError('no sockets')))
        self.dns_block = self.enterContext(patch('socket.getaddrinfo', side_effect=AssertionError('no DNS')))
        base = make_config(); actor = base.members[0]
        def member(label):
            return replace(actor, principal_id=uuid4(), membership_id=uuid4(), login=label+'@example.com',
                display_name=label, tailscale_login=label+'@tailnet.test', tailscale_subject=label)
        owner, custodian = member('SourceOwner'), member('Custodian')
        template = fixture(SourceProvider.HOME_ASSISTANT)
        transport = TransportSpec('ha-private-exact-state-v1', ('https://192.168.50.10:8123',),
            ('GET', 'WEBSOCKET_READ'))
        device = replace(template.interpretation.devices[0], binding=replace(
            template.interpretation.devices[0].binding, household_id=base.household_id))
        interpretation = SourceInterpretation(SourceProvider.HOME_ASSISTANT, 'Protected instance',
            'ha-entity-state-v1', 'ha-exact-entity-v1', devices=(device,))
        account = replace(template.binding.account, household_id=base.household_id, active=True,
            provider_account_key='public-synthetic-account',
            credential=replace(template.binding.account.credential, owner_principal_id=custodian.principal_id))
        binding = replace(template.binding, account=account, active=True,
            resource=replace(template.binding.resource, household_id=base.household_id,
                owner_principal_id=owner.principal_id, sharing_scope=SharingScope.HOUSEHOLD),
            endpoint_policy_id='ha-private-exact-read-v1', transport_fingerprint=transport.fingerprint,
            interpretation_fingerprint=interpretation.fingerprint)
        self.spec = ReadSpec(binding, transport, interpretation); self.target = device.binding
        tools = HaReadTools()
        descriptors = tuple(make_descriptor(tool_name=tool, action=Action.VIEW, operation=op,
            resource_type=kind, audience='home_assistant', resolver=reject_single_target_resolution)
            for tool, op, kind in ((tools.source, 'instance.read', 'home_assistant.instance'),
                                  (tools.entity, 'entity.read_state', 'home_assistant.entity')))
        self.rules = tuple(PolicyRule(uuid4(), RuleEffect.ALLOW, Action.VIEW, d.operation, d.resource_type,
            principal_id=actor.principal_id, collection_id=str(binding.source_id),
            ownership_scope=OwnershipScope.SHARED) for d in descriptors)
        self.config = replace(base, members=(actor, owner, custodian), descriptors=DescriptorRegistry(descriptors),
            policy=PolicySnapshot.create(1, self.rules))
        self.bootstrap()
        self.registry = ProtectedReadSpecRegistry('/secure/public-synthetic.json')
        outer = self
        class Secrets:
            def resolve(self, ref):
                outer.secret_calls.append(ref); outer.event('secret')
                return SecretValue(b'public-synthetic-token')
        self.secrets = Secrets()
        self.enterContext(patch('home_mcp_server.source_read_registry._read_linux_file', side_effect=self.document))
        self.enterContext(patch('socket.create_connection', side_effect=self.socket))
        self.enterContext(patch('websockets.sync.client.connect', side_effect=self.connect))
        self.enterContext(patch('home_mcp_server.integrations.home_assistant.client.build_opener', side_effect=self.opener))
        self.broker = self.make_broker()

    def bootstrap(self):
        path = Path(self.temp.name)/('canonical-'+str(uuid4())+'.sqlite3')
        self.store = make_store(path, self.config)
        self.context = self.store.context_for_login(self.config.members[0].login, now=NOW)
        with patch('home_mcp_server.security.factories._factory_inputs', return_value=(
                self.config, KEY, 300, timedelta(days=30), timedelta(days=7))):
            self.security = create_mcp_security_runtime(expected_profile=StartupProfile.FAMILY,
                registry=self.config.descriptors, database_path=path)

    def now(self): return NOW + timedelta(seconds=self.seconds-10)

    def event(self, name):
        self.trace.append(name)
        if self.hook: self.hook(name)

    def document(self, path):
        self.config_reads.append(path)
        return wire({'schema_version':1, 'generation':self.generation,
            'specs':[entry(spec) for spec in getattr(self,'document_specs',(self.spec,))]})

    def make_broker(self, **changes):
        return HomeAssistantReadBroker(**(dict(security=self.security, registry=self.registry,
            secrets=self.secrets, enabled=True, clock=self.now, monotonic=lambda:self.seconds)|changes))

    def read(self, **kwargs):
        return self.broker.read_device(self.context, self.spec.binding.source_id, self.target.id, **kwargs)

    def socket(self, address, *, timeout):
        self.assertEqual(address, ('192.168.50.10',8123)); self.event('socket')
        class Socket:
            def close(self): pass
        return Socket()

    def connect(self, url, **kwargs):
        self.assertEqual(url,'wss://192.168.50.10:8123/api/websocket')
        self.assertIsNone(kwargs['proxy']); self.assertFalse(kwargs['legacy'])
        outer = self; identity = self.target.identity
        frames = [{'type':'auth_required','ha_version':'2026.12.2'},
            {'type':'auth_ok','ha_version':'2026.12.2'},
            {'id':1,'type':'result','success':True,'result':{
                'id':identity.registry_id,'entity_id':identity.entity_id,'platform':identity.platform,
                'unique_id':identity.unique_id,'device_id':identity.device_id,'disabled_by':None,
                'hidden_by':None,'modified_at':123,'name':'UNAUTHORIZED PROVIDER NAME'}}]
        class Session:
            def recv(self, **kwargs): return json.dumps(frames.pop(0))
            def send(self, body):
                message=json.loads(body)
                if message['type']=='auth':
                    outer.assertEqual(message,{'type':'auth','access_token':'public-synthetic-token'})
                else:
                    outer.assertEqual(message,{'id':1,'type':'config/entity_registry/get',
                        'entity_id':outer.target.identity.entity_id})
                outer.event('auth_sent' if message['type']=='auth' else 'command_sent')
            def __enter__(self): outer.sessions.append(self); return self
            def __exit__(self, *args): outer.event('closed')
        return Session()

    def opener(self, *handlers):
        outer=self
        class Response:
            status=200
            def __enter__(self): return self
            def __exit__(self,*args): pass
            def read(self, cap):
                value={'entity_id':outer.target.identity.entity_id,'state':outer.state,
                    'last_updated':(outer.now()+timedelta(seconds=1 if outer.future else -1)).isoformat(),
                    'attributes':{'friendly_name':'UNAUTHORIZED PROVIDER NAME','unit':'private-unit'}}
                body=json.dumps(value).encode() if outer.body_override is None else outer.body_override
                result=body[:cap];outer.body_reads.append((cap,len(result)))
                return result
        class Opener:
            def open(self, request, **kwargs):
                outer.assertEqual(request.full_url,'https://192.168.50.10:8123/api/states/light.example')
                outer.assertEqual(request.get_header('Authorization'),'Bearer public-synthetic-token')
                outer.assertLessEqual(kwargs['timeout'],2)
                outer.rest.append(request.full_url); outer.event('rest')
                if outer.rest_error: raise OSError('private upstream')
                return Response()
        return Opener()

    def revoke(self):
        with self.store._connect() as connection:
            connection.execute('UPDATE sessions SET revoked_at=? WHERE id=?',
                (self.now().isoformat(),str(self.context.session_id)))

    def rotate(self):
        interpretation=replace(self.spec.interpretation,label='Rotated instance '+str(self.generation))
        self.spec=replace(self.spec,interpretation=interpretation,binding=replace(self.spec.binding,
            interpretation_fingerprint=interpretation.fingerprint)); self.generation+=1

    def test_actual_factory_fixed_clients_whitelist_and_distinct_custodian(self):
        result=json.loads(self.read())
        self.assertEqual(result['label'],'Example light'); self.assertEqual(result['state'],'reported')
        self.assertEqual(result['reported_state'],'on'); self.assertEqual(result['allowed_operations'],['entity.read_state'])
        self.assertNotIn('UNAUTHORIZED',json.dumps(result)); self.assertNotIn('attributes',result)
        self.assertEqual(len(self.sessions),2); self.assertEqual(len(self.rest),1); self.assertEqual(len(self.secret_calls),1)
        self.assertEqual(len({self.context.principal_id,self.spec.binding.resource.owner_principal_id,
            self.spec.binding.account.credential.owner_principal_id}),3)
        with self.store._connect() as connection:
            audited={row[0] for row in connection.execute('SELECT exact_operation FROM audit_events')}
        self.assertTrue({'instance.read','entity.read_state'}.issubset(audited))

    def test_entity_denial_and_self_scope_before_key(self):
        for scope in (None,OwnershipScope.SELF):
            with self.subTest(scope=scope):
                rules=(self.rules[0],) if scope is None else (self.rules[0],replace(self.rules[1],ownership_scope=scope))
                self.config=replace(self.config,policy=PolicySnapshot.create(1,rules)); self.bootstrap()
                self.broker=self.make_broker()
                with self.assertRaises(PermissionError): self.read()
                self.assertEqual(self.secret_calls,[]); self.assertEqual(self.sessions,[])

    def test_disabled_bad_runtime_and_bad_formatter_before_key(self):
        for broker in (self.make_broker(enabled=False),):
            with self.assertRaises(HaReadError): broker.read_device(self.context,self.spec.binding.source_id,self.target.id)
        async def formatter(body): return body
        with self.assertRaises(HaReadError): self.read(encode_response=formatter)
        with patch('home_mcp_server.ha_read_broker.sys.version_info',(3,10)):
            with self.assertRaises(HaReadError): self.read()
        with patch('home_mcp_server.ha_read_broker.version',return_value='16.0'):
            with self.assertRaises(HaReadError): self.read()
        self.assertEqual(self.secret_calls,[]); self.assertEqual(self.sessions,[])

    def test_each_stage_revocation_stops_later_io(self):
        # Hooks run only after an actual canonical allow; the next actual gate must deny.
        for trigger in ('secret','socket','auth_sent','command_sent','rest','closed'):
            with self.subTest(trigger=trigger):
                self.bootstrap(); self.broker=self.make_broker(); self.trace=[]; self.sessions=[]; self.rest=[]
                self.hook=lambda name: self.revoke() if name==trigger else None
                with self.assertRaises(PermissionError): self.read()
                if trigger in ('secret','socket','auth_sent'): self.assertEqual(self.rest,[])
                if trigger=='secret': self.assertEqual(self.sessions,[])
        self.hook=None

    def test_each_gate_exception_identity_even_provider_shaped(self):
        from home_mcp_server.integrations.home_assistant.models import HAError
        total=0
        original=self.security.proposals.authorize_resource
        def count_calls(*args,**kwargs):
            nonlocal total
            total+=1
            return original(*args,**kwargs)
        with patch.object(self.security.proposals,'authorize_resource',side_effect=count_calls):self.read()
        self.assertGreater(total,20)
        for position in range(1,total+1):
            error=HAError('synthetic provider-shaped canonical failure'); count=0
            original=self.security.proposals.authorize_resource
            def gate(*args,**kwargs):
                nonlocal count
                count+=1
                if count==position: raise error
                return original(*args,**kwargs)
            with self.subTest(position=position), patch.object(self.security.proposals,'authorize_resource',side_effect=gate):
                with self.assertRaises(HAError) as result: self.read()
                self.assertIs(result.exception,error)

    def test_rotation_after_secret_and_after_encoding(self):
        self.hook=lambda name:self.rotate() if name=='secret' else None
        with self.assertRaises(PermissionError): self.read()
        self.assertEqual(self.sessions,[])
        self.hook=None; self.broker=self.make_broker()
        def encode(body): self.rotate(); return body+b'\n'
        with self.assertRaises(PermissionError): self.read(encode_response=encode)

    def test_final_encoding_revocation_and_formatter_error_identity(self):
        error=RuntimeError('synthetic formatter')
        def fail(body): raise error
        with self.assertRaises(RuntimeError) as result:self.read(encode_response=fail)
        self.assertIs(result.exception,error)
        def encode(body): self.revoke(); return body+b'\n'
        with self.assertRaises(PermissionError): self.read(encode_response=encode)

    def test_final_slow_audit_and_clock_rollback_reject(self):
        original=self.security.proposals.authorize_resource
        self.publication=False
        def encode(body): self.publication=True; return body+b'\n'
        def authorize(context,tool,resource,**kwargs):
            result=original(context,tool,resource,**kwargs)
            if self.publication and tool==HaReadTools().entity:self.seconds+=2.001
            return result
        with patch.object(self.security.proposals,'authorize_resource',side_effect=authorize):
            with self.assertRaises(ValueError): self.read(encode_response=encode)
        self.publication=False
        def rollback(body):self.seconds-=0.01;return body+b'\n'
        with self.assertRaises(HaReadError):self.read(encode_response=rollback)

    def test_exact_two_second_boundary_and_original_first_registry_age(self):
        def encode(body):self.seconds+=2;return body+b'\n'
        self.assertEqual(json.loads(self.read(encode_response=encode))['state'],'reported')
        # Advancing before REST means the first registry can be stale even with a fresh state start.
        self.hook=lambda name:setattr(self,'seconds',self.seconds+2.01) if name=='command_sent' else None
        with self.assertRaises(ValueError):self.read()

    def test_sentinels_future_provider_timestamp_and_transport_error_no_fallback(self):
        for state in ('unknown','unavailable'):
            self.state=state; result=json.loads(self.read())
            self.assertEqual(result['state'],state);self.assertIsNone(result['reported_state']);self.assertIsNone(result['last_updated'])
        self.state='on';self.future=True
        with self.assertRaises(ValueError):self.read()
        self.future=False;self.rest_error=True
        with self.assertRaises(ValueError):self.read()

    def test_lower_unimplementable_limits_before_key_and_output_caps(self):
        for key,value in (('max_gets',2),('max_pages',6),('max_items',6),('max_page_bytes',65535),('max_total_bytes',393343)):
            original=self.spec
            changes={key:value}
            if key=='max_total_bytes':changes['max_page_bytes']=65536
            limits=replace(original.interpretation.limits,**changes)
            interpretation=replace(original.interpretation,limits=limits)
            self.spec=replace(original,interpretation=interpretation,binding=replace(original.binding,
                interpretation_fingerprint=interpretation.fingerprint));self.generation+=1
            with self.subTest(key=key),self.assertRaises(HaReadError):self.read()
            self.spec=original;self.generation+=1
        self.assertEqual(self.secret_calls,[])
        interpretation=replace(self.spec.interpretation,limits=replace(self.spec.interpretation.limits,max_output_bytes=10))
        self.spec=replace(self.spec,interpretation=interpretation,binding=replace(self.spec.binding,
            interpretation_fingerprint=interpretation.fingerprint));self.generation+=1
        with self.assertRaises(ValueError):self.read()

    def test_formatted_bytes_cap_and_single_line(self):
        for formatter in (lambda body:b'x'*8388609,lambda body:b'{}',lambda body:b'{}\n\n',lambda body:'{}\n'):
            with self.subTest(formatter=formatter),self.assertRaises(HaReadError):self.read(encode_response=formatter)
        async def later():return b'{}\n'
        with self.assertRaises(HaReadError):self.read(encode_response=lambda body:later())

    def test_actual_sqlite_audit_failure_initial_and_after_encoding(self):
        def break_audit():
            with self.store._connect() as connection:
                connection.execute("CREATE TRIGGER synthetic_audit_fault BEFORE INSERT ON audit_events "
                    "BEGIN SELECT RAISE(ABORT, 'synthetic audit fault'); END")
        def formatter(body):break_audit();return body+b'\n'
        with self.assertRaises((PermissionError,sqlite3.Error)):
            self.read(encode_response=formatter)
        before=(len(self.secret_calls),len(self.sessions),len(self.rest),len(self.config_reads))
        with self.assertRaises((PermissionError,sqlite3.Error)):self.read()
        self.assertEqual(before,(len(self.secret_calls),len(self.sessions),len(self.rest),len(self.config_reads)))

    def test_revoked_empty_global_gate_before_protected_file(self):
        self.revoke()
        with self.assertRaises(PermissionError):self.read()
        self.assertEqual(self.config_reads,[]);self.assertEqual(self.secret_calls,[]);self.assertEqual(self.sessions,[])

    def test_after_format_policy_change_rejects_without_additional_provider(self):
        def formatter(body):
            with self.store._connect() as connection:
                connection.execute('UPDATE households SET policy_version=policy_version+1 WHERE id=?',
                    (str(self.context.household_id),))
            return body+b'\n'
        with self.assertRaises(PermissionError):
            self.read(encode_response=formatter)
        self.assertEqual(len(self.sessions),2);self.assertEqual(len(self.rest),1)

    def test_unsupported_endpoint_group_and_exact_pair_before_key(self):
        original=self.spec
        for bad in ('endpoint','group','binding'):
            if bad=='endpoint':
                transport=replace(original.transport,endpoints=('https://example.test',))
                self.spec=replace(original,transport=transport,binding=replace(original.binding,
                    transport_fingerprint=transport.fingerprint))
            elif bad=='group':
                old=original.interpretation.devices[0]
                device=replace(old,binding=replace(old.binding,identity=replace(old.binding.identity,
                    entity_id='group.example',platform='group')))
                interpretation=replace(original.interpretation,devices=(device,))
                self.spec=replace(original,interpretation=interpretation,binding=replace(original.binding,
                    interpretation_fingerprint=interpretation.fingerprint))
            else:self.spec=original
            self.generation+=1
            with self.subTest(bad=bad),self.assertRaises((PermissionError,ValueError)):
                if bad=='binding':self.broker.read_device(self.context,self.spec.binding.source_id,uuid4())
                else:self.read()
        self.assertEqual(self.secret_calls,[]);self.assertEqual(self.sessions,[])

    def test_full_frame_inclusive_cap_and_no_timestamp_refresh(self):
        frame=b'x'*8388607+b'\n'
        self.assertEqual(self.read(encode_response=lambda body:frame),frame)
        initial=self.now()
        def formatter(body):self.seconds+=1;return body+b'\n'
        result=json.loads(self.read(encode_response=formatter))
        self.assertEqual(result['as_of'],initial.isoformat().replace('+00:00','Z'))

    def test_first_registry_cannot_be_rejuvenated_by_later_state(self):
        original=self.security.proposals.authorize_resource; delayed=False
        def authorize(context,tool,resource,**kwargs):
            nonlocal delayed
            result=original(context,tool,resource,**kwargs)
            if self.trace.count('closed')==1 and not self.rest and tool==HaReadTools().entity and not delayed:
                self.seconds+=1;delayed=True
            return result
        def formatter(body):self.seconds+=1.1;return body+b'\n'
        with patch.object(self.security.proposals,'authorize_resource',side_effect=authorize):
            with self.assertRaisesRegex(ValueError,'registry_observation_stale'):
                self.read(encode_response=formatter)
        self.assertTrue(delayed)

    def test_same_metadata_descriptor_clone_is_not_authority(self):
        original=self.security.proposals.authorize_resource
        def authorize(context,tool,resource,**kwargs):
            call=original(context,tool,resource,**kwargs)
            if tool==HaReadTools().entity:return replace(call,descriptor=replace(call.descriptor))
            return call
        with patch.object(self.security.proposals,'authorize_resource',side_effect=authorize):
            with self.assertRaises(HaReadError):self.read()
        self.assertEqual(self.secret_calls,[]);self.assertEqual(self.sessions,[])

    def test_credential_version_rotation_inside_resolve_before_any_provider(self):
        def hook(name):
            if name=='secret':
                account=replace(self.spec.binding.account,credential=replace(
                    self.spec.binding.account.credential,version=2))
                self.spec=replace(self.spec,binding=replace(self.spec.binding,account=account))
                self.generation+=1
        self.hook=hook
        with self.assertRaises(PermissionError):self.read()
        self.assertEqual(len(self.secret_calls),1);self.assertEqual(self.sessions,[]);self.assertEqual(self.rest,[])

    def change_limits(self, **changes):
        interpretation=replace(self.spec.interpretation,
            limits=replace(self.spec.interpretation.limits,**changes))
        self.spec=replace(self.spec,interpretation=interpretation,binding=replace(self.spec.binding,
            interpretation_fingerprint=interpretation.fingerprint));self.generation+=1

    def test_failed_rest_page_includes_overflow_probe_within_page_cap(self):
        self.change_limits(max_page_bytes=65536)
        self.body_override=b'x'*65537
        with self.assertRaises(ValueError):self.read()
        self.assertEqual(len(self.body_reads),1)
        requested,consumed=self.body_reads[0]
        self.assertLessEqual(requested,65536)
        self.assertLessEqual(consumed,65536)
        # Failure occurs in the middle; no actual aggregate overflow is claimed.
        self.assertEqual(len(self.sessions),1)

    def test_minimum_total_reserves_rest_overflow_probe_before_key(self):
        self.change_limits(max_page_bytes=65536,max_total_bytes=393344)
        with self.assertRaises(HaReadError):self.read()
        self.assertEqual(self.secret_calls,[]);self.assertEqual(self.sessions,[]);self.assertEqual(self.body_reads,[])

    def test_minimum_supported_total_has_128_byte_rest_cap_and_one_probe(self):
        self.change_limits(max_page_bytes=65536,max_total_bytes=393345)
        self.body_override=json.dumps({'entity_id':self.target.identity.entity_id,'state':'on',
            'last_updated':(self.now()-timedelta(seconds=1)).isoformat()},separators=(',',':')).encode()
        self.assertLessEqual(len(self.body_override),128)
        self.assertEqual(json.loads(self.read())['state'],'reported')
        self.assertEqual(self.body_reads,[(129,len(self.body_override))])
        self.assertEqual(6*65536+self.body_reads[0][0],393345)

    def view(self, source_id=None, **kwargs):
        return self.broker.view_devices(self.context,source_id,**kwargs)

    def configure_view_policy(self, rules):
        self.config=replace(self.config,policy=PolicySnapshot.create(1,tuple(rules)))
        self.bootstrap();self.broker=self.make_broker()

    def multiple_devices(self, spec, count):
        old=spec.interpretation.devices[0]
        devices=tuple(replace(old,binding=replace(old.binding,id=UUID(int=1000+n),
            identity=replace(old.binding.identity,registry_id='registry-'+str(n),
                entity_id='light.fixture_'+str(n),unique_id='unique-'+str(n)))) for n in range(count))
        interpretation=replace(spec.interpretation,devices=devices)
        return replace(spec,interpretation=interpretation,binding=replace(spec.binding,
            interpretation_fingerprint=interpretation.fingerprint))

    def second_source(self, spec):
        sid=UUID(int=500)
        devices=tuple(replace(device,binding=replace(device.binding,instance_id=sid))
            for device in spec.interpretation.devices)
        interpretation=replace(spec.interpretation,devices=devices)
        binding=replace(spec.binding,source_id=sid,resource=replace(spec.binding.resource,
            resource_id=str(sid),collection_id=str(sid)),provider_source_key='public-secondary-instance',
            interpretation_fingerprint=interpretation.fingerprint)
        return replace(spec,interpretation=interpretation,binding=binding)

    def test_metadata_dual_grants_opaque_pair_and_zero_acquisition(self):
        with patch('home_mcp_server.ha_read_broker.version',side_effect=AssertionError('metadata needs no WS readiness')):
            value=json.loads(self.view())
        self.assertEqual(value['devices'],[{'source_id':str(self.spec.binding.source_id),
            'id':str(self.target.id),'label':'Example light','allowed_operations':['entity.read_state']}])
        self.assertEqual(value['page'],{'state':'complete'})
        self.assertEqual(self.secret_calls,[]);self.assertEqual(self.sessions,[]);self.assertEqual(self.rest,[])
        self.assertNotIn('Protected instance',json.dumps(value));self.assertNotIn('fingerprint',json.dumps(value))

    def test_metadata_source_only_and_entity_only_grants_empty_without_hidden_caps(self):
        self.change_limits(max_output_bytes=1)
        for rules in ((self.rules[0],),(self.rules[1],),()):
            self.configure_view_policy(rules)
            self.assertEqual(json.loads(self.view())['devices'],[])
        self.assertEqual(self.secret_calls,[]);self.assertEqual(self.sessions,[])

    def test_metadata_unknown_and_denied_selector_uniform_empty(self):
        self.configure_view_policy((self.rules[0],))
        denied=json.loads(self.view(self.spec.binding.source_id))
        unknown=json.loads(self.view(uuid4()))
        for value in (denied,unknown):value.pop('read_context')
        self.assertEqual(denied,unknown)

    def test_metadata_pair_identity_and_unselected_caps_do_not_authorize_or_limit(self):
        other=self.second_source(self.spec)
        self.document_specs=(self.spec,other)
        self.configure_view_policy(replace(rule,collection_id=None) for rule in self.rules)
        all_rows=json.loads(self.view())['devices']
        self.assertEqual(len(all_rows),2);self.assertEqual(all_rows[0]['id'],all_rows[1]['id'])
        self.assertNotEqual(all_rows[0]['source_id'],all_rows[1]['source_id'])
        low=replace(self.spec.interpretation,limits=replace(self.spec.interpretation.limits,max_output_bytes=1))
        low_spec=replace(self.spec,interpretation=low,binding=replace(self.spec.binding,interpretation_fingerprint=low.fingerprint))
        self.document_specs=(low_spec,other);self.generation+=1
        self.assertEqual(len(json.loads(self.view(other.binding.source_id))['devices']),1)
        with self.assertRaises(ValueError):self.view()

    def test_metadata_visible_item_limit_and_256_bound_whole_failure_no_truncation(self):
        many=self.multiple_devices(self.spec,256)
        other=self.second_source(self.spec)
        self.document_specs=(many,other)
        self.configure_view_policy(replace(rule,collection_id=None) for rule in self.rules)
        calls=[];original=self.security.proposals.authorize_resources
        def batch(context,tool,resources,**kwargs):
            calls.append((tool,len(resources)));return original(context,tool,resources,**kwargs)
        with patch.object(self.security.proposals,'authorize_resources',side_effect=batch):
            with self.assertRaises(HaReadError):self.view()
        self.assertIn((HaReadTools().entity,256),calls);self.assertIn((HaReadTools().entity,1),calls)
        self.assertEqual(len(json.loads(self.view(many.binding.source_id))['devices']),256)
        interpretation=replace(many.interpretation,limits=replace(many.interpretation.limits,max_items=255))
        many=replace(many,interpretation=interpretation,binding=replace(many.binding,
            interpretation_fingerprint=interpretation.fingerprint))
        self.document_specs=(many,other);self.generation+=1
        with self.assertRaises(HaReadError):self.view(many.binding.source_id)
        self.assertEqual(len(json.loads(self.view(other.binding.source_id))['devices']),1)
        self.assertEqual(self.secret_calls,[]);self.assertEqual(self.sessions,[])

    def test_metadata_post_format_source_drift_and_new_visible_membership(self):
        def formatter(body):self.rotate();return body+b'\n'
        with self.assertRaises(HaReadError):self.view(encode_response=formatter)
        def add_device(body):
            self.spec=self.multiple_devices(self.spec,2);self.generation+=1
            return body+b'\n'
        with self.assertRaises(HaReadError):self.view(encode_response=add_device)
        self.assertEqual(self.secret_calls,[]);self.assertEqual(self.rest,[])

    def test_metadata_empty_global_revocation_and_after_format_real_audit_failure(self):
        self.configure_view_policy(())
        def revoked(body):self.revoke();return body+b'\n'
        with self.assertRaises(PermissionError):self.view(encode_response=revoked)
        self.bootstrap();self.broker=self.make_broker()
        def broken(body):
            with self.store._connect() as connection:
                connection.execute("CREATE TRIGGER synthetic_view_fault BEFORE INSERT ON audit_events "
                    "BEGIN SELECT RAISE(ABORT, 'synthetic'); END")
            return body+b'\n'
        with self.assertRaises((PermissionError,sqlite3.Error)):self.view(encode_response=broken)
        self.assertEqual(self.secret_calls,[]);self.assertEqual(self.rest,[])

    def test_metadata_global_error_identity_and_slow_last_entity_batch(self):
        error=OSError('synthetic audit failure')
        with patch.object(self.security.proposals,'authorize_resources',side_effect=error):
            with self.assertRaises(OSError) as result:self.view()
        self.assertIs(result.exception,error);self.assertEqual(self.config_reads,[])
        original=self.security.proposals.authorize_resources;count=0
        def batch(context,tool,resources,**kwargs):
            nonlocal count
            result=original(context,tool,resources,**kwargs)
            if tool==HaReadTools().entity and resources:
                count+=1
                if count==2:self.seconds+=10.001
            return result
        with patch.object(self.security.proposals,'authorize_resources',side_effect=batch):
            with self.assertRaises(HaReadError):self.view()
        self.assertEqual(count,2);self.assertEqual(self.secret_calls,[]);self.assertEqual(self.sessions,[])

    def test_metadata_only_actual_typed_item_denials_filter_and_structural_fault_aborts(self):
        self.spec=self.multiple_devices(self.spec,2)
        denied_id=self.spec.interpretation.devices[0].binding.id
        deny=replace(self.rules[1],rule_id=uuid4(),effect=RuleEffect.DENY,resource_id=str(denied_id))
        self.configure_view_policy((*self.rules,deny))
        rows=json.loads(self.view())['devices']
        self.assertEqual(len(rows),1);self.assertNotEqual(rows[0]['id'],str(denied_id))
        original=self.security.proposals.authorize_resources
        def broken(context,tool,resources,**kwargs):
            result=original(context,tool,resources,**kwargs)
            return [] if resources else result
        with patch.object(self.security.proposals,'authorize_resources',side_effect=broken):
            with self.assertRaises(HaReadError):self.view()
        self.assertEqual(self.secret_calls,[]);self.assertEqual(self.sessions,[])

    def test_metadata_visible_deadline_and_output_caps_ignore_unselected_low_caps(self):
        other=self.second_source(self.spec)
        low=replace(self.spec.interpretation,limits=replace(self.spec.interpretation.limits,
            aggregate_seconds=1,request_seconds=1,max_output_bytes=1,max_items=1))
        low_spec=replace(self.spec,interpretation=low,binding=replace(self.spec.binding,
            interpretation_fingerprint=low.fingerprint))
        self.document_specs=(low_spec,other)
        self.configure_view_policy(replace(rule,collection_id=None) for rule in self.rules)
        def slow(body):self.seconds+=1.1;return body+b'\n'
        self.assertEqual(len(json.loads(self.view(other.binding.source_id,encode_response=slow))['devices']),1)
        self.document_specs=(replace(low_spec,interpretation=replace(low,
            limits=replace(low.limits,max_output_bytes=1048576)),binding=replace(low_spec.binding,
                interpretation_fingerprint=replace(low,limits=replace(low.limits,max_output_bytes=1048576)).fingerprint)),other)
        self.generation+=1
        with self.assertRaises(HaReadError):self.view(self.spec.binding.source_id,encode_response=slow)
        self.assertEqual(self.secret_calls,[]);self.assertEqual(self.sessions,[])

    def test_metadata_policy_change_after_formatter_and_frame_contract(self):
        def formatter(body):
            with self.store._connect() as connection:
                connection.execute('UPDATE households SET policy_version=policy_version+1 WHERE id=?',
                    (str(self.context.household_id),))
            return body+b'\n'
        with self.assertRaises(PermissionError):self.view(encode_response=formatter)
        self.bootstrap();self.broker=self.make_broker()
        for formatter in (lambda body:b'{}',lambda body:b'{}\n\n',lambda body:b'x'*8388609):
            with self.subTest(formatter=formatter),self.assertRaises(HaReadError):self.view(encode_response=formatter)
        self.assertEqual(self.secret_calls,[]);self.assertEqual(self.sessions,[])

    def tearDown(self):
        self.socket_block.assert_not_called();self.dns_block.assert_not_called()

"""Actual canonical bootstrap/verifier/SQLite; synthetic file boundaries and wire only."""
import base64
from dataclasses import replace
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import unittest
from unittest.mock import patch

from home_mcp_server import runtime as runtime_module, server
from home_mcp_server.runtime import REQUEST_CONTEXT_META_KEY, DISPATCHER_AUDIENCE
from home_mcp_server.security import HmacContextEnvelopeCodec, SecretReference
from home_mcp_server.security.factory_config import load_factory_config
from home_mcp_server.security.resource_resolution import reject_single_target_resolution
from home_mcp_server.source_read_runtime import SourceReadRuntime, SOURCE_RPC_TOOL_NAMES
from home_mcp_server.source_read_rpc_schema import SOURCE_READ_METHODS
from . import test_source_read_broker as broker_fixture
from .test_source_read_broker import event, page
from .security.test_durable_security import KEY, make_store
from . import test_ha_read_broker as ha_fixture
from home_mcp_server.ha_read_rpc_schema import HA_SOURCE_READ_METHODS
from uuid import uuid4


FACTORY='home_mcp_server.security.factories:create_mcp_security_runtime'
VIEW='home/sources/google/view'


class HaSourceRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.system_root=os.environ.get('SystemRoot')
        self.fixture=ha_fixture.HaReadBrokerTests('runTest');self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)
        f=self.fixture
        self.reference=SecretReference('mounted-versioned','public-ha-runtime',1,
            owner_principal_id=f.spec.binding.account.credential.owner_principal_id)
        f.spec=replace(f.spec,binding=replace(f.spec.binding,account=replace(f.spec.binding.account,
            credential=self.reference)))
        self.directory=Path(f.temp.name);self.key_file=self.directory/'runtime-key';self.key_file.write_bytes(KEY)
        self.policy_file=self.directory/'runtime-policy.json';self.secret_reads=[]
        def secret_read(path,**kwargs):
            self.secret_reads.append(path)
            return json.dumps({'schema_version':1,'active':True,'reference':{
                'provider':self.reference.provider,'opaque_id':self.reference.opaque_id,'version':1,
                'owner_principal_id':str(self.reference.owner_principal_id),'service_account_id':None},
                'value_base64':base64.b64encode(b'public-synthetic-token').decode()}).encode()
        self.enterContext(patch('home_mcp_server.security.mounted_secrets.read_protected_linux_file',side_effect=secret_read))
        self.environment={'HOME_MCP_PROFILE':'family','HOME_MCP_SECURITY_POLICY_FILE':str(self.policy_file),
            'HOME_MCP_SECURITY_CONTEXT_KEY_FILE':str(self.key_file),
            'HOME_MCP_SOURCE_READ_SPEC_FILE':'/secure/public-source.json',
            'HOME_MCP_MOUNTED_SECRET_ROOT':'/secure/public-secrets'}
        self.enterContext(patch.dict(os.environ,self.environment,clear=True))
        self.load()

    def load(self, google=False, ha=True, normal=False):
        os.environ['HOME_MCP_GOOGLE_READS']='read-only' if google else 'off'
        os.environ['HOME_MCP_HA_READS']='read-only' if ha else 'off'
        task={'HOME_MCP_TRELLO_API_KEY':'synthetic','HOME_MCP_TRELLO_TOKEN':'synthetic',
            'HOME_MCP_TRELLO_BOARD_SHORT_LINK':'ExampleB','HOME_MCP_TRELLO_ACCESS':'read-write',
            'HOME_MCP_TODOIST_TOKEN':'x'*30,'HOME_MCP_TODOIST_PROJECT_ID':'projectsynthetic',
            'HOME_MCP_TODOIST_ACCESS':'read-write'}
        for key,value in task.items():
            if normal:os.environ[key]=value
            else:os.environ.pop(key,None)
        source=SourceReadRuntime('/secure/public-source.json','/secure/public-secrets',
            google_enabled=google,ha_enabled=ha)
        ordinary=runtime_module._family_bindings()
        descriptors=[binding.descriptor for binding in (*ordinary.values(),*source.bindings.values())]
        def descriptor(d):
            value={key:getattr(d,key) for key in ('descriptor_id','descriptor_version','tool_name','operation',
                'resource_type','connector_audience','risk_class','requires_prepared_mutation')}
            value['action']=d.action.value
            if d.target_resolver is reject_single_target_resolution:value['target_scope']='server_resources'
            else:value['resource_id']='synthetic-static'
            return value
        f=self.fixture
        def member(m):
            return {'principal_id':str(m.principal_id),'membership_id':str(m.membership_id),'login':m.login,
                'display_name':m.display_name,'role':m.role.value,'session_version':1,'active':True,
                'tailscale_subject':m.tailscale_subject,'tailscale_login':m.tailscale_login}
        def rule(r):
            return {'id':str(r.rule_id),'effect':r.effect.value,'action':r.action.value,'operation':r.operation,
                'resource_type':r.resource_type,'principal_id':str(r.principal_id),'collection_id':r.collection_id,
                'resource_id':r.resource_id,'ownership_scope':r.ownership_scope.value}
        self.policy={'household':{'id':str(f.config.household_id),'name':'Public runtime household','policy_version':1},
            'members':[member(m) for m in f.config.members],'descriptors':[descriptor(d) for d in descriptors],
            'rules':[rule(r) for r in f.rules] if ha else []}
        self.policy_file.write_text(json.dumps(self.policy),encoding='utf-8')
        self.database=self.directory/('actual-runtime-'+str(uuid4())+'.sqlite3')
        self.runtime=runtime_module.load_family_runtime(FACTORY,str(self.database))
        self.store=make_store(self.database,load_factory_config(self.policy_file))
        self.context=self.store.context_for_login(f.config.members[0].login,now=datetime.now(timezone.utc))

    def params(self,**arguments):
        envelope=HmacContextEnvelopeCodec(KEY).mint(self.context,audience=DISPATCHER_AUDIENCE,
            now=datetime.now(timezone.utc),lifetime=timedelta(minutes=5))
        return arguments|{'_meta':{REQUEST_CONTEXT_META_KEY:envelope}}

    def message(self,method='home/sources/home_assistant/view',params=None,identifier='Café🙂'):
        return {'jsonrpc':'2.0','id':identifier,'method':method,'params':self.params() if params is None else params}

    def invoke(self,method='home/sources/home_assistant/view',params=None):
        reply=server._dispatch(self.message(method,params),self.runtime)
        return json.loads(reply.frame) if hasattr(reply,'frame') else reply

    def test_actual_four_mode_groups_and_configured_catalog_counts(self):
        for normal in (False,True):
            for google,ha,count in ((False,False,0),(True,False,4),(False,True,2),(True,True,6)):
                with self.subTest(normal=normal,google=google,ha=ha):
                    self.load(google,ha,normal)
                    self.assertEqual(len(self.runtime.registry.list()),count+(23 if normal else 0))
                    self.assertEqual(len(self.runtime.rpc_bindings),count)
                    self.assertIs(self.runtime.security.kernel.registry,self.runtime.registry)
                    for binding in self.runtime.rpc_bindings.values():
                        self.assertIs(binding.descriptor,self.runtime.registry.require(binding.descriptor.tool_name))
                    with self.store._connect() as db:
                        rows=db.execute("SELECT static_resource_id FROM tool_descriptors WHERE tool_name LIKE 'home_ha_%'").fetchall()
                    self.assertTrue(all(row[0] is None for row in rows))
        self.assertEqual(self.fixture.config_reads,[]);self.assertEqual(self.secret_reads,[])

    def test_real_ha_handlers_metadata_state_and_hidden_legacy(self):
        f=self.fixture
        result=self.invoke()['result'];self.assertEqual(result['devices'][0]['id'],str(f.target.id))
        self.assertEqual(self.secret_reads,[]);self.assertEqual(f.sessions,[])
        result=self.invoke('home/sources/home_assistant/read_state',self.params(
            source_id=str(f.spec.binding.source_id),binding_id=str(f.target.id)))['result']
        self.assertEqual(result['reported_state'],'on');self.assertEqual(len(f.sessions),2)
        self.assertEqual(len(f.rest),1);self.assertEqual(len(self.secret_reads),1)
        self.assertEqual(self.runtime.catalog(),[])
        for method,binding in self.runtime.rpc_bindings.items():
            for name in (method,binding.descriptor.tool_name):
                response=server._dispatch(self.message('tools/call',{'name':name,'arguments':{}}),self.runtime)
                self.assertTrue(response['result']['isError'])
                owner=server._dispatch(self.message('tools/call',{'name':name,'arguments':{}}),server.HomeClients())
                self.assertTrue(owner['result']['isError'])
        self.assertEqual(len(f.rest),1)

    def test_ha_closed_pair_context_ids_notifications_and_disabled_no_io(self):
        for method in HA_SOURCE_READ_METHODS:
            for params in ({},{'_meta':{REQUEST_CONTEXT_META_KEY:'forged'}}):self.assertIn('error',self.invoke(method,params))
            self.assertEqual(self.invoke(method,self.params(read_context=str(uuid4())))['error']['code'],-32602)
            notification=self.message(method);notification.pop('id');self.assertIsNone(server._dispatch(notification,self.runtime))
            for identifier in (None,True,1.5,2**53):
                self.assertEqual(server._dispatch(self.message(method,identifier=identifier),self.runtime)['error']['code'],-32600)
        self.assertIn('error',self.invoke('home/sources/home_assistant/read_state',self.params(
            source_id=str(self.fixture.spec.binding.source_id),binding_id=str(uuid4()))))
        self.load(ha=False)
        self.assertEqual(self.invoke()['error']['code'],-32601)
        self.assertEqual(self.secret_reads,[]);self.assertEqual(self.fixture.sessions,[])

    def test_ha_final_frame_revocation_and_actual_audit_fault_zero_publication(self):
        original=server.make_source_rpc_encoder
        def wrapping(identifier):
            encoder=original(identifier)
            def encode(body):
                frame=encoder(body)
                with self.store._connect() as db:db.execute('UPDATE sessions SET revoked_at=? WHERE id=?',
                    (datetime.now(timezone.utc).isoformat(),str(self.context.session_id)))
                return frame
            return encode
        with patch.object(server,'make_source_rpc_encoder',side_effect=wrapping):
            response=self.invoke()
        self.assertNotIn('result',response);self.assertEqual(response['error']['data'],{'source_read_error':'forbidden'})
        self.assertEqual(self.secret_reads,[]);self.assertEqual(self.fixture.sessions,[])
        self.load()
        def fault_wrapper(identifier):
            encoder=original(identifier)
            def encode(body):
                frame=encoder(body)
                with self.store._connect() as db:db.execute("CREATE TRIGGER ha_audit_fault BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'public fault'); END")
                return frame
            return encode
        with patch.object(server,'make_source_rpc_encoder',side_effect=fault_wrapper):response=self.invoke()
        self.assertNotIn('result',response);self.assertEqual(response['error']['data'],{'source_read_error':'unavailable'})

    def test_ha_binary_one_frame_and_preparation_revocation_before_handler(self):
        class CountBuffer(io.BytesIO):
            def __init__(self):super().__init__();self.calls=[]
            def write(self,value):self.calls.append(value);return super().write(value)
        sink=CountBuffer();output=io.TextIOWrapper(sink,encoding='utf-8',newline='\r\n')
        server.serve(io.StringIO(json.dumps(self.message())+'\n'),output,self.runtime)
        self.assertEqual(len(sink.calls),1);self.assertEqual(sink.getvalue().count(b'\n'),1)
        self.assertNotIn(b'\r',sink.getvalue());self.assertEqual(json.loads(sink.getvalue())['id'],'Café🙂');output.detach()
        outer=self
        class RevokingSink:
            buffer=CountBuffer()
            def flush(self):
                with outer.store._connect() as db:db.execute('UPDATE sessions SET revoked_at=? WHERE id=?',
                    (datetime.now(timezone.utc).isoformat(),str(outer.context.session_id)))
        sink=RevokingSink()
        server.serve(io.StringIO(json.dumps(self.message())+'\n'),sink,self.runtime)
        self.assertNotIn('result',json.loads(sink.buffer.getvalue()))
        self.assertEqual(self.secret_reads,[]);self.assertEqual(self.fixture.sessions,[])

    def test_modes_floor_group_subsets_clone_and_flag_selection_fail_closed(self):
        for value in ('','READ-ONLY',' read-only','false'):
            with patch.dict(os.environ,{'HOME_MCP_HA_READS':value}):
                with self.assertRaises(ValueError):runtime_module.load_family_runtime(FACTORY,str(self.directory/'invalid.sqlite3'))
        with patch('home_mcp_server.source_read_runtime.sys.version_info',(3,10)):
            with self.assertRaises(ValueError):SourceReadRuntime('/secure/public.json','/secure/secrets',google_enabled=False,ha_enabled=True)
        from home_mcp_server.source_read_runtime import RpcReadBinding
        method,binding=next(iter(self.runtime.rpc_bindings.items()))
        with self.assertRaises(ValueError):replace(self.runtime,rpc_bindings={method:binding})
        with self.assertRaises(ValueError):RpcReadBinding(method,replace(binding.descriptor,connector_audience='calendar'),binding.handler)
        with self.assertRaises(ValueError):replace(self.runtime,rpc_bindings={**self.runtime.rpc_bindings,
            method:replace(binding,descriptor=replace(binding.descriptor))})
        wrong=SourceReadRuntime('/secure/public.json','/secure/secrets',google_enabled=True,ha_enabled=False)
        with patch('home_mcp_server.source_read_runtime.SourceReadRuntime',return_value=wrong):
            with self.assertRaises(ValueError):runtime_module.load_family_runtime(FACTORY,str(self.directory/'wrong-mode.sqlite3'))

    def test_real_shared_registry_and_credential_store_composition(self):
        from home_mcp_server.source_read_broker import GoogleReadBroker
        from home_mcp_server.ha_read_broker import HomeAssistantReadBroker
        observed=[]
        def google(*args,**kwargs):observed.append(('google',args));return GoogleReadBroker(*args,**kwargs)
        def ha(*args,**kwargs):observed.append(('ha',args));return HomeAssistantReadBroker(*args,**kwargs)
        with patch('home_mcp_server.source_read_broker.GoogleReadBroker',side_effect=google),patch(
                'home_mcp_server.ha_read_broker.HomeAssistantReadBroker',side_effect=ha):
            self.load(google=True,ha=True)
        self.assertEqual([name for name,_ in observed],['google','ha'])
        for index in (0,1,2):self.assertIs(observed[0][1][index],observed[1][1][index])
        self.assertIs(observed[0][1][0],self.runtime.security)
        self.assertEqual(self.fixture.config_reads,[]);self.assertEqual(self.secret_reads,[])

    def test_fresh_process_optional_import_matrix_including_actual_ha_error_path(self):
        script=r'''
import importlib.abc,io,json,os,sys
payload=json.loads(sys.stdin.read());forbidden=set(payload['forbidden']);attempts=[]
class Guard(importlib.abc.MetaPathFinder):
    def find_spec(self,fullname,path=None,target=None):
        if fullname.split('.')[0] in forbidden:
            attempts.append(fullname);raise ImportError('Blocked optional dependency')
sys.meta_path.insert(0,Guard())
from home_mcp_server import server
if payload['owner']:
    sys.stdin=io.StringIO('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n{"jsonrpc":"2.0","id":2,"method":"ping","params":{}}\n')
    output=io.StringIO();sys.stdout=output;server.main();sys.stdout=sys.__stdout__
    assert len(output.getvalue().splitlines())==2
    count=0
else:
    runtime=server.load_family_runtime(os.environ['HOME_MCP_SECURITY_FACTORY'],os.environ['HOME_MCP_SECURITY_DATABASE'])
    count=len(runtime.rpc_bindings);assert count==payload['expected']
    for method in ('initialize','ping'):
        reply=server._dispatch({'jsonrpc':'2.0','id':1,'method':method,'params':{}},runtime)
        assert 'result' in reply
    if payload.get('message'):
        reply=server._dispatch(payload['message'],runtime)
        response=json.loads(reply.frame)
        assert 'result' not in response and response['error']['data']=={'source_read_error':'unavailable'}
assert not attempts,attempts
print(json.dumps({'count':count,'forbidden_attempts':attempts,'error_path':bool(payload.get('message'))}))
'''
        for owner,google,ha in ((True,False,False),(False,False,False),(False,True,False),(False,False,True)):
            with self.subTest(owner=owner,google=google,ha=ha):
                self.load(google=google,ha=ha)
                environment=os.environ.copy()
                if self.system_root:environment['SystemRoot']=self.system_root
                environment['HOME_MCP_PROFILE']='owner' if owner else 'family'
                if owner:
                    # The import probe must never depend on the owner's private .env.
                    environment['YNAB_PAT']='synthetic-initialize-only'
                environment['HOME_MCP_SECURITY_FACTORY']=FACTORY
                environment['HOME_MCP_SECURITY_DATABASE']=str(self.database)
                forbidden=['icalendar','dateutil'] if ha else ['websockets'] if google else ['icalendar','dateutil','websockets']
                payload={'owner':owner,'forbidden':forbidden,'expected':4 if google else 2 if ha else 0,
                    'message':self.message() if ha else self.message(VIEW) if google else None}
                process=subprocess.run([sys.executable,'-B','-Werror','-c',script],input=json.dumps(payload).encode(),
                    capture_output=True,timeout=20,env=environment)
                self.assertEqual(process.returncode,0,process.stderr.decode(errors='replace'))
                self.assertEqual(json.loads(process.stdout)['forbidden_attempts'],[])

    def test_actual_ha_subprocess_binary_source_frame(self):
        script="""import io,json,sys
from tests.test_source_read_runtime import HaSourceRuntimeTests
from home_mcp_server.server import serve
t=HaSourceRuntimeTests();t.setUp()
try:serve(io.StringIO(json.dumps(t.message())+'\\n'),sys.stdout,t.runtime)
finally:t.doCleanups()
"""
        environment=os.environ.copy()
        if self.system_root:environment['SystemRoot']=self.system_root
        process=subprocess.run([sys.executable,'-B','-Werror','-c',script],capture_output=True,timeout=20,env=environment)
        self.assertEqual(process.returncode,0,process.stderr.decode(errors='replace'))
        self.assertEqual(process.stdout.count(b'\n'),1);self.assertNotIn(b'\r',process.stdout)
        response=json.loads(process.stdout)
        self.assertEqual(response['id'],'Café🙂');self.assertEqual(set(response),{'jsonrpc','id','result'})
        self.assertIn('devices',response['result']);self.assertNotIn('content',response['result'])

    def test_ha_provider_then_current_session_revocation_returns_no_state(self):
        f=self.fixture
        def hook(name):
            if name=='rest':
                with self.store._connect() as db:db.execute('UPDATE sessions SET revoked_at=? WHERE id=?',
                    (datetime.now(timezone.utc).isoformat(),str(self.context.session_id)))
        f.hook=hook
        response=self.invoke('home/sources/home_assistant/read_state',self.params(
            source_id=str(f.spec.binding.source_id),binding_id=str(f.target.id)))
        self.assertNotIn('result',response);self.assertEqual(response['error']['data'],{'source_read_error':'forbidden'})
        self.assertEqual(len(f.sessions),1);self.assertEqual(len(f.rest),1)


class SourceReadRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.system_root=os.environ.get('SystemRoot')
        self.fixture=broker_fixture.GoogleReadBrokerTests('runTest');self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups);f=self.fixture
        reference=SecretReference('mounted-versioned','synthetic-google',1,
            owner_principal_id=f.spec.binding.account.credential.owner_principal_id)
        f.spec=replace(f.spec,binding=replace(f.spec.binding,account=replace(f.spec.binding.account,credential=reference)))
        self.secret_reads=[]
        def secret_read(path,**kwargs):
            self.secret_reads.append(path)
            return json.dumps({'schema_version':1,'active':True,'reference':{
                'provider':reference.provider,'opaque_id':reference.opaque_id,'version':1,
                'owner_principal_id':str(reference.owner_principal_id),'service_account_id':None},
                'value_base64':base64.b64encode(b'synthetic-read-token').decode()}).encode()
        self.secret_reader=secret_read
        self.secret_patch=patch('home_mcp_server.security.mounted_secrets.read_protected_linux_file',side_effect=secret_read)
        self.secret_patch.start();self.addCleanup(self.secret_patch.stop)
        directory=Path(f.temp.name);self.database=directory/'runtime.sqlite3'
        self.policy_file=directory/'policy.json';key_file=directory/'context-key';key_file.write_bytes(KEY)
        environment={'HOME_MCP_GOOGLE_READS':'read-only','HOME_MCP_SOURCE_READ_SPEC_FILE':'/secure/synthetic-spec.json',
            'HOME_MCP_MOUNTED_SECRET_ROOT':'/secure/synthetic-secrets','HOME_MCP_SECURITY_POLICY_FILE':str(self.policy_file),
            'HOME_MCP_SECURITY_CONTEXT_KEY_FILE':str(key_file),'HOME_MCP_TRELLO_API_KEY':'synthetickey',
            'HOME_MCP_TRELLO_TOKEN':'synthetictoken','HOME_MCP_TRELLO_BOARD_SHORT_LINK':'ExampleB',
            'HOME_MCP_TRELLO_ACCESS':'read-write','HOME_MCP_TODOIST_TOKEN':'x'*30,
            'HOME_MCP_TODOIST_PROJECT_ID':'projectsynthetic','HOME_MCP_TODOIST_ACCESS':'read-write'}
        self.env=patch.dict(os.environ,environment,clear=True);self.env.start();self.addCleanup(self.env.stop)
        normal=runtime_module._family_bindings();self.assertEqual(len(normal),23)
        source=SourceReadRuntime('/secure/synthetic-spec.json','/secure/synthetic-secrets')
        descriptors=[b.descriptor for b in (*normal.values(),*source.bindings.values())]
        config=f.store.config;member=config.members[0]
        def descriptor(d):
            value={'descriptor_id':d.descriptor_id,'descriptor_version':d.descriptor_version,'tool_name':d.tool_name,
                'action':d.action.value,'operation':d.operation,'resource_type':d.resource_type,
                'connector_audience':d.connector_audience,'risk_class':d.risk_class,
                'requires_prepared_mutation':d.requires_prepared_mutation}
            if d.target_resolver is reject_single_target_resolution:value['target_scope']='server_resources'
            else:value['resource_id']='synthetic-static'
            return value
        def rule(r):
            return {'id':str(r.rule_id),'effect':r.effect.value,'action':r.action.value,'operation':r.operation,
                'resource_type':r.resource_type,'principal_id':str(member.principal_id),
                'collection_id':r.collection_id,'resource_id':r.resource_id,'ownership_scope':r.ownership_scope.value}
        self.policy={'household':{'id':str(config.household_id),'name':'Synthetic household','policy_version':1},
            'members':[{'principal_id':str(member.principal_id),'membership_id':str(member.membership_id),
                'login':member.login,'display_name':'Synthetic Member','role':member.role.value,
                'session_version':1,'active':True}],
            'descriptors':[descriptor(d) for d in descriptors],'rules':[rule(r) for r in config.policy.rules]}
        self.write_policy()
        self.runtime=runtime_module.load_family_runtime(FACTORY,str(self.database))
        self.store=make_store(self.database,load_factory_config(self.policy_file))
        self.context=self.store.context_for_login(member.login,now=datetime.now(timezone.utc))

    def write_policy(self):self.policy_file.write_text(json.dumps(self.policy),encoding='utf-8')

    def params(self,**arguments):
        envelope=HmacContextEnvelopeCodec(KEY).mint(self.context,audience=DISPATCHER_AUDIENCE,
            now=datetime.now(timezone.utc),lifetime=timedelta(minutes=5))
        return arguments|{'_meta':{REQUEST_CONTEXT_META_KEY:envelope}}

    def message(self,method=VIEW,params=None,request_id='Café 🙂'):
        return {'jsonrpc':'2.0','id':request_id,'method':method,'params':self.params() if params is None else params}

    def invoke(self,method=VIEW,params=None):
        reply=server._dispatch(self.message(method,params),self.runtime)
        self.assertIs(type(reply),server._EncodedSourceReply)
        return json.loads(reply.frame)

    def test_actual_factory_union_null_seed_hidden_catalog_and_legacy_deny(self):
        self.assertEqual(len(self.runtime.registry.list()),27)
        self.assertEqual(set(self.runtime.rpc_bindings),set(SOURCE_READ_METHODS))
        self.assertIs(self.runtime.security.kernel.registry,self.runtime.registry)
        with self.store._connect() as db:
            rows=db.execute("SELECT static_resource_id FROM tool_descriptors WHERE tool_name LIKE 'home_google_%'").fetchall()
        self.assertEqual([r[0] for r in rows],[None]*4)
        self.assertFalse(set(SOURCE_READ_METHODS)&{t['name'] for t in self.runtime.catalog()})
        self.assertFalse(set(SOURCE_RPC_TOOL_NAMES.values())&{t['name'] for t in self.runtime.catalog()})
        for method,binding in self.runtime.rpc_bindings.items():
            self.assertIs(binding.descriptor,self.runtime.registry.require(binding.descriptor.tool_name))
            self.assertIs(binding.descriptor.target_resolver,reject_single_target_resolution)
            result=server._secure_tool_call(self.runtime,self.params(name=method,arguments={}))
            self.assertTrue(result['isError'])
            self.assertTrue(server._secure_tool_call(self.runtime,self.params(name=binding.descriptor.tool_name,arguments={}))['isError'])
        self.assertEqual(self.fixture.reads,[]);self.assertEqual(self.secret_reads,[]);self.assertEqual(self.fixture.wire.calls,[])

    def test_metadata_real_envelope_source_only_no_key_or_provider(self):
        self.policy['rules']=[r for r in self.policy['rules'] if r['operation']=='calendar.source.read'];self.write_policy()
        self.database=Path(self.fixture.temp.name)/'source-only-runtime.sqlite3'
        self.runtime=runtime_module.load_family_runtime(FACTORY,str(self.database))
        config=load_factory_config(self.policy_file);self.store=make_store(self.database,config)
        self.context=self.store.context_for_login(config.members[0].login,now=datetime.now(timezone.utc))
        result=self.invoke()['result']
        self.assertEqual(len(result['sources']),1);self.assertNotIn('allowed_operations',result['sources'][0])
        self.assertEqual(self.secret_reads,[]);self.assertEqual(self.fixture.wire.calls,[])

    def test_real_bindings_method_ceiling_private_projection_and_mounted_store(self):
        expected={'read_freebusy':{'freebusy'},'read_summary':{'summary','freebusy'},'read_details':{'details','freebusy'}}
        for suffix,levels in expected.items():
            self.fixture.wire.pages=[page([event('detail-visible'),event('private',private=True)])]
            result=self.invoke('home/sources/google/'+suffix,self.params(source_id=str(self.fixture.spec.binding.source_id),
                chosen_date='2026-01-03',kind='day'))['result']
            self.assertEqual({x['projection'] for x in result['items']},levels)
        self.assertEqual(len(self.fixture.wire.calls),3);self.assertEqual(len(self.secret_reads),3)

    def test_forged_or_wrong_audience_context_and_meta_override_precede_source_io(self):
        for params in ({}, {'_meta':{REQUEST_CONTEXT_META_KEY:{'principal':'forged'}}},
                {'_meta':{REQUEST_CONTEXT_META_KEY:'forged'}},self.params()|{'_meta':self.params()['_meta']|{'owner':'forged'}}):
            self.assertEqual(self.invoke(params=params)['error']['data'],{'source_read_error':'invalid_request'})
        wrong=HmacContextEnvelopeCodec(KEY).mint(self.context,audience='wrong',now=datetime.now(timezone.utc),lifetime=timedelta(minutes=5))
        self.assertIn('error',self.invoke(params={'_meta':{REQUEST_CONTEXT_META_KEY:wrong}}))
        self.assertEqual(self.fixture.reads,[]);self.assertEqual(self.secret_reads,[]);self.assertEqual(self.fixture.wire.calls,[])

    def test_closed_arguments_notification_and_invalid_ids_do_no_source_work(self):
        for method in SOURCE_READ_METHODS:
            self.assertEqual(self.invoke(method,self.params(owner='forged'))['error']['code'],-32602)
        for method in SOURCE_READ_METHODS:
            message=self.message(method);del message['id']
            self.assertIsNone(server._dispatch(message,self.runtime))
            for identifier in (None,True,1.5,[],2**53):
                self.assertEqual(server._dispatch(self.message(method,request_id=identifier),self.runtime)['error']['code'],-32600)
        self.assertEqual(self.fixture.reads,[]);self.assertEqual(self.secret_reads,[]);self.assertEqual(self.fixture.wire.calls,[])

    def test_frame_then_durable_revocation_returns_error_without_metadata(self):
        original=server.make_source_rpc_encoder
        def encoder(identifier):
            actual=original(identifier)
            def format(body):
                frame=actual(body)
                with self.store._connect() as db:db.execute('UPDATE sessions SET revoked_at=? WHERE id=?',
                    (datetime.now(timezone.utc).isoformat(),str(self.context.session_id)))
                return frame
            return format
        with patch.object(server,'make_source_rpc_encoder',side_effect=encoder):
            result=self.invoke()
        self.assertNotIn('result',result);self.assertEqual(result['error']['data'],{'source_read_error':'forbidden'})
        self.assertEqual(self.secret_reads,[]);self.assertEqual(self.fixture.wire.calls,[])

    def test_final_frame_audit_failure_or_source_rotation_never_returns_data(self):
        original=server.make_source_rpc_encoder
        def encoder(identifier):
            actual=original(identifier)
            def format(body):
                frame=actual(body);self.fixture.rotate();return frame
            return format
        with patch.object(server,'make_source_rpc_encoder',side_effect=encoder):
            result=self.invoke()
        self.assertNotIn('result',result);self.assertEqual(result['error']['data'],{'source_read_error':'unavailable'})
        def audit_encoder(identifier):
            actual=original(identifier)
            def format(body):
                frame=actual(body)
                with self.store._connect() as db:
                    db.execute("CREATE TRIGGER reject_source_frame_audit BEFORE INSERT ON audit_events "
                        "WHEN NEW.event_type LIKE 'resource.batch_%' BEGIN SELECT RAISE(ABORT,'synthetic audit'); END")
                return frame
            return format
        with patch.object(server,'make_source_rpc_encoder',side_effect=audit_encoder):
            result=self.invoke()
        self.assertNotIn('result',result);self.assertEqual(result['error']['data'],{'source_read_error':'unavailable'})
        self.assertEqual(self.secret_reads,[]);self.assertEqual(self.fixture.wire.calls,[])

    def test_final_provider_read_revocation_returns_no_projected_window(self):
        def revoke():
            with self.store._connect() as db:
                db.execute('UPDATE sessions SET revoked_at=? WHERE id=?',
                    (datetime.now(timezone.utc).isoformat(),str(self.context.session_id)))
        self.fixture.wire.hook=revoke;self.fixture.wire.pages=[page([event('detail-visible')])]
        result=self.invoke('home/sources/google/read_details',self.params(source_id=str(self.fixture.spec.binding.source_id),
            chosen_date='2026-01-03',kind='day'))
        self.assertNotIn('result',result);self.assertEqual(result['error']['data'],{'source_read_error':'forbidden'})
        self.assertEqual(len(self.fixture.wire.calls),1)

    def test_revocation_during_actual_mounted_resolve_blocks_first_google_get(self):
        def read_then_revoke(path,**kwargs):
            raw=self.secret_reader(path,**kwargs)
            with self.store._connect() as db:
                db.execute('UPDATE sessions SET revoked_at=? WHERE id=?',
                    (datetime.now(timezone.utc).isoformat(),str(self.context.session_id)))
            return raw
        with patch('home_mcp_server.security.mounted_secrets.read_protected_linux_file',side_effect=read_then_revoke):
            result=self.invoke('home/sources/google/read_details',self.params(source_id=str(self.fixture.spec.binding.source_id),
                chosen_date='2026-01-03',kind='day'))
        self.assertNotIn('result',result);self.assertEqual(result['error']['data'],{'source_read_error':'forbidden'})
        self.assertEqual(len(self.secret_reads),1);self.assertEqual(self.fixture.wire.calls,[])

    def test_fingerprinted_metadata_output_cap_never_publishes_partial_result(self):
        f=self.fixture;i=replace(f.spec.interpretation,limits=replace(f.spec.interpretation.limits,max_output_bytes=1))
        f.spec=replace(f.spec,binding=replace(f.spec.binding,interpretation_fingerprint=i.fingerprint),interpretation=i)
        result=self.invoke();self.assertNotIn('result',result)
        self.assertEqual(result['error']['data'],{'source_read_error':'unavailable'})
        self.assertEqual(self.secret_reads,[]);self.assertEqual(f.wire.calls,[])

    def test_owner_and_unknown_methods_unavailable_and_actual_catalog_hides_sources(self):
        reply=server._dispatch(self.message(),server.HomeClients())
        self.assertEqual(json.loads(reply.frame)['error']['code'],-32601)
        self.assertEqual(self.invoke('home/sources/google/unknown')['error']['code'],-32601)
        catalog=server._dispatch(self.message('tools/list'),self.runtime)['result']['tools']
        self.assertFalse(set(SOURCE_RPC_TOOL_NAMES.values())&{t['name'] for t in catalog})
        self.assertEqual(self.fixture.reads,[]);self.assertEqual(self.secret_reads,[]);self.assertEqual(self.fixture.wire.calls,[])

    def test_actual_stdio_binary_write_once_no_crlf_or_double_result(self):
        class CountBuffer(io.BytesIO):
            def __init__(self):super().__init__();self.writes=[]
            def write(self,value):self.writes.append(value);return super().write(value)
        buffer=CountBuffer();output=io.TextIOWrapper(buffer,encoding='utf-8',newline='\r\n')
        server.serve(io.StringIO(json.dumps(self.message())+'\n'),output,self.runtime)
        raw=buffer.getvalue();self.assertEqual(len(buffer.writes),1);self.assertEqual(raw.count(b'\n'),1)
        self.assertNotIn(b'\r',raw);result=json.loads(raw)
        self.assertIsInstance(result['result'],dict);self.assertEqual(result['id'],'Café 🙂');output.detach()

    def test_text_sink_flush_revocation_precedes_dispatch_and_returns_no_result(self):
        owner=self
        class Sink:
            def __init__(self):self.buffer=io.BytesIO();self.flushes=0
            def write(self,value):raise AssertionError('Source response must use binary sink')
            def flush(self):
                self.flushes+=1
                with owner.store._connect() as db:
                    db.execute('UPDATE sessions SET revoked_at=? WHERE id=?',
                        (datetime.now(timezone.utc).isoformat(),str(owner.context.session_id)))
        sink=Sink();server.serve(io.StringIO(json.dumps(self.message())+'\n'),sink,self.runtime)
        response=json.loads(sink.buffer.getvalue())
        self.assertNotIn('result',response);self.assertEqual(sink.flushes,1)
        self.assertEqual(self.fixture.reads,[]);self.assertEqual(self.secret_reads,[]);self.assertEqual(self.fixture.wire.calls,[])

    def test_raising_sink_preparation_aborts_without_dispatch_or_error_write(self):
        class Sink:
            buffer=io.BytesIO()
            def write(self,value):raise AssertionError('No fallback error write')
            def flush(self):raise RuntimeError('Synthetic sink failure')
        with patch.object(server,'_dispatch',wraps=server._dispatch) as dispatch:
            with self.assertRaises(OSError):
                server.serve(io.StringIO(json.dumps(self.message())+'\n'),Sink(),self.runtime)
        dispatch.assert_not_called();self.assertEqual(Sink.buffer.getvalue(),b'')
        self.assertEqual(self.fixture.reads,[]);self.assertEqual(self.secret_reads,[]);self.assertEqual(self.fixture.wire.calls,[])

    def test_blocked_sink_preparation_precedes_all_handler_authorization_and_io(self):
        entered,released=threading.Event(),threading.Event();errors=[];owner=self
        class Sink:
            def __init__(self):self.target=io.BytesIO();self.lookups=0
            @property
            def buffer(self):
                self.lookups+=1
                if self.lookups!=1:raise AssertionError('Sink lookup after dispatch')
                return self.target
            def write(self,value):raise AssertionError('Source binary only')
            def flush(self):
                entered.set()
                if not released.wait(2):raise OSError('Synthetic bounded preparation timeout')
        sink=Sink()
        def serve():
            try:server.serve(io.StringIO(json.dumps(owner.message())+'\n'),sink,owner.runtime)
            except BaseException as error:errors.append(error)
        original=self.runtime.security.proposals.authorize_resources
        with patch.object(server,'_dispatch',wraps=server._dispatch) as dispatch, \
                patch.object(self.runtime.security.proposals,'authorize_resources',wraps=original) as authorize:
            worker=threading.Thread(target=serve,daemon=True);worker.start()
            try:
                self.assertTrue(entered.wait(1))
                dispatch.assert_not_called();authorize.assert_not_called()
                self.assertEqual(self.fixture.reads,[]);self.assertEqual(self.secret_reads,[]);self.assertEqual(self.fixture.wire.calls,[])
            finally:released.set();worker.join(3)
            self.assertFalse(worker.is_alive());self.assertEqual(errors,[])
            self.assertEqual(dispatch.call_count,1);self.assertGreater(authorize.call_count,0)
        self.assertEqual(sink.lookups,1);self.assertIn('result',json.loads(sink.target.getvalue()))

    def test_short_binary_write_has_no_retry_or_postwrite_flush(self):
        class Buffer:
            def __init__(self):self.writes=0;self.flushes=0
            def write(self,value):self.writes+=1;return len(value)-1
            def flush(self):self.flushes+=1
        class Sink:
            def __init__(self):self.buffer=Buffer()
            def flush(self):pass
            def write(self,value):raise AssertionError('No fallback or retry')
        sink=Sink()
        with self.assertRaises(OSError):server.serve(io.StringIO(json.dumps(self.message())+'\n'),sink,self.runtime)
        self.assertEqual(sink.buffer.writes,1);self.assertEqual(sink.buffer.flushes,0)

    def test_ordinary_owner_dictionary_response_keeps_text_path(self):
        output=io.StringIO()
        server.serve(io.StringIO('{"jsonrpc":"2.0","id":1,"method":"ping"}\n'),output,server.HomeClients())
        self.assertEqual(json.loads(output.getvalue()),{'jsonrpc':'2.0','id':1,'result':{}})
        self.assertEqual(self.fixture.reads,[]);self.assertEqual(self.secret_reads,[]);self.assertEqual(self.fixture.wire.calls,[])

    def test_missing_binary_sink_fails_before_source_work(self):
        output=io.StringIO();server.serve(io.StringIO(json.dumps(self.message())+'\n'),output,self.runtime)
        self.assertIn('error',json.loads(output.getvalue()));self.assertEqual(self.fixture.reads,[])

    def test_off_preserves_23_no_extra_source_io_and_strict_settings(self):
        for value in ('off',None):
            self.policy['descriptors']=[d for d in self.policy['descriptors'] if d['tool_name'] not in SOURCE_RPC_TOOL_NAMES.values()];self.write_policy()
            if value is None:os.environ.pop('HOME_MCP_GOOGLE_READS',None)
            else:os.environ['HOME_MCP_GOOGLE_READS']=value
            runtime=runtime_module.load_family_runtime(FACTORY,str(self.database))
            self.assertEqual(len(runtime.registry.list()),23);self.assertEqual(dict(runtime.rpc_bindings),{})
            reply=server._dispatch(self.message(),runtime);self.assertEqual(json.loads(reply.frame)['error']['code'],-32601)
        for value in ('','READ-ONLY','true','read-write',' off '):
            os.environ['HOME_MCP_GOOGLE_READS']=value
            with self.assertRaises(ValueError):runtime_module.load_family_runtime(FACTORY,str(self.database))
        self.assertEqual(self.fixture.reads,[]);self.assertEqual(self.secret_reads,[]);self.assertEqual(self.fixture.wire.calls,[])

    def test_on_requires_exact_policy_paths_and_canonical_factory(self):
        with patch.object(runtime_module,'_load_factory',return_value=lambda **kwargs:self.runtime.security):
            with self.assertRaises(ValueError):runtime_module.load_family_runtime(FACTORY,str(self.database))
        for key in ('HOME_MCP_SOURCE_READ_SPEC_FILE','HOME_MCP_MOUNTED_SECRET_ROOT'):
            for value in ('','relative-path'):
                with patch.dict(os.environ,{key:value}):
                    with self.assertRaises(ValueError):runtime_module.load_family_runtime(FACTORY,str(self.database))
        self.policy['descriptors']=self.policy['descriptors'][:-1];self.write_policy()
        with self.assertRaises(ValueError):runtime_module.load_family_runtime(FACTORY,str(self.database))
        self.assertEqual(self.fixture.reads,[]);self.assertEqual(self.secret_reads,[]);self.assertEqual(self.fixture.wire.calls,[])

    def test_subprocess_actual_stdout_one_encoded_frame(self):
        script="""import io,json,sys
from tests.test_source_read_runtime import SourceReadRuntimeTests
from home_mcp_server.server import serve
t=SourceReadRuntimeTests();t.setUp()
try:serve(io.StringIO(json.dumps(t.message())+'\\n'),sys.stdout,t.runtime)
finally:t.doCleanups()
"""
        environment=os.environ.copy()
        if self.system_root:environment['SystemRoot']=self.system_root
        result=subprocess.run([sys.executable,'-B','-Werror','-c',script],capture_output=True,timeout=20,env=environment)
        self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
        self.assertEqual(result.stdout.count(b'\n'),1);self.assertNotIn(b'\r',result.stdout)
        self.assertIsInstance(json.loads(result.stdout)['result'],dict)


if __name__=='__main__':unittest.main()

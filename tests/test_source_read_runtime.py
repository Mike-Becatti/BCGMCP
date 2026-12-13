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


FACTORY='home_mcp_server.security.factories:create_mcp_security_runtime'
VIEW='home/sources/google/view'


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

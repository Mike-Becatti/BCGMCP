"""HA API contracts: public synthetic actors, isolated ASGI, declared child double."""
import asyncio
from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone
import json
from pathlib import Path
import traceback
from uuid import UUID

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from family_pwa import source_reads
from family_pwa import config as config_module
from family_pwa.main import create_app
from family_pwa.mcp import StdioMcpClient, SourceReadRpcError, family_child_environment, REQUEST_CONTEXT_META_KEY
from family_pwa.source_reads import SourceReads, _prepare_device
from test_source_reads import settings as google_settings, gateway, SOURCE, READ, NOW
from test_source_read_mcp import peer, calls

BINDING = '00000000-0000-4000-8000-000000000003'
BASE = '/api/source-reads/home-assistant'


def settings(tmp_path, enabled=True):
    return replace(google_settings(tmp_path, False), ha_reads='read-only' if enabled else 'off')


def view():
    return {'schema_version':1, 'read_context':READ, 'as_of':NOW, 'devices':[
        {'source_id':SOURCE, 'id':BINDING, 'label':'Synthetic light', 'allowed_operations':['entity.read_state']}],
        'page':{'state':'complete'}}


def state():
    return {'schema_version':1, 'binding_id':BINDING, 'read_context':READ, 'label':'Synthetic light',
        'as_of':NOW, 'state':'reported', 'last_updated':NOW, 'reported_state':'off',
        'allowed_operations':['entity.read_state']}


class Peer:
    def __init__(self):
        self.calls, self.failure, self.reply, self.hook = [], None, None, None

    async def source_read_request(self, method, arguments, envelope):
        self.calls.append((method,arguments,envelope))
        if self.hook: self.hook()
        if self.failure: raise self.failure
        return deepcopy(self.reply if self.reply is not None else (view() if method.endswith('/view') else state()))

    async def close(self): pass


@pytest.fixture
def harness(tmp_path):
    config, security, peer = settings(tmp_path), gateway(), Peer()
    with TestClient(create_app(config,security=security,mcp=peer),base_url='https://synthetic.test') as client:
        yield client,peer,security,config


@pytest.mark.parametrize('selected',[False,True])
def test_view_exact_rpc_optional_source_and_same_request(harness,selected):
    client,peer,security,_ = harness
    response=client.get(BASE+'/view',params={'source_id':SOURCE} if selected else {})
    assert response.status_code==200 and response.json()==view()
    assert peer.calls==[('home/sources/home_assistant/view',{'source_id':SOURCE} if selected else {},'public-envelope-1')]
    assert len(security.calls)==2 and security.calls[0] is security.calls[1]
    assert response.headers['cache-control']=='no-store' and 'set-cookie' not in response.headers


def test_state_exact_pair_binding_and_no_source_echo(harness):
    client,peer,security,_=harness
    response=client.get(f'{BASE}/{SOURCE}/devices/{BINDING}')
    assert response.status_code==200 and response.json()==state() and 'source_id' not in response.json()
    assert peer.calls==[('home/sources/home_assistant/read_state',{'source_id':SOURCE,'binding_id':BINDING},'public-envelope-1')]
    assert len(security.calls)==2


@pytest.mark.parametrize('suffix',[
    '/view?source_id='+SOURCE+'&source_id='+SOURCE, '/view?projection=details', '/view?source_id=',
    '/view?source_id='+str(UUID(int=0)), '/view?source_id='+SOURCE.replace('-',''),
    f'/{SOURCE}/devices/{BINDING}?control=on', f'/{SOURCE}/devices/{UUID(int=0)}',
    f'/{SOURCE.replace("-", "")}/devices/{BINDING}', f'/{SOURCE}/devices/not-a-uuid',
])
def test_invalid_closed_params_do_not_dispatch(harness,suffix):
    client,peer,_,_=harness
    assert client.get(BASE+suffix).status_code==422 and peer.calls==[]


@pytest.mark.parametrize('kind,code',[('invalid_request',422),('forbidden',403),('unavailable',503),('timeout',504)])
def test_safe_errors_reauthenticate_without_cookie_deletion(harness,kind,code):
    client,peer,security,_=harness
    peer.failure=SourceReadRpcError(kind)
    client.cookies.set('home_mcp_session','synthetic-newer-cookie')
    response=client.get(BASE+'/view')
    assert response.status_code==code and response.json()=={'detail':'Source read failed.'}
    assert 'set-cookie' not in response.headers and len(security.calls)==2 and len(peer.calls)==1


@pytest.mark.parametrize('failure',[False,True])
@pytest.mark.parametrize('change',['revoke','policy'])
def test_current_session_change_wins_over_child_result(harness,failure,change):
    client,peer,security,_=harness
    peer.hook=(lambda:setattr(security,'active',False)) if change=='revoke' else (lambda:setattr(security,'version',2))
    if failure: peer.failure=SourceReadRpcError('forbidden')
    response=client.get(BASE+'/view')
    assert response.status_code==401 and 'set-cookie' not in response.headers
    assert 'devices' not in response.text and len(peer.calls)==1 and len(security.calls)==2


def test_revoke_after_serialization_never_publishes(harness,monkeypatch):
    client,peer,security,_=harness
    prepare=source_reads._prepare_device
    def revoke(*args,**kwargs):
        body=prepare(*args,**kwargs); assert body is not None
        security.active=False
        return body
    monkeypatch.setattr(source_reads,'_prepare_device',revoke)
    response=client.get(BASE+'/view')
    assert response.status_code==401 and 'devices' not in response.text and 'set-cookie' not in response.headers


@pytest.mark.parametrize('enabled',[False,True])
def test_off_or_unauthenticated_no_additional_child_work(tmp_path,enabled):
    security,peer=gateway(),Peer()
    if enabled: security.active=False
    with TestClient(create_app(settings(tmp_path,enabled),security=security,mcp=peer)) as client:
        response=client.get(BASE+'/view')
    assert response.status_code==(401 if enabled else 503) and peer.calls==[]


@pytest.mark.parametrize('mutation',[
    lambda v:v.update(read_context=None), lambda v:v.update(schema_version=True),
    lambda v:v.update(as_of='2026-01-03T12:00:00'), lambda v:v.update(secret='private-dummy'),
    lambda v:v['devices'][0].update(allowed_operations=['light.turn_on']),
    lambda v:v['devices'][0].update(source_id=READ), lambda v:v['devices'].append(deepcopy(v['devices'][0])),
    lambda v:v.update(page={'state':'partial'}), lambda v:v['devices'][0].update(label=' bad'),
])
def test_metadata_strict_closed_projection(harness,mutation):
    client,peer,security,_=harness
    peer.reply=view();mutation(peer.reply)
    response=client.get(BASE+'/view',params={'source_id':SOURCE})
    assert response.status_code==503 and 'devices' not in response.text and len(security.calls)==2


@pytest.mark.parametrize('mutation',[
    lambda v:v.update(binding_id=READ), lambda v:v.update(source_id=SOURCE),
    lambda v:v.update(last_updated='2026-01-03T13:00:00Z'), lambda v:v.update(reported_state=None),
    lambda v:v.update(state='unknown'), lambda v:v.update(allowed_operations=['entity.read_state','light.turn_on']),
    lambda v:v.update(reported_state='x'*256), lambda v:v.update(reported_state=' on '),
])
def test_state_binding_nullable_timestamp_and_operation_contract(harness,mutation):
    client,peer,security,_=harness
    peer.reply=state();mutation(peer.reply)
    response=client.get(f'{BASE}/{SOURCE}/devices/{BINDING}')
    assert response.status_code==503 and 'reported_state' not in response.text and len(security.calls)==2


@pytest.mark.parametrize('status',['unknown','unavailable'])
def test_nullable_unknown_state_and_shared_binding_across_sources(status):
    reply=state();reply.update(state=status,last_updated=None,reported_state=None)
    assert json.loads(_prepare_device(reply,source_id=SOURCE,binding_id=BINDING))==reply
    reply=view();reply['devices'].append(reply['devices'][0]|{'source_id':READ})
    assert _prepare_device(reply,source_id=None,binding_id=None)


def test_view_256_bound_and_utf8_cap(monkeypatch):
    reply=view();reply['devices']=[reply['devices'][0]|{'id':str(UUID(int=i)),'label':'Café🙂'} for i in range(1,257)]
    raw=_prepare_device(reply,source_id=SOURCE,binding_id=None);assert raw
    monkeypatch.setattr(source_reads,'MAX_SOURCE_BYTES',len(raw));assert _prepare_device(reply,source_id=SOURCE,binding_id=None)==raw
    monkeypatch.setattr(source_reads,'MAX_SOURCE_BYTES',len(raw)-1);assert _prepare_device(reply,source_id=SOURCE,binding_id=None) is None
    monkeypatch.setattr(source_reads,'MAX_SOURCE_BYTES',1048576)
    reply['devices'].append(reply['devices'][0]|{'id':str(UUID(int=257))})
    assert _prepare_device(reply,source_id=SOURCE,binding_id=None) is None


def test_frozen_actual_root_dto_to_pwa_projection_interoperability():
    # Pure reviewed DTO only: no Root broker, server, registry or provider import.
    from home_mcp_server.source_read_schemas import DeviceSourceChoice, DeviceSourceView, DeviceRead, encode_read_response
    now=datetime(2026,1,3,12,tzinfo=timezone.utc)
    metadata=DeviceSourceView(UUID(READ),now,(DeviceSourceChoice(UUID(SOURCE),UUID(BINDING),'Synthetic light'),))
    raw=encode_read_response(metadata)
    assert json.loads(_prepare_device(json.loads(raw),source_id=SOURCE,binding_id=None))==json.loads(raw)
    for status in ('reported','unknown','unavailable'):
        value=DeviceRead(UUID(BINDING),UUID(READ),'Synthetic light',now,status,
            now if status=='reported' else None,'off' if status=='reported' else None)
        raw=encode_read_response(value)
        assert json.loads(_prepare_device(json.loads(raw),source_id=SOURCE,binding_id=BINDING))==json.loads(raw)


@pytest.mark.parametrize('session_loss',[False,True])
def test_child_only_payload_not_retained_in_public_error_frames(tmp_path,session_loss):
    security=gateway()
    class Child:
        async def source_read_request(self,*args):
            reply=view();reply['devices'][0]['label']='child-only-'+'HA-private-marker'
            if session_loss: security.active=False
            else: reply['invalid']='rejected'
            return reply
    async def run():
        try: await SourceReads(settings(tmp_path),security,Child()).read_device(object())
        except HTTPException as error:
            assert error.status_code==(401 if session_loss else 503)
            assert error.__cause__ is None and error.__context__ is None
            formatted=''.join(traceback.TracebackException.from_exception(error,capture_locals=True).format())
            return formatted
        else: raise AssertionError('Expected rejection')
    formatted=asyncio.run(run())
    assert ('child-only-'+'HA-private-marker') not in formatted


@pytest.mark.parametrize('google,ha',[('off','off'),('read-only','off'),('off','read-only'),('read-only','read-only')])
def test_independent_flags_exact_child_forwarding_and_no_paths_when_off(tmp_path,google,ha):
    config=replace(settings(tmp_path),google_reads=google,ha_reads=ha);config.validate()
    parent={'HOME_MCP_GOOGLE_READS':google,'HOME_MCP_HA_READS':ha,
        'HOME_MCP_SOURCE_READ_SPEC_FILE':config.source_read_spec_file,'HOME_MCP_MOUNTED_SECRET_ROOT':config.mounted_secret_root,
        'HOME_MCP_HA_URL':'https://untrusted.invalid','HTTPS_PROXY':'untrusted'}
    expected={'HOME_MCP_PROFILE':'family'}
    if 'read-only' in (google,ha):
        expected.update({name:value for name,value in parent.items() if name in {'HOME_MCP_SOURCE_READ_SPEC_FILE','HOME_MCP_MOUNTED_SECRET_ROOT'}})
        expected.update({name:value for name,value in parent.items() if name in {'HOME_MCP_GOOGLE_READS','HOME_MCP_HA_READS'} and value=='read-only'})
    assert family_child_environment(parent)==expected


def test_strict_ha_settings_without_file_discovery(tmp_path):
    config=settings(tmp_path);config.validate()
    for invalid in ('','on','READ-ONLY',' read-only '):
        with pytest.raises(ValueError):replace(config,ha_reads=invalid).validate()
        with pytest.raises(ValueError):family_child_environment({'HOME_MCP_HA_READS':invalid})
    for changed in (replace(config,mode='login-only'),replace(config,tool_access='todoist-view-only'),
                    replace(config,security_factory='other:factory'),replace(config,mounted_secret_root='relative')):
        with pytest.raises(ValueError):changed.validate()
    with pytest.raises(ValueError):create_app(replace(config,mode='login-only'),security=gateway(),mcp=Peer())


def test_environment_settings_default_off_and_explicit_ha_mode(tmp_path,monkeypatch):
    # No existing secret input is read: this test supplies only public config.
    monkeypatch.setattr(config_module,'_read_secret',lambda *args:None)
    monkeypatch.setenv('HOME_PWA_ENV','test')
    monkeypatch.setenv('HOME_PWA_MODE','chat')
    monkeypatch.setenv('HOME_PWA_SECURITY_FACTORY','home_mcp_server.security.factories:create_pwa_security_gateway')
    monkeypatch.setenv('HOME_MCP_SOURCE_READ_SPEC_FILE',str(tmp_path/'spec'))
    monkeypatch.setenv('HOME_MCP_MOUNTED_SECRET_ROOT',str(tmp_path/'secrets'))
    monkeypatch.delenv('HOME_MCP_HA_READS',raising=False)
    assert config_module.Settings.from_env().ha_reads=='off'
    monkeypatch.setenv('HOME_MCP_HA_READS','read-only')
    assert config_module.Settings.from_env().ha_reads=='read-only'
    monkeypatch.setenv('HOME_MCP_HA_READS','')
    with pytest.raises(ValueError):config_module.Settings.from_env()


@pytest.mark.parametrize('method',['home/sources/home_assistant/view','home/sources/home_assistant/read_state'])
def test_transport_extension_uses_same_opaque_metadata_and_one_structured_request(method,monkeypatch):
    client=StdioMcpClient(('never-start',));calls=[]
    async def request(wire,params,**flags):calls.append((wire,params,flags));return view()
    monkeypatch.setattr(client,'_request',request)
    result=asyncio.run(client.source_read_request(method,{'source_id':SOURCE},'public-opaque-envelope'))
    assert result==view() and calls==[(method,{'source_id':SOURCE,'_meta':{REQUEST_CONTEXT_META_KEY:'public-opaque-envelope'}},{'_source_read':True})]
    with pytest.raises(SourceReadRpcError):asyncio.run(client.source_read_request(method,{'_meta':{}},'public-opaque-envelope'))
    assert len(calls)==1


@pytest.mark.asyncio
@pytest.mark.parametrize('method',['home/sources/home_assistant/view','home/sources/home_assistant/read_state'])
async def test_ha_methods_real_isolated_stdio_peer_no_tool_unwrap(peer,method):
    make,record=peer;client=make()
    try:
        result=await client.source_read_request(method,{'source_id':SOURCE,'binding_id':BINDING},'synthetic-envelope')
        rows=calls(record)
        assert [row['method'] for row in rows]==['initialize',method]
        assert rows[-1]['params']=={'source_id':SOURCE,'binding_id':BINDING,'_meta':{REQUEST_CONTEXT_META_KEY:'synthetic-envelope'}}
        assert type(result) is dict and 'content' not in result
    finally:await client.close()


def test_production_middleware_passes_same_verified_request_to_both_auth_checks(tmp_path):
    security,peer,verified=gateway(),Peer(),[]
    security.verify_ingress=lambda request:verified.append(request)
    with TestClient(create_app(replace(settings(tmp_path),environment='production'),security=security,mcp=peer)) as client:
        response=client.get(BASE+'/view')
    assert response.status_code==200 and len(verified)==1 and len(security.calls)==2
    assert verified[0] is security.calls[0] is security.calls[1]


@pytest.mark.parametrize('after_io',[False,True])
def test_auth_backend_unavailable_is_not_session_loss(tmp_path,after_io):
    security,peer=gateway(),Peer();authenticate=security.authenticate
    def unavailable(request):
        if not after_io or len(security.calls)==1:raise RuntimeError('synthetic-backend-unavailable')
        return authenticate(request)
    security.authenticate=unavailable
    with TestClient(create_app(settings(tmp_path),security=security,mcp=peer)) as client:
        response=client.get(BASE+'/view')
    assert response.status_code==503 and 'set-cookie' not in response.headers
    assert response.json()=={'detail':'Application session could not be checked.'}
    assert len(peer.calls)==(1 if after_io else 0)


def test_runtime_openapi_from_isolated_api(harness):
    client,_,_,_=harness
    response=client.get('/openapi.json');assert response.status_code==200
    schema=response.json();paths=schema['paths']
    selected=paths[BASE+'/{source_id}/devices/{binding_id}']['get']
    assert selected['security']==[{'APIKeyCookie':[]}]
    assert {p['name'] for p in selected['parameters']}=={'source_id','binding_id'}
    assert all(p['required'] and p['schema']['format']=='uuid' for p in selected['parameters'])
    optional=paths[BASE+'/view']['get']['parameters'][0];assert not optional['required']
    for name in ('DeviceSourceView','DeviceSourceChoice','DeviceRead'):
        assert schema['components']['schemas'][name]['additionalProperties'] is False
    assert 'read_context' in schema['components']['schemas']['DeviceSourceView']['required']
    output=Path(__file__).resolve().parents[2]/'data/ha-http-implementation';output.mkdir(parents=True,exist_ok=True)
    (output/'runtime-openapi.json').write_text(json.dumps(schema,indent=2)+'\n',encoding='utf-8')


@pytest.mark.parametrize('revoke',[False,True])
def test_actual_canonical_temp_session_revalidated_after_ha_io(tmp_path,revoke):
    from datetime import timedelta
    from types import SimpleNamespace
    from home_mcp_server.security import HmacContextEnvelopeCodec, PolicyEngine, PolicySecurityKernel, EmailDeliveryState
    from home_mcp_server.security.factories import CanonicalPwaSecurityGateway
    from tests.security.test_durable_security import make_config, make_store, KEY, INGRESS_HASH
    config=make_config();store=make_store(tmp_path/'canonical.sqlite3',config)
    member=config.members[0];now=datetime.now(timezone.utc)
    challenge,_,code,_=store.begin_email_challenge(member.login,'public-fixture',now=now,code_factory=lambda _:'123456',
        ingress_principal_id=member.principal_id,ingress_subject_hash=INGRESS_HASH)
    token,_=store.complete_email_challenge(challenge,code,delivery_state=EmailDeliveryState.SUCCEEDED,ingress_subject_hash=INGRESS_HASH,now=now)
    actual=CanonicalPwaSecurityGateway(config,store,HmacContextEnvelopeCodec(KEY),PolicySecurityKernel(config.descriptors,PolicyEngine(config.policy)),None,None,context_ttl=timedelta(minutes=5))
    # Only ingress metadata and Root transport are doubles; durable authenticate is actual.
    actual.verify_ingress=lambda request:SimpleNamespace(subject_hash=INGRESS_HASH)
    peer=Peer()
    if revoke:peer.hook=lambda:store.revoke_session_token(token,ingress_subject_hash=INGRESS_HASH,now=datetime.now(timezone.utc),reason='public-ha-fixture')
    with TestClient(create_app(settings(tmp_path),security=actual,mcp=peer)) as client:
        client.cookies.set('home_mcp_session',token)
        response=client.get(BASE+'/view')
    assert response.status_code==(401 if revoke else 200) and len(peer.calls)==1
    assert 'set-cookie' not in response.headers

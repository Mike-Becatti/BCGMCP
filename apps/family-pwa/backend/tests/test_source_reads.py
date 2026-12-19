"""Isolated ASGI + explicit gateway/child doubles; no live contexts or sources."""
import asyncio
from dataclasses import replace
from datetime import datetime, timezone
import json
from pathlib import Path
from types import SimpleNamespace
import traceback
from uuid import UUID

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from family_pwa.config import Settings
from family_pwa.main import create_app
from family_pwa.mcp import SourceReadRpcError
from family_pwa.security import Actor
from family_pwa.source_reads import SourceReads, _prepare
from family_pwa import source_reads
from family_pwa.mcp import family_child_environment
from home_mcp_server.security.factories import CanonicalPwaSecurityGateway

SOURCE = '00000000-0000-4000-8000-000000000001'
READ = '00000000-0000-4000-8000-000000000002'
CHILD_MARKER = 'child-only-private-response-marker'
NOW = '2026-01-03T12:00:00Z'


def view():
    return {'schema_version': 1, 'read_context': READ, 'as_of': NOW, 'sources': [{
        'id': SOURCE, 'label': 'Public calendar', 'calendar_timezone': 'UTC', 'week_start': 1,
        'today': '2026-01-03', 'supported_window_kinds': ['day', 'week'],
        'supported_ceilings': ['freebusy', 'summary', 'details']}]}


def calendar():
    return {'schema_version': 1, 'source_id': SOURCE, 'read_context': READ, 'as_of': NOW,
            'calendar_timezone': 'UTC', 'window': {'start': '2026-01-03T00:00:00Z', 'end': '2026-01-04T00:00:00Z'},
            'items': [], 'page': {'state': 'complete'}}


class Peer:
    def __init__(self):
        self.calls = []
        self.hook = None
        self.failure = None
        self.reply = None

    async def source_read_request(self, method, arguments, envelope):
        self.calls.append((method, arguments, envelope))
        if self.hook:
            self.hook()
        if self.failure:
            raise self.failure
        return self.reply if self.reply is not None else (view() if method.endswith('/view') else calendar())

    async def close(self):
        pass


def settings(tmp_path, enabled=True):
    return Settings(environment='test', data_directory=tmp_path, users_file=None,
        security_factory='home_mcp_server.security.factories:create_pwa_security_gateway',
        security_database=tmp_path/'canonical.sqlite3', static_directory=None,
        openai_api_key=None, openai_model='synthetic', mcp_command=('never-start',),
        confirmation_ttl_seconds=600, max_tool_rounds=1,
        google_reads='read-only' if enabled else 'off',
        source_read_spec_file=str(tmp_path/'unused-spec.json'), mounted_secret_root=str(tmp_path/'unused-secrets'))


def gateway():
    # Production requires the actual gateway type. This fixture explicitly
    # replaces ingress/auth methods; it is NOT real canonical auth acceptance.
    value = object.__new__(CanonicalPwaSecurityGateway)
    value.calls, value.active, value.version = [], True, 1
    def authenticate(request):
        value.calls.append(request)
        if not value.active:
            raise HTTPException(401, 'Synthetic expired session')
        context = SimpleNamespace(principal_id=UUID(SOURCE), household_id=UUID(READ),
            membership_id=UUID(SOURCE), session_id=UUID(READ), startup_profile='family', role='adult_member',
            policy_version=value.version, authenticated_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
            session_version=1, membership_session_version=1, trace_id=str(len(value.calls)))
        return Actor(context, f'public-envelope-{len(value.calls)}', SOURCE, 'public@example.test', 'Public member', 'adult_member')
    value.authenticate = authenticate
    value.verify_ingress = lambda request: None
    return value


@pytest.fixture
def harness(tmp_path):
    config, security, peer = settings(tmp_path), gateway(), Peer()
    app = create_app(config, security=security, mcp=peer)
    with TestClient(app, base_url='https://synthetic.test') as client:
        yield client, peer, security, app, config


def test_view_exact_envelope_and_same_request_reauthenticated(harness):
    client, peer, security, _, _ = harness
    response = client.get('/api/source-reads/google/view', params={'source_id': SOURCE})
    assert response.status_code == 200 and response.json() == view()
    assert response.headers['cache-control'] == 'no-store'
    assert peer.calls == [('home/sources/google/view', {'source_id': SOURCE}, 'public-envelope-1')]
    assert len(security.calls) == 2 and security.calls[0] is security.calls[1]


def test_production_middleware_handoff_reuses_exact_verified_request(tmp_path):
    security,peer,verified = gateway(),Peer(),[]
    security.verify_ingress = lambda request: verified.append(request)
    with TestClient(create_app(replace(settings(tmp_path),environment='production'),security=security,mcp=peer)) as client:
        response = client.get('/api/source-reads/google/view')
    assert response.status_code == 200
    assert len(verified) == 1 and len(security.calls) == 2
    assert verified[0] is security.calls[0] is security.calls[1]


@pytest.mark.parametrize('ceiling', ['freebusy', 'summary', 'details'])
def test_handwritten_calendar_request_selects_one_rpc_and_cap(harness, ceiling):
    client, peer, security, _, _ = harness
    response = client.get(f'/api/source-reads/google/{SOURCE}/calendar', params={
        'chosen_date': '2026-01-03', 'kind': 'week', 'ceiling': ceiling})
    assert response.status_code == 200 and response.json() == calendar()
    assert peer.calls == [(f'home/sources/google/read_{ceiling}', {'source_id': SOURCE, 'chosen_date': '2026-01-03', 'kind': 'week'}, 'public-envelope-1')]
    assert len(security.calls) == 2


@pytest.mark.parametrize('params', [
    {'chosen_date':'2026-01-03','kind':'day'},
    {'chosen_date':'2026-01-03','kind':'month','ceiling':'details'},
    {'chosen_date':'2026-02-30','kind':'day','ceiling':'details'},
    {'chosen_date':'2026-01-03','kind':'day','ceiling':'admin'},
    {'chosen_date':'2026-01-03','kind':'day','ceiling':'details','identity':'forged'},
])
def test_invalid_calendar_params_never_reach_child(harness, params):
    client, peer, _, _, _ = harness
    assert client.get(f'/api/source-reads/google/{SOURCE}/calendar', params=params).status_code == 422
    assert peer.calls == []


@pytest.mark.parametrize('kind,expected', [('invalid_request',422),('forbidden',403),('unavailable',503),('timeout',504)])
def test_safe_failure_reauth_and_source_denial_not_logout(harness, kind, expected):
    client, peer, security, _, _ = harness
    peer.failure = SourceReadRpcError(kind)
    response = client.get('/api/source-reads/google/view')
    assert response.status_code == expected and response.json() == {'detail':'Source read failed.'}
    assert len(security.calls) == 2 and len(peer.calls) == 1
    assert 'set-cookie' not in response.headers


@pytest.mark.parametrize('failure', [False,True])
@pytest.mark.parametrize('change', ['revoke','policy'])
def test_session_change_wins_over_child_success_or_failure(harness, failure, change):
    client, peer, security, _, _ = harness
    peer.hook = (lambda: setattr(security,'active',False)) if change == 'revoke' else (lambda: setattr(security,'version',2))
    if failure:
        peer.failure = SourceReadRpcError('forbidden')
    response = client.get('/api/source-reads/google/view')
    assert response.status_code == 401 and len(security.calls) == 2 and len(peer.calls) == 1
    assert 'sources' not in response.text


@pytest.mark.parametrize('mutate', [
    lambda data:data.update(secret=CHILD_MARKER),
    lambda data:data['sources'][0].update(allowed_operations=['calendar.read.details']),
    lambda data:data['sources'][0].update(today='2026-01-04'),
    lambda data:data['sources'][0].update(week_start=True),
    lambda data:data.update(as_of='2026-01-03T12:00:00'),
    lambda data:data.update(read_context='not-opaque'),
])
def test_closed_metadata_rejects_unknown_invalid_and_authority_fields(harness, mutate):
    client, peer, security, _, _ = harness
    peer.reply = view(); mutate(peer.reply)
    response = client.get('/api/source-reads/google/view')
    assert response.status_code == 503 and CHILD_MARKER not in response.text
    assert len(security.calls) == 2


@pytest.mark.parametrize('enabled', [False,True])
def test_disabled_or_unauthenticated_never_calls_child(tmp_path, enabled):
    config, security, peer = settings(tmp_path, enabled), gateway(), Peer()
    if enabled:
        security.active = False
    with TestClient(create_app(config,security=security,mcp=peer)) as client:
        response = client.get('/api/source-reads/google/view')
    assert response.status_code == (401 if enabled else 503) and peer.calls == []


def test_strict_feature_settings_without_source_file_io(tmp_path):
    config = settings(tmp_path)
    config.validate()  # Paths do not exist; validation must not stat/open them.
    for changed in (replace(config,google_reads=''), replace(config,google_reads='on'),
                    replace(config,mode='login-only'), replace(config,security_factory='other:factory'),
                    replace(config,source_read_spec_file='relative')):
        with pytest.raises(ValueError): changed.validate()


async def capture_failure(service, request):
    try:
        await service.read(request)
    except HTTPException as error:
        return error.status_code, error.__cause__, error.__context__, ''.join(traceback.TracebackException.from_exception(error,capture_locals=True).format())
    raise AssertionError('Expected failure')


@pytest.mark.parametrize('session_loss',[False,True])
def test_child_only_reply_not_in_public_traceback_after_validation_or_session_loss(tmp_path,session_loss):
    security = gateway()
    class Child:
        async def source_read_request(self,*args):
            reply = view()
            reply['sources'][0]['label'] = 'child-only-' + 'private-response-marker'
            if session_loss: security.active = False
            else: reply['extra'] = 'rejected'
            return reply
    code,cause,context,formatted = asyncio.run(capture_failure(SourceReads(settings(tmp_path),security,Child()),object()))
    assert code == (401 if session_loss else 503) and cause is None and context is None
    assert CHILD_MARKER not in formatted


def test_runtime_openapi_and_current_http_contract(harness):
    client, _, _, _, _ = harness
    response = client.get('/openapi.json')
    assert response.status_code == 200
    schema = response.json(); paths = schema['paths']
    route = paths['/api/source-reads/google/{source_id}/calendar']['get']
    params = {value['name']:value for value in route['parameters']}
    assert params['source_id']['schema']['format'] == 'uuid'
    assert params['chosen_date']['schema']['format'] == 'date'
    assert params['kind']['schema']['enum'] == ['day','week']
    assert params['ceiling']['schema']['enum'] == ['freebusy','summary','details']
    assert all(params[name]['required'] for name in params)
    assert route['security'] == [{'APIKeyCookie': []}]
    assert schema['components']['securitySchemes']['APIKeyCookie']['name'] == 'home_mcp_session'
    assert schema['components']['schemas']['SourceChoice']['additionalProperties'] is False
    # Artifact captured from actual running isolated ASGI factory, not a guessed schema.
    output = Path(__file__).resolve().parents[2]/'data/source-http-implementation'
    output.mkdir(parents=True,exist_ok=True)
    (output/'runtime-openapi.json').write_text(json.dumps(schema,indent=2)+'\n',encoding='utf-8')


def test_projection_bound_and_date_exclusive_semantics():
    reply = calendar()
    reply['items'] = [{'id':READ,'projection':'summary','busy':True,'title':None,
        'span':{'kind':'date','start':'2026-01-03','end_exclusive':'2026-01-04'}}]
    assert _prepare(reply,source_id=SOURCE,ceiling='summary')
    assert _prepare(reply,source_id=SOURCE,ceiling='freebusy') is None
    reply['items'][0]['span']['end_exclusive'] = '2026-01-03'
    assert _prepare(reply,source_id=SOURCE,ceiling='summary') is None


def test_session_loss_during_preparation_is_checked_after_bounded_serialization(harness,monkeypatch):
    client,peer,security,_,_ = harness
    prepare = source_reads._prepare
    def expire(*args,**kwargs):
        body = prepare(*args,**kwargs)
        assert body is not None
        security.active = False
        return body
    monkeypatch.setattr(source_reads,'_prepare',expire)
    response = client.get('/api/source-reads/google/view')
    assert response.status_code == 401 and len(security.calls) == 2 and len(peer.calls) == 1


def test_utf8_limit_foreign_source_and_boolean_schema_are_rejected():
    reply = calendar()
    reply['items'] = [{'id':str(UUID(int=index+3)),'projection':'details','busy':True,
        'title':None,'description':'é'*40000,'location':None,
        'span':{'kind':'date','start':'2026-01-03','end_exclusive':'2026-01-04'}} for index in range(16)]
    assert _prepare(reply,source_id=SOURCE,ceiling='details') is None
    assert _prepare(calendar(),source_id=READ,ceiling='details') is None
    reply = view();reply['schema_version'] = True
    assert _prepare(reply,source_id=None,ceiling=None) is None


def test_child_environment_conditional_exact_source_inputs(tmp_path):
    supplied = {'HOME_MCP_GOOGLE_READS':'off','HOME_MCP_SOURCE_READ_SPEC_FILE':str(tmp_path/'spec'),
                'HOME_MCP_MOUNTED_SECRET_ROOT':str(tmp_path/'secrets'),'HTTPS_PROXY':'untrusted',
                'HOME_MCP_SOURCE_READ_URL':'untrusted','HOME_MCP_PROFILE':'owner'}
    child = family_child_environment(supplied)
    assert child == {'HOME_MCP_PROFILE':'family'}
    supplied['HOME_MCP_GOOGLE_READS'] = 'read-only'
    child = family_child_environment(supplied)
    assert child == {key:value for key,value in supplied.items() if key in {
        'HOME_MCP_GOOGLE_READS','HOME_MCP_SOURCE_READ_SPEC_FILE','HOME_MCP_MOUNTED_SECRET_ROOT'}} | {'HOME_MCP_PROFILE':'family'}
    for mode in ('','on'):
        with pytest.raises(ValueError): family_child_environment(supplied | {'HOME_MCP_GOOGLE_READS':mode})
    with pytest.raises(ValueError): family_child_environment(supplied | {'HOME_MCP_SOURCE_READ_SPEC_FILE':'relative'})


def test_source_ingress_budget_covers_one_bounded_rpc_without_auth_budget_change():
    from family_pwa.ingress_proxy import _upstream_timeout
    assert _upstream_timeout('/api/source-reads/google/view') == 40
    assert _upstream_timeout('/api/source-reads/google/'+SOURCE+'/calendar') == 40
    assert _upstream_timeout('/api/auth/session') == 20


@pytest.mark.parametrize('revoke',[False,True])
def test_actual_canonical_gateway_and_temp_session_post_io_fence(tmp_path,revoke):
    from datetime import timedelta
    from home_mcp_server.security import HmacContextEnvelopeCodec, PolicyEngine, PolicySecurityKernel, EmailDeliveryState
    from tests.security.test_durable_security import make_config, make_store, KEY, INGRESS_HASH
    config = make_config(); store = make_store(tmp_path/'canonical-session.sqlite3',config)
    member = config.members[0]; now = datetime.now(timezone.utc)
    challenge,_,code,_ = store.begin_email_challenge(member.login,'public-fixture',now=now,
        code_factory=lambda _: '123456',ingress_principal_id=member.principal_id,ingress_subject_hash=INGRESS_HASH)
    token,_ = store.complete_email_challenge(challenge,code,delivery_state=EmailDeliveryState.SUCCEEDED,
        ingress_subject_hash=INGRESS_HASH,now=now)
    kernel = PolicySecurityKernel(config.descriptors,PolicyEngine(config.policy))
    actual = CanonicalPwaSecurityGateway(config,store,HmacContextEnvelopeCodec(KEY),kernel,None,None,
        context_ttl=timedelta(minutes=5))
    # Only the verified ingress METADATA boundary is doubled. Actual authenticate,
    # durable session lookup, ingress hash binding and context codec are exercised.
    actual.verify_ingress = lambda request: SimpleNamespace(subject_hash=INGRESS_HASH)
    peer = Peer()
    if revoke:
        peer.hook = lambda: store.revoke_session_token(token,ingress_subject_hash=INGRESS_HASH,
            now=datetime.now(timezone.utc),reason='public-source-http-fixture')
    with TestClient(create_app(settings(tmp_path),security=actual,mcp=peer)) as client:
        assert client.get('/api/source-reads/google/view').status_code == 401
        client.cookies.set('home_mcp_session',token)
        response = client.get('/api/source-reads/google/view')
    assert response.status_code == (401 if revoke else 200)
    assert len(peer.calls) == 1


@pytest.mark.parametrize('after_io',[False,True])
def test_unknown_auth_availability_is_not_misreported_as_invalid_session(tmp_path,after_io):
    security,peer = gateway(),Peer()
    authenticate = security.authenticate
    def unavailable(request):
        if not after_io or len(security.calls) == 1:
            raise RuntimeError('public-auth-backend-unavailable-diagnostic')
        return authenticate(request)
    security.authenticate = unavailable
    with TestClient(create_app(settings(tmp_path),security=security,mcp=peer)) as client:
        response = client.get('/api/source-reads/google/view')
    assert response.status_code == 503 and 'set-cookie' not in response.headers
    assert response.json() == {'detail':'Application session could not be checked.'}
    assert len(peer.calls) == (1 if after_io else 0)


@pytest.mark.parametrize("url", ["/", "/index.html", "/sw.js"])
def test_shell_ignores_stale_same_size_validators(tmp_path, url):
    import os
    shell = tmp_path / "web"
    shell.mkdir()
    target = shell / ("index.html" if url == "/" else url[1:])
    target.write_bytes(b"new-bundle")
    os.utime(target, (0, 0))
    app = create_app(replace(settings(tmp_path), static_directory=shell), security=gateway(), mcp=Peer())
    with TestClient(app, base_url="https://synthetic.test") as client:
        result = client.get(url, headers={"If-Modified-Since": "Thu, 01 Jan 1970 00:00:00 GMT",
                                          "If-None-Match": '"c41f377f406eeed640d5d3d59ddf5f7d"'})
        assert result.status_code == 200 and result.content == b"new-bundle"
        assert result.headers["cache-control"] == "no-store"
        assert "etag" not in result.headers and "last-modified" not in result.headers


def test_stale_tab_summary_and_followup_stay_out_of_model_and_history(harness):
    client, peer, _, _, _ = harness
    def reply():
        if peer.calls[-1][0].endswith("/view"):
            peer.reply = view()
        else:
            peer.reply = {**calendar(), "window": {"start":"2026-01-05T00:00:00Z","end":"2026-01-12T00:00:00Z"},
                          "items":[{"id":READ,"busy":True,"projection":"summary","title":"Synthetic practice",
                                    "span":{"kind":"timed","start":"2026-01-07T12:00:00Z",
                                            "end":"2026-01-07T13:00:00Z","event_timezone":"UTC"}}]}
    peer.hook = reply
    conversation = None
    for text in ("What does next week look like?", "Calendar"):
        result = client.post("/api/chat", headers={"X-Home-PWA-CSRF":"1"},
                             json={"message":text,"conversation_id":conversation})
        assert result.status_code == 200 and result.headers["cache-control"] == "no-store"
        body = result.json()
        assert "Synthetic practice" in body["message"] and "12:00 PM" in body["message"]
        assert body["pending_action"] is None
        assert conversation is None or conversation == body["conversation_id"]
        conversation = body["conversation_id"]
        assert peer.calls[-1][:2] == ("home/sources/google/read_summary",
                                      {"source_id":SOURCE,"kind":"week","chosen_date":"2026-01-10"})
        assert client.get(f"/api/conversations/{conversation}/messages").json()["messages"] == []
    assert len(peer.calls) == 4


def test_calendar_chat_cannot_bypass_session_or_csrf(harness):
    client, peer, security, _, _ = harness
    body = {"message":"What does next week look like?"}
    assert client.post("/api/chat", json=body).status_code == 403
    assert not peer.calls
    headers = {"X-Home-PWA-CSRF":"1"}
    assert client.post("/api/chat", headers=headers, json={**body,"conversation_id":READ}).status_code == 404
    assert not peer.calls
    peer.hook = lambda: setattr(security,"active",False)
    assert client.post("/api/chat", headers=headers, json=body).status_code == 401
    assert len(peer.calls) == 1


def test_calendar_chat_rejects_details_for_summary_and_wrong_dates(harness):
    client, peer, _, _, _ = harness
    for extra in (False, True):
        def reply():
            if peer.calls[-1][0].endswith("/view"):
                peer.reply = view()
                return
            peer.reply = calendar()
            if extra:
                peer.reply["items"] = [{"id":READ,"busy":True,"projection":"details","title":CHILD_MARKER,
                                        "location":None,"description":None,
                                        "span":{"kind":"date","start":"2026-01-03","end_exclusive":"2026-01-04"}}]
        peer.hook = reply
        result = client.post("/api/chat", headers={"X-Home-PWA-CSRF":"1"},
                             json={"message":"today" if extra else "next week"})
        assert result.status_code == 503 and CHILD_MARKER not in result.text

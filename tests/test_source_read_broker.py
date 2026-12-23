"""Canonical temporary SQLite + fake lowest wire only. No live config/provider."""
from dataclasses import replace
from datetime import date, timedelta
import json
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

from home_mcp_server.runtime import FamilySecurityDependencies
from home_mcp_server.security import (Action, DescriptorRegistry, OwnershipScope, PolicyEngine,
    PolicyRule, PolicySnapshot, RuleEffect, SharingScope, StartupProfile)
from home_mcp_server.security.contracts import SecretValue
from home_mcp_server.security.factories import SqliteAuditAdapter, SqliteProposalCoordinator
from home_mcp_server.security.kernel import PolicySecurityKernel
from home_mcp_server.source_read_bindings import ReadSpec, SourceInterpretation, TransportSpec
from home_mcp_server.source_read_broker import (
    GoogleReadBroker, GoogleReadTools, SourceReadError, MAX_FORMATTED_RESPONSE_BYTES,
)
from home_mcp_server.source_read_schemas import Projection
from home_mcp_server.source_read_registry import ProtectedReadSpecRegistry
from home_mcp_server.integrations.calendar.time_windows import WindowKind
from home_mcp_server.integrations.calendar.models import EventIdentity
from .security.helpers import NOW, make_descriptor
from .security.test_durable_security import KEY, make_config, make_store
from .test_source_read_bindings import fixture
from .test_source_read_registry import entry, wire


def event(identifier, *, private=False):
    return {'kind':'calendar#event','id':identifier,'etag':'synthetic-version','status':'confirmed',
        'summary':'Authorized title','description':'Authorized notes','location':'Authorized place',
        'visibility':'private' if private else 'default',
        'start':{'dateTime':'2026-01-03T10:00:00Z','timeZone':'UTC'},
        'end':{'dateTime':'2026-01-03T11:00:00Z','timeZone':'UTC'}}


def page(items=(), token=None):
    value={'kind':'calendar#events','items':list(items)}
    if token:value['nextPageToken']=token
    return json.dumps(value).encode()


class FakeWire:
    def __init__(self, pages):
        self.pages=list(pages); self.calls=[]; self.hook=None

    def connect(self, timeout):
        owner=self
        body=owner.pages.pop(0)
        class Connection:
            timeout=1
            def request(self, method, target, *, body, headers):
                owner.calls.append((method,target))
            def getresponse(self):
                class Response:
                    status=200
                    offset=0
                    def getheaders(self):return [('Content-Length',str(len(body)))]
                    def read1(self, cap):
                        result=body[self.offset:self.offset+cap];self.offset+=len(result)
                        if not result and owner.hook:
                            callback,owner.hook=owner.hook,None;callback()
                        return result
                    def close(self):pass
                return Response()
            def close(self):pass
        return Connection()


class FakeSecrets:
    def __init__(self):self.calls=[];self.hook=None
    def resolve(self, reference):
        self.calls.append(reference)
        if self.hook:self.hook()
        return SecretValue(b'synthetic-read-token')


class GoogleReadBrokerTests(unittest.TestCase):
    def setUp(self):
        self.temp=TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.no_network=patch('socket.socket.connect',side_effect=AssertionError('Synthetic tests forbid sockets'))
        self.no_network.start();self.addCleanup(self.no_network.stop)
        self.no_dns=patch('socket.getaddrinfo',side_effect=AssertionError('Synthetic tests forbid DNS'))
        self.no_dns.start();self.addCleanup(self.no_dns.stop)
        base=make_config();member=base.members[0]
        tools=GoogleReadTools('google_source','google_details','google_summary','google_free_busy')
        descriptors=tuple(make_descriptor(tool_name=name,action=Action.VIEW,operation=operation,
            resource_type=kind,audience='calendar') for name,operation,kind in (
                (tools.source,'calendar.source.read','calendar.source'),
                (tools.details,'calendar.read.details','calendar.event'),
                (tools.summary,'calendar.read.summary','calendar.event'),
                (tools.free_busy,'calendar.read.free_busy','calendar.event')))
        template=fixture()
        transport=TransportSpec('google-https-expanded-window-v1',('https://www.googleapis.com',))
        interpretation=SourceInterpretation(template.interpretation.provider,'Example calendar',
            'google-event-v1','google-expanded-window-v1',calendar_timezone='UTC',week_start=1)
        account=replace(template.binding.account,household_id=base.household_id,active=True,
                        provider_account_key='synthetic-verified-account')
        binding=replace(template.binding,account=account,active=True,
            resource=replace(template.binding.resource,household_id=base.household_id,
                owner_principal_id=member.principal_id,sharing_scope=SharingScope.HOUSEHOLD),
            endpoint_policy_id='google-calendar-read-v1',transport_fingerprint=transport.fingerprint,
            interpretation_fingerprint=interpretation.fingerprint)
        self.spec=ReadSpec(binding,transport,interpretation)
        rules=tuple(PolicyRule(uuid4(),RuleEffect.ALLOW,Action.VIEW,d.operation,d.resource_type,
            principal_id=member.principal_id,collection_id=str(binding.source_id),
            ownership_scope=scope) for d,scope in ((descriptors[0],OwnershipScope.ANY),
                (descriptors[2],OwnershipScope.SHARED),(descriptors[3],OwnershipScope.ANY)))
        rules += (PolicyRule(uuid4(),RuleEffect.ALLOW,Action.VIEW,descriptors[1].operation,'calendar.event',
            principal_id=member.principal_id,collection_id=str(binding.source_id),
            resource_id=str(EventIdentity(binding.source_id,'detail-visible').event_id)),)
        registry=DescriptorRegistry(descriptors)
        config=replace(base,descriptors=registry,policy=PolicySnapshot.create(1,rules))
        self.store=make_store(Path(self.temp.name)/'synthetic.sqlite3',config)
        self.context=self.store.context_for_login(member.login,now=NOW)
        self.kernel=PolicySecurityKernel(registry,PolicyEngine(config.policy))
        self.coordinator=SqliteProposalCoordinator(self.store,self.kernel)
        self.security=FamilySecurityDependencies(None,self.kernel,SqliteAuditAdapter(self.store,registry),self.coordinator)
        self.registry=ProtectedReadSpecRegistry('/secure/synthetic-spec.json')
        self.secrets=FakeSecrets();self.tools=tools
        self.wire=FakeWire([page([event('public'),event('private',private=True)])])
        self.generation=1;self.reads=[]
        self.reader=patch('home_mcp_server.source_read_registry._read_linux_file',side_effect=self.read_document)
        self.reader.start();self.addCleanup(self.reader.stop)
        self.connection=patch('home_mcp_server.integrations.calendar.https_read._connect',side_effect=self.wire.connect)
        self.connection.start();self.addCleanup(self.connection.stop)
        self.broker=self.make_broker()

    def read_document(self, path):
        self.reads.append(path)
        return wire({'schema_version':1,'generation':self.generation,
                     'specs':[entry(s) for s in getattr(self,'document_specs',(self.spec,))]})

    def make_broker(self, **changes):
        values=dict(security=self.security,registry=self.registry,secrets=self.secrets,tools=self.tools,
                    enabled=True,clock=lambda:NOW)
        return GoogleReadBroker(**(values|changes))

    def read(self, **changes):
        return self.broker.read_calendar(self.context,self.spec.binding.source_id,
            chosen_date=date(2026,1,3),kind=WindowKind.DAY,**changes)

    def view(self,source_id=None,**changes):
        return self.broker.view_sources(self.context,source_id,**changes)

    def source_only(self, *, grant=True):
        from home_mcp_server.security.factories import create_mcp_security_runtime
        config=replace(self.store.config,policy=PolicySnapshot.create(1,tuple(
            r for r in self.store.config.policy.rules if grant and r.operation=='calendar.source.read')))
        path=Path(self.temp.name)/'source-only.sqlite3';self.store=make_store(path,config)
        self.context=self.store.context_for_login(config.members[0].login,now=NOW)
        with patch('home_mcp_server.security.factories._factory_inputs',return_value=(config,KEY,300,timedelta(days=30),timedelta(days=7))):
            self.security=create_mcp_security_runtime(expected_profile=StartupProfile.FAMILY,
                registry=self.kernel.registry,database_path=path)
        self.kernel=self.security.kernel;self.coordinator=self.security.proposals;self.broker=self.make_broker()

    @staticmethod
    def frame(body):
        return b'{"jsonrpc":"2.0","id":1,"result":'+body+b'}\n'

    def revoke(self):
        with self.store._connect() as connection:
            connection.execute('UPDATE sessions SET revoked_at=? WHERE id=?',(NOW.isoformat(),str(self.context.session_id)))

    def rotate(self):
        i=replace(self.spec.interpretation,label='Rotated example calendar')
        self.spec=replace(self.spec,binding=replace(self.spec.binding,interpretation_fingerprint=i.fingerprint),interpretation=i)
        self.generation+=1

    def test_source_only_actual_factory_metadata_needs_no_event_grant_key_or_provider(self):
        self.source_only()
        operations=[];original=self.coordinator.authorize_resources
        def authorize(context,tool,resources,**kwargs):
            operations.append(tool);return original(context,tool,resources,**kwargs)
        with patch.object(self.coordinator,'authorize_resources',side_effect=authorize):
            result=json.loads(self.view())
        self.assertEqual(set(result),{'schema_version','read_context','as_of','sources'})
        source=result['sources'][0]
        self.assertEqual(source['id'],str(self.spec.binding.source_id))
        self.assertEqual(source['week_start'],1)
        self.assertEqual(source['today'],NOW.date().isoformat())
        self.assertEqual(set(source),{'id','label','calendar_timezone','week_start','today',
            'supported_window_kinds','supported_ceilings'})
        self.assertEqual(set(operations),{self.tools.source})
        self.assertEqual(self.secrets.calls,[]);self.assertEqual(self.wire.calls,[])
        self.assertNotEqual(self.spec.binding.resource.owner_principal_id,
                            self.spec.binding.account.credential.owner_principal_id)

    def test_unknown_inactive_denied_selection_uniform_empty_and_no_hidden_caps(self):
        denied_id=UUID(int=77);inactive_id=UUID(int=78)
        i=replace(self.spec.interpretation,limits=replace(self.spec.interpretation.limits,max_output_bytes=1))
        denied=replace(self.spec,binding=replace(self.spec.binding,source_id=denied_id,
            provider_source_key='synthetic-denied',resource=replace(self.spec.binding.resource,
                resource_id=str(denied_id),collection_id=str(denied_id)),interpretation_fingerprint=i.fingerprint),interpretation=i)
        inactive=replace(denied,binding=replace(denied.binding,source_id=inactive_id,active=False,
            provider_source_key='synthetic-inactive',resource=replace(denied.binding.resource,
                resource_id=str(inactive_id),collection_id=str(inactive_id))))
        self.document_specs=(self.spec,denied,inactive)
        bodies=[]
        for selector in (UUID(int=79),inactive_id,denied_id):
            result=json.loads(self.view(selector));result.pop('read_context');bodies.append(result)
        self.assertEqual(bodies,[bodies[0]]*3);self.assertEqual(bodies[0]['sources'],[])
        self.assertEqual(len(json.loads(self.view())['sources']),1)
        self.assertEqual(self.secrets.calls,[]);self.assertEqual(self.wire.calls,[])

    def test_empty_source_view_still_checks_global_context_before_file(self):
        self.source_only(grant=False)
        self.assertEqual(json.loads(self.view())['sources'],[])
        self.reads.clear();self.revoke()
        with self.assertRaises(PermissionError):self.view()
        self.assertEqual(self.reads,[]);self.assertEqual(self.secrets.calls,[]);self.assertEqual(self.wire.calls,[])

    def test_source_view_revocation_after_format_aborts_even_empty(self):
        self.source_only(grant=False);self.document_specs=();outputs=[]
        def formatter(body):self.revoke();return self.frame(body)
        with self.assertRaises(PermissionError):outputs.append(self.view(encode_response=formatter))
        self.assertEqual(outputs,[]);self.assertEqual(self.secrets.calls,[]);self.assertEqual(self.wire.calls,[])

    def test_source_view_rotation_disable_or_removal_after_format_no_output(self):
        original=self.spec
        for change in ('rotate','disable','remove'):
            self.spec=original;self.generation+=1;self.document_specs=(self.spec,)
            def formatter(body):
                if change=='rotate':self.rotate();self.document_specs=(self.spec,)
                elif change=='disable':
                    self.document_specs=(replace(self.spec,binding=replace(self.spec.binding,active=False)),);self.generation+=1
                else:self.document_specs=();self.generation+=1
                return self.frame(body)
            with self.assertRaises(PermissionError):self.view(encode_response=formatter)
        self.assertEqual(self.secrets.calls,[]);self.assertEqual(self.wire.calls,[])

    def test_source_view_late_policy_and_audit_failures_no_output(self):
        def formatter(body):
            with self.store._connect() as connection:
                connection.execute('UPDATE households SET policy_version=2 WHERE id=?',(str(self.context.household_id),))
            return self.frame(body)
        with self.assertRaises(PermissionError):self.view(encode_response=formatter)
        with self.store._connect() as connection:
            connection.execute('UPDATE households SET policy_version=1 WHERE id=?',(str(self.context.household_id),))
        def failed_audit(body):
            with self.store._connect() as connection:
                connection.execute("CREATE TRIGGER reject_metadata_audit BEFORE INSERT ON audit_events "
                    "WHEN NEW.event_type LIKE 'resource.batch_%' BEGIN SELECT RAISE(ABORT,'synthetic audit'); END")
            return self.frame(body)
        with self.assertRaises(sqlite3.DatabaseError):self.view(encode_response=failed_audit)
        self.assertEqual(self.secrets.calls,[]);self.assertEqual(self.wire.calls,[])

    def test_source_view_inner_cap_and_complete_frame_before_final_gate(self):
        response=self.view(encode_response=self.frame)
        self.assertTrue(response.endswith(b'\n'));self.assertEqual(response.count(b'\n'),1)
        self.assertEqual(len(json.loads(response)['result']['sources']),1)
        i=replace(self.spec.interpretation,limits=replace(self.spec.interpretation.limits,max_output_bytes=1))
        self.spec=replace(self.spec,binding=replace(self.spec.binding,interpretation_fingerprint=i.fingerprint),interpretation=i)
        self.generation+=1;formatted=[]
        with self.assertRaises(ValueError):self.view(encode_response=lambda body:formatted.append(body))
        self.assertEqual(formatted,[])

    def test_source_view_visible_deadline_anchored_before_first_file(self):
        i=replace(self.spec.interpretation,limits=replace(self.spec.interpretation.limits,aggregate_seconds=1,request_seconds=1))
        self.spec=replace(self.spec,binding=replace(self.spec.binding,interpretation_fingerprint=i.fingerprint),interpretation=i)
        clock=[0.0];self.broker=self.make_broker(monotonic=lambda:clock[0])
        def formatter(body):clock[0]=2.0;return self.frame(body)
        with self.assertRaisesRegex(SourceReadError,'metadata_deadline'):self.view(encode_response=formatter)
        self.assertEqual(self.secrets.calls,[]);self.assertEqual(self.wire.calls,[])

    def test_source_view_civil_day_rollover_rejects_without_reencoding(self):
        clock=[NOW];self.broker=self.make_broker(clock=lambda:clock[0]);formats=[]
        def formatter(body):formats.append(body);clock[0]+=timedelta(days=1);return self.frame(body)
        with self.assertRaisesRegex(SourceReadError,'civil_day_changed'):self.view(encode_response=formatter)
        self.assertEqual(len(formats),1);self.assertEqual(self.secrets.calls,[]);self.assertEqual(self.wire.calls,[])

    def test_source_view_invalid_selector_and_async_encoder_before_file(self):
        async def formatter(body):return body
        for selector,encoder in ((str(self.spec.binding.source_id),None),(UUID(int=0),None),(None,formatter)):
            with self.assertRaises(SourceReadError):self.view(selector,encode_response=encoder)
        self.assertEqual(self.reads,[]);self.assertEqual(self.secrets.calls,[]);self.assertEqual(self.wire.calls,[])

    def test_source_view_midnight_after_last_canonical_batch_returns_no_bytes(self):
        clock=[NOW.replace(hour=23,minute=59,second=59,microsecond=0)]
        self.broker=self.make_broker(clock=lambda:clock[0]);batches=[];formatted=[];outputs=[]
        original=self.coordinator.authorize_resources
        def authorize(context,tool,resources,**kwargs):
            result=original(context,tool,resources,**kwargs)
            if tool==self.tools.source and resources:
                batches.append(tool)
                if len(batches)==3:clock[0]+=timedelta(seconds=2)
            return result
        def formatter(body):formatted.append(body);return self.frame(body)
        with patch.object(self.coordinator,'authorize_resources',side_effect=authorize):
            with self.assertRaisesRegex(SourceReadError,'civil_day_changed'):
                outputs.append(self.view(encode_response=formatter))
        self.assertEqual(len(batches),3);self.assertEqual(len(formatted),1);self.assertEqual(outputs,[])
        self.assertEqual(self.secrets.calls,[]);self.assertEqual(self.wire.calls,[])

    def family_setup(self):
        from .security.test_calendar_access import member, compile_value, fixture as policy_fixture
        from home_mcp_server.google_calendar_operator import family_calendar_rows
        from home_mcp_server.security.models import MembershipRole
        base, _, registry = policy_fixture()
        people = tuple(member(UUID(int=i), role) for i, role in enumerate((
            MembershipRole.SUPER_ADMIN, MembershipRole.ADULT_MEMBER, MembershipRole.ADULT_MEMBER,
            MembershipRole.ADULT_MEMBER, MembershipRole.TEEN_MEMBER), 10))
        base = replace(base, members=people, household_id=self.spec.binding.account.household_id)
        binding = replace(self.spec.binding, resource=replace(self.spec.binding.resource, owner_principal_id=None))
        self.spec = replace(self.spec, binding=binding)
        parents = (people[0].principal_id, people[2].principal_id)
        rows = family_calendar_rows(people, binding, parents)
        policy = compile_value(base, (binding,), registry, rows).candidate_policy
        config = replace(base, policy=policy)
        self.store = make_store(Path(self.temp.name)/'family.sqlite3', config)
        self.kernel = PolicySecurityKernel(registry, PolicyEngine(policy))
        self.coordinator = SqliteProposalCoordinator(self.store, self.kernel)
        self.security = FamilySecurityDependencies(None, self.kernel, SqliteAuditAdapter(self.store,registry),
                                                   self.coordinator)
        self.tools = GoogleReadTools('home_google_source_view', 'home_google_read_details',
                                     'home_google_read_summary', 'home_google_read_freebusy')
        self.broker = self.make_broker()
        return people, parents

    def test_family_privacy_all_five_logins_day_week_and_all_projections(self):
        people, parents = self.family_setup()
        def occurrence(key, series):
            return dict(event(key), recurringEventId=series, originalStartTime={'dateTime':'2026-01-03T10:00:00Z'},
                        summary='Renamed ' + key)
        def master(series, title, visibility='default'):
            return dict(event(series), summary=title, visibility=visibility, recurrence=['RRULE:FREQ=WEEKLY'])
        protected = [
            dict(event('exact'), summary='AW'), dict(event('variant'), summary='  aW - appointment'),
            dict(event('private'), summary='Secret', visibility='private'),
            dict(event('confidential'), summary='More', visibility='confidential'),
            dict(event('redacted'), summary=None), occurrence('exception','series'),
            occurrence('moved','missing'), occurrence('renamed','private-series'),
            dict(occurrence('one-off','ordinary'), summary='AW',
                 originalStartTime={'dateTime':'2026-01-02T10:00:00Z'}),
        ]
        for index, item in enumerate(protected, 12):
            item['start']['dateTime'] = f'2026-01-03T{index}:00:00Z'
            item['end']['dateTime'] = f'2026-01-03T{index}:30:00Z'
        ordinary = [dict(event('one'),summary='Away game'), occurrence('practice','ordinary')]
        for person in people:
            self.context = self.store.context_for_login(person.login, now=NOW)
            for kind in (WindowKind.DAY, WindowKind.WEEK):
                for ceiling in Projection:
                    with self.subTest(member=person.display_name, kind=kind, ceiling=ceiling):
                        self.wire.pages = [page(ordinary + protected), page([master('series','AW')],'next'),
                            page([master('ordinary','Practice'),master('private-series','Trip','private')])]
                        raw = self.broker.read_calendar(self.context, self.spec.binding.source_id,
                            chosen_date=date(2026,1,3), kind=kind, maximum_projection=ceiling)
                        items = json.loads(raw)['items']
                        if ceiling is Projection.SUMMARY:
                            self.assertEqual([i['title'] for i in items if i.get('ordinary')],
                                             ['Away game', 'Renamed practice'])
                        self.assertFalse(self.wire.pages)
                        if person.principal_id in parents:
                            self.assertEqual(len(items),len(protected)+2)
                            if ceiling is Projection.DETAILS:
                                self.assertIn(b'"AW"',raw)
                                self.assertIn(b'Renamed exception',raw)
                        else:
                            self.assertEqual(len(items),2)
                            self.assertNotIn(b'Authorized notes',raw)
                            self.assertNotIn(b'Authorized place',raw)
                            for item in protected:
                                self.assertNotIn(str(EventIdentity(self.spec.binding.source_id,item['id']).event_id).encode(),raw)
                                self.assertNotIn(item['start']['dateTime'].encode(),raw)
                            if ceiling is not Projection.FREEBUSY:
                                self.assertEqual([i['title'] for i in items],['Away game','Renamed practice'])

    def test_google_calendar_selection_and_family_review(self):
        from types import SimpleNamespace
        from home_mcp_server.google_calendar_operator import _select_family_calendar, _family_review, GoogleOperatorError
        from home_mcp_server.integrations.calendar.google_oauth_contracts import GoogleCalendarRole
        batch = SimpleNamespace(choices=[SimpleNamespace(access_role=role, label="Example", provider_calendar_id=role.value)
                                        for role in GoogleCalendarRole])
        people, parents = self.family_setup()
        with patch('builtins.print'), patch('builtins.input', side_effect=['1', '1, 3', 'PREPARE']):
            self.assertEqual(_select_family_calendar(batch), ('owner',))
            rows = _family_review(people, (self.spec,))
            self.assertEqual(tuple(r.member_principal_id for r in rows if r.private_ceiling.value=='details'), parents)
        with patch('builtins.print'), patch('builtins.input',return_value='3'):
            with self.assertRaises(GoogleOperatorError):
                _select_family_calendar(batch)
        with patch('builtins.print'), patch('builtins.input',side_effect=['1,3','']):
            with self.assertRaises(GoogleOperatorError):
                _family_review(people, (self.spec,))

    def test_provider_redaction_or_failed_master_check_cannot_publish_partial_agenda(self):
        from home_mcp_server.integrations.calendar.models import CalendarError
        for role in ('reader','freeBusyReader','writerWithoutPrivateAccess',None):
            self.wire.pages=[json.dumps({'kind':'calendar#events','items':[dict(event('busy'),summary='Busy')],
                                         'accessRole':role}).encode()]
            with self.assertRaises(CalendarError):
                self.read()
        self.wire.pages=[page([event('ordinary'),dict(event('recurring'),recurringEventId='series',
                           originalStartTime={'dateTime':'2026-01-03T10:00:00Z'})]),b'failed master lookup']
        with self.assertRaises(CalendarError):
            self.read(encode_response=lambda _:self.fail('partial result'))

    def test_family_review_requires_two_distinct_eligible_people(self):
        from home_mcp_server.google_calendar_operator import family_calendar_rows, GoogleOperatorError
        people, parents = self.family_setup()
        for pair in (parents[:1], parents[:1]*2, (parents[0],uuid4()), (parents[0],people[-1].principal_id)):
            with self.assertRaises(GoogleOperatorError):
                family_calendar_rows(people,self.spec.binding,pair)
        shuffled = family_calendar_rows(people[::-1],self.spec.binding,parents)
        self.assertEqual({r.member_principal_id for r in shuffled if r.private_ceiling.value=='details'},set(parents))

    def test_actual_adapter_transport_and_projection_fallback_no_provider_ids(self):
        result=json.loads(self.read())
        self.assertEqual([v['projection'] for v in result['items']],['summary','freebusy'])
        self.assertEqual(result['items'][0]['title'],'Authorized title')
        self.assertNotIn('title',result['items'][1]);self.assertNotIn('description',result['items'][0])
        self.assertEqual(len(self.wire.calls),1);self.assertEqual(len(self.secrets.calls),1)
        self.assertNotIn('private-scope',json.dumps(result));self.assertNotIn('"id":"public"',json.dumps(result))
        self.assertEqual(result['page'],{'state':'complete'})

    def test_actual_canonical_runtime_factory_produces_the_authoritative_bundle(self):
        from home_mcp_server.security.factories import create_mcp_security_runtime
        # Patch ONLY the synthetic protected-input boundary. The canonical factory
        # itself builds verifier/audit/kernel/coordinator against this TEMP database.
        with patch('home_mcp_server.security.factories._factory_inputs', return_value=(
                self.store.config,KEY,300,timedelta(days=30),timedelta(days=7))):
            dependencies=create_mcp_security_runtime(expected_profile=StartupProfile.FAMILY,
                registry=self.kernel.registry,database_path=self.store.path)
        self.broker=self.make_broker(security=dependencies)
        self.assertEqual(json.loads(self.read())['page'],{'state':'complete'})

    def test_exact_item_details_grant_exposes_only_authorized_whitelisted_fields(self):
        self.wire.pages=[page([event('detail-visible')])]
        item=json.loads(self.read())['items'][0]
        self.assertEqual(item['projection'],'details')
        self.assertEqual(item['description'],'Authorized notes')
        self.assertEqual(item['location'],'Authorized place')
        self.assertNotIn('etag',item);self.assertNotIn('provider_event_id',item)

    def test_global_revocation_and_audit_fault_precede_configuration_and_secret(self):
        self.revoke()
        with self.assertRaises(PermissionError):self.read()
        self.assertEqual(self.reads,[]);self.assertEqual(self.secrets.calls,[]);self.assertEqual(self.wire.calls,[])

    def test_before_secret_source_descriptor_object_identity(self):
        copies=DescriptorRegistry(tuple(replace(d) for d in self.kernel.registry.list()))
        other=PolicySecurityKernel(copies,self.kernel.policy)
        broker=self.make_broker(security=replace(self.security,kernel=other))
        with self.assertRaises(PermissionError):
            broker.read_calendar(self.context,self.spec.binding.source_id,chosen_date=date(2026,1,3),kind=WindowKind.DAY)
        self.assertEqual(self.secrets.calls,[]);self.assertEqual(self.wire.calls,[])

    def test_revocation_after_secret_lookup_zero_wire(self):
        self.secrets.hook=self.revoke
        with self.assertRaises(PermissionError):self.read()
        self.assertEqual(len(self.secrets.calls),1);self.assertEqual(self.wire.calls,[])

    def test_rotation_or_revocation_after_page_one_no_later_get(self):
        for hook in (self.rotate,self.revoke):
            with self.subTest(hook=hook.__name__):
                # Reset the synthetic session only; no production state exists.
                with self.store._connect() as connection:
                    connection.execute('UPDATE sessions SET revoked_at=NULL WHERE id=?',(str(self.context.session_id),))
                self.wire.pages=[page([event('first')],'next'),page([event('second')])]
                self.wire.calls=[];self.wire.hook=hook
                with self.assertRaises(PermissionError):self.read()
                self.assertEqual(len(self.wire.calls),1)

    def test_last_io_revocation_aborts_even_empty_result(self):
        self.wire.pages=[page()];self.wire.hook=self.revoke
        with self.assertRaises(PermissionError):self.read()
        self.assertEqual(len(self.wire.calls),1)

    def test_after_encoding_revocation_no_publication(self):
        from home_mcp_server.source_read_schemas import encode_read_response
        def encode(*args,**kwargs):
            result=encode_read_response(*args,**kwargs);self.revoke();return result
        returned=[]
        with patch('home_mcp_server.source_read_broker.encode_read_response',side_effect=encode):
            with self.assertRaises(PermissionError):returned.append(self.read())
        self.assertEqual(returned,[]);self.assertEqual(len(self.wire.calls),1)

    def test_audit_failure_rolls_back_no_configuration_or_output(self):
        with self.store._connect() as connection:
            connection.execute("CREATE TRIGGER reject_read_audit BEFORE INSERT ON audit_events "
                "WHEN NEW.event_type LIKE 'resource.batch_%' BEGIN SELECT RAISE(ABORT,'synthetic audit'); END")
        with self.assertRaises(sqlite3.DatabaseError):self.read()
        self.assertEqual(self.reads,[]);self.assertEqual(self.secrets.calls,[]);self.assertEqual(self.wire.calls,[])

    def test_after_encoding_audit_failure_and_last_io_policy_bump_no_output(self):
        from home_mcp_server.source_read_schemas import encode_read_response
        def encode(*args,**kwargs):
            result=encode_read_response(*args,**kwargs)
            with self.store._connect() as connection:
                connection.execute("CREATE TRIGGER reject_late_audit BEFORE INSERT ON audit_events "
                    "WHEN NEW.event_type LIKE 'resource.batch_%' BEGIN SELECT RAISE(ABORT,'synthetic audit'); END")
            return result
        with patch('home_mcp_server.source_read_broker.encode_read_response',side_effect=encode):
            with self.assertRaises(sqlite3.DatabaseError):self.read()
        self.assertEqual(len(self.wire.calls),1)

    def test_policy_version_bump_on_last_provider_io_aborts(self):
        def bump():
            with self.store._connect() as connection:
                connection.execute('UPDATE households SET policy_version=2 WHERE id=?',(str(self.context.household_id),))
        self.wire.hook=bump
        with self.assertRaises(PermissionError):self.read()
        self.assertEqual(len(self.wire.calls),1)

    def test_callback_failure_exact_identity_and_zero_first_get(self):
        original=self.coordinator.authorize_resource;calls=[];failure=OSError('synthetic audit unavailable')
        def authorize(*args,**kwargs):
            calls.append(True)
            if len(calls)==4:raise failure  # preflight + resolve before/after + before first GET
            return original(*args,**kwargs)
        with patch.object(self.coordinator,'authorize_resource',side_effect=authorize):
            with self.assertRaises(OSError) as raised:self.read()
        self.assertIs(raised.exception,failure);self.assertEqual(self.wire.calls,[])

    def test_disabled_unsupported_profile_and_output_bound(self):
        broker=self.make_broker(enabled=False)
        with self.assertRaises(SourceReadError):
            broker.read_calendar(self.context,self.spec.binding.source_id,chosen_date=date(2026,1,3),kind=WindowKind.DAY)
        self.assertEqual(self.reads,[])
        i=replace(self.spec.interpretation,query_profile='unsupported')
        self.spec=replace(self.spec,binding=replace(self.spec.binding,interpretation_fingerprint=i.fingerprint),interpretation=i)
        with self.assertRaisesRegex(SourceReadError,'unsupported_profile'):self.read()
        self.assertEqual(self.secrets.calls,[])

    def test_smaller_output_and_get_budget_fail_without_partial_result(self):
        i=replace(self.spec.interpretation,limits=replace(self.spec.interpretation.limits,max_output_bytes=1))
        self.spec=replace(self.spec,binding=replace(self.spec.binding,interpretation_fingerprint=i.fingerprint),interpretation=i)
        with self.assertRaisesRegex(ValueError,'output_limit'):self.read()
        self.assertEqual(len(self.wire.calls),1)

    def test_shared_get_limit_never_dispatches_second_page(self):
        i=replace(self.spec.interpretation,limits=replace(self.spec.interpretation.limits,max_gets=1))
        self.spec=replace(self.spec,binding=replace(self.spec.binding,interpretation_fingerprint=i.fingerprint),interpretation=i)
        self.wire.pages=[page([event('one')],'next'),page([event('two')])]
        with self.assertRaisesRegex(ValueError,'window_budget_exhausted'):self.read()
        self.assertEqual(len(self.wire.calls),1)

    def test_iso_week_start_adapter_and_utc_window(self):
        result=json.loads(self.broker.read_calendar(self.context,self.spec.binding.source_id,
            chosen_date=date(2026,1,3),kind=WindowKind.WEEK))
        self.assertEqual(result['window'],{'start':'2025-12-29T00:00:00Z','end':'2026-01-05T00:00:00Z'})

    def test_source_iana_zone_day_uses_actual_23_hour_dst_window(self):
        i=replace(self.spec.interpretation,calendar_timezone='America/New_York')
        self.spec=replace(self.spec,binding=replace(self.spec.binding,interpretation_fingerprint=i.fingerprint),interpretation=i)
        self.wire.pages=[page()]
        result=json.loads(self.broker.read_calendar(self.context,self.spec.binding.source_id,
            chosen_date=date(2026,3,8),kind=WindowKind.DAY))
        self.assertEqual(result['window'],{'start':'2026-03-08T05:00:00Z','end':'2026-03-09T04:00:00Z'})

    def test_final_encoding_expiry_and_invalid_clock_do_not_publish(self):
        from home_mcp_server.source_read_schemas import encode_read_response
        current=[NOW]
        self.broker=self.make_broker(clock=lambda:current[0])
        def encode(*args,**kwargs):
            result=encode_read_response(*args,**kwargs);current[0]=NOW+timedelta(days=31);return result
        with patch('home_mcp_server.source_read_broker.encode_read_response',side_effect=encode):
            with self.assertRaises(PermissionError):self.read()
        self.assertEqual(len(self.wire.calls),1)

    def test_wrong_clock_rejects_before_configuration(self):
        self.broker=self.make_broker(clock=lambda:None)
        with self.assertRaises(SourceReadError):self.read()
        self.assertEqual(self.reads,[]);self.assertEqual(self.secrets.calls,[])

    def test_projection_ceiling_narrows_rows_fields_and_actual_audited_operations(self):
        for maximum, expected, allowed in (
            (Projection.DETAILS,'details',{'calendar.read.details','calendar.read.summary','calendar.read.free_busy'}),
            (Projection.SUMMARY,'summary',{'calendar.read.summary','calendar.read.free_busy'}),
            (Projection.FREEBUSY,'freebusy',{'calendar.read.free_busy'})):
            with self.store._connect() as connection:
                last=connection.execute('SELECT COALESCE(max(rowid),0) FROM audit_events').fetchone()[0]
            self.wire.pages=[page([event('detail-visible')])]
            item=json.loads(self.read(maximum_projection=maximum))['items'][0]
            self.assertEqual(item['projection'],expected)
            self.assertEqual('title' in item,maximum is not Projection.FREEBUSY)
            self.assertEqual('description' in item,maximum is Projection.DETAILS)
            self.assertEqual('location' in item,maximum is Projection.DETAILS)
            with self.store._connect() as connection:
                operations={row[0] for row in connection.execute(
                    'SELECT exact_operation FROM audit_events WHERE rowid>?',(last,))}
            self.assertEqual(operations,allowed|{'calendar.source.read'})

    def test_invalid_ceiling_or_formatter_rejects_before_any_config_key_or_wire(self):
        async def asynchronous(body):return self.frame(body)
        class AsyncCallable:
            async def __call__(self,body):return body
        for maximum in ('details',None,True,{},1):
            with self.assertRaises(SourceReadError):self.read(maximum_projection=maximum)
        for encoder in (1,{},[],asynchronous,AsyncCallable()):
            with self.assertRaises(SourceReadError):self.read(encode_response=encoder)
        self.assertEqual(self.reads,[]);self.assertEqual(self.secrets.calls,[]);self.assertEqual(self.wire.calls,[])

    def test_default_body_and_complete_frame_keep_exact_inner_bytes(self):
        bodies=[]
        def formatter(body):bodies.append(body);return self.frame(body)
        result=self.read(encode_response=formatter)
        self.assertEqual(result,self.frame(bodies[0]))
        self.assertEqual(result.count(b'\n'),1)
        self.assertEqual(json.loads(result)['result'],json.loads(bodies[0]))
        self.wire.pages=[page()]
        default=self.read()
        self.assertFalse(default.endswith(b'\n'));self.assertEqual(json.loads(default)['page'],{'state':'complete'})

    def test_full_formatted_wire_exact_8mib_including_newline_and_one_byte_over(self):
        def sized(target):
            def formatter(body):
                prefix=b'{"jsonrpc":"2.0","id":1,"result":'+body+b',"padding":"'
                suffix=b'"}\n'
                return prefix+b'x'*(target-len(prefix)-len(suffix))+suffix
            return formatter
        result=self.read(encode_response=sized(MAX_FORMATTED_RESPONSE_BYTES))
        self.assertEqual(len(result),MAX_FORMATTED_RESPONSE_BYTES);self.assertTrue(result.endswith(b'\n'))
        self.wire.pages=[page()]
        with self.assertRaisesRegex(SourceReadError,'formatted_response_limit'):
            self.read(encode_response=sized(MAX_FORMATTED_RESPONSE_BYTES+1))

    def test_inner_fingerprinted_cap_applies_before_formatter(self):
        i=replace(self.spec.interpretation,limits=replace(self.spec.interpretation.limits,max_output_bytes=1))
        self.spec=replace(self.spec,binding=replace(self.spec.binding,interpretation_fingerprint=i.fingerprint),interpretation=i)
        with patch.object(self,'frame',wraps=self.frame) as formatter:
            with self.assertRaisesRegex(ValueError,'output_limit'):self.read(encode_response=formatter)
            formatter.assert_not_called()

    def test_wrapped_awaitables_closed_and_nonbytes_or_multiframe_rejected(self):
        async def pending():return b'{}\n'
        coroutine=pending()
        with self.assertRaises(SourceReadError):self.read(encode_response=lambda body:coroutine)
        self.assertIsNone(coroutine.cr_frame)
        class Awaitable:
            closed=False
            def __await__(self):yield
            def close(self):self.closed=True
        value=Awaitable();self.wire.pages=[page()]
        with self.assertRaises(SourceReadError):self.read(encode_response=lambda body:value)
        self.assertTrue(value.closed)
        class CancellableAwaitable:
            cancelled=False
            def __await__(self):yield
            def cancel(self):self.cancelled=True
        value=CancellableAwaitable();self.wire.pages=[page()]
        with self.assertRaises(SourceReadError):self.read(encode_response=lambda body:value)
        self.assertTrue(value.cancelled)
        class ByteSubclass(bytes):pass
        for value in (None,bytearray(b'{}\n'),ByteSubclass(b'{}\n'),b'{}',b'{}\n{}\n'):
            self.wire.pages=[page()]
            with self.assertRaises(SourceReadError):self.read(encode_response=lambda body,value=value:value)

    def test_formatter_exception_identity_propagates_without_output(self):
        failure=OSError('synthetic formatter fault')
        def formatter(body):raise failure
        returned=[]
        with self.assertRaises(OSError) as raised:returned.append(self.read(encode_response=formatter))
        self.assertIs(raised.exception,failure);self.assertEqual(returned,[]);self.assertEqual(len(self.wire.calls),1)

    def test_formatter_context_revocation_and_policy_bump_abort_no_output(self):
        for change in ('revoke','policy'):
            with self.store._connect() as connection:
                connection.execute('UPDATE sessions SET revoked_at=NULL WHERE id=?',(str(self.context.session_id),))
                connection.execute('UPDATE households SET policy_version=1 WHERE id=?',(str(self.context.household_id),))
            self.wire.pages=[page()]
            def formatter(body):
                if change=='revoke':self.revoke()
                else:
                    with self.store._connect() as connection:
                        connection.execute('UPDATE households SET policy_version=2 WHERE id=?',(str(self.context.household_id),))
                return self.frame(body)
            with self.assertRaises(PermissionError):self.read(encode_response=formatter)

    def test_formatter_source_rotation_and_disable_abort_no_output(self):
        original=self.spec
        for change in ('rotate','disable'):
            self.spec=original;self.generation+=1;self.wire.pages=[page()]
            def formatter(body):
                if change=='rotate':self.rotate()
                else:
                    self.spec=replace(self.spec,binding=replace(self.spec.binding,active=False));self.generation+=1
                return self.frame(body)
            with self.assertRaises(PermissionError):self.read(encode_response=formatter)

    def test_formatter_late_audit_failure_no_output(self):
        def formatter(body):
            with self.store._connect() as connection:
                connection.execute("CREATE TRIGGER reject_formatted_audit BEFORE INSERT ON audit_events "
                    "WHEN NEW.event_type LIKE 'resource.batch_%' BEGIN SELECT RAISE(ABORT,'synthetic audit'); END")
            return self.frame(body)
        with self.assertRaises(sqlite3.DatabaseError):self.read(encode_response=formatter)
        self.assertEqual(len(self.wire.calls),1)

    def test_slow_formatter_consumes_same_deadline_and_audits_before_timeout(self):
        clock=[0.0];self.broker=self.make_broker(monotonic=lambda:clock[0]);after_formatter=[]
        original=self.coordinator.authorize_resources;formatted=[False]
        def authorize(*args,**kwargs):
            if formatted[0]:after_formatter.append(args[1])
            return original(*args,**kwargs)
        def formatter(body):formatted[0]=True;clock[0]=11.0;return self.frame(body)
        with patch.object(self.coordinator,'authorize_resources',side_effect=authorize):
            with self.assertRaisesRegex(ValueError,'window_budget_exhausted'):
                self.read(encode_response=formatter)
        self.assertEqual(set(after_formatter),{self.tools.details,self.tools.summary,self.tools.free_busy})
        self.assertEqual(len(self.wire.calls),1)


if __name__=='__main__':unittest.main()

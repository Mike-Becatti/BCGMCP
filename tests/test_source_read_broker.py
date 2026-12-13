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
from home_mcp_server.source_read_broker import GoogleReadBroker, GoogleReadTools, SourceReadError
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
        return wire({'schema_version':1,'generation':self.generation,'specs':[entry(self.spec)]})

    def make_broker(self, **changes):
        values=dict(security=self.security,registry=self.registry,secrets=self.secrets,tools=self.tools,
                    enabled=True,clock=lambda:NOW)
        return GoogleReadBroker(**(values|changes))

    def read(self):
        return self.broker.read_calendar(self.context,self.spec.binding.source_id,
            chosen_date=date(2026,1,3),kind=WindowKind.DAY)

    def revoke(self):
        with self.store._connect() as connection:
            connection.execute('UPDATE sessions SET revoked_at=? WHERE id=?',(NOW.isoformat(),str(self.context.session_id)))

    def rotate(self):
        i=replace(self.spec.interpretation,label='Rotated example calendar')
        self.spec=replace(self.spec,binding=replace(self.spec.binding,interpretation_fingerprint=i.fingerprint),interpretation=i)
        self.generation+=1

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


if __name__=='__main__':unittest.main()

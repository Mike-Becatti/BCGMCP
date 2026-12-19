"""Prepare-only synthetic files and real public loader/compiler/PolicyEngine."""
from dataclasses import FrozenInstanceError, fields, replace
import hashlib
import json
from pathlib import Path
import tempfile
import traceback
import unittest
from unittest.mock import patch
from uuid import UUID

from home_mcp_server.security import calendar_access as ca, calendar_settings as cs
from home_mcp_server.security.factory_config import load_factory_config
from home_mcp_server.security.models import ResourceRef, SharingScope
from home_mcp_server.security.policy import PolicyEngine
from .test_calendar_access import binding, member, HOUSE, PERSON, OTHER, CONTRACTS
from .helpers import NOW, make_context


def payload():
    def person(who):
        m=member(who)
        return {'principal_id':str(m.principal_id),'membership_id':str(m.membership_id),
            'login':m.login,'display_name':m.display_name,'role':m.role.value,
            'session_version':m.session_version,'active':m.active,
            'tailscale_subject':m.tailscale_subject,'tailscale_login':m.tailscale_login}
    return {'household':{'id':str(HOUSE),'name':'Synthetic household','policy_version':1},
        'members':[person(PERSON),person(OTHER)],
        'descriptors':[{'descriptor_id':'public.task','descriptor_version':1,'tool_name':'existing_task',
            'action':'view','operation':'todoist.task.list','resource_type':'todoist.task',
            'connector_audience':'todoist','resource_id':'public-project','collection_id':'public-project',
            'target_scope':'static','sharing_scope':'private','sensitivity':'household'}],
        'rules':[{'id':str(UUID(int=301)),'effect':'allow','action':'view','operation':'todoist.task.list',
            'resource_type':'todoist.task','principal_id':str(PERSON),'collection_id':'public-project',
            'ownership_scope':'self'}],
        'person_labels':[{'label':'synthetic person','principal_id':str(PERSON)},{'label':'reserved person','principal_id':None}],
        'connector_directories':[{'connector_audience':'trello','collection_id':'public-board',
            'people':[{'kind':'assignment_label','external_id':'person-label','principal_id':str(PERSON)},
                      {'kind':'member','external_id':'reserved-member','principal_id':None}],
            'visibility':[{'external_id':'shared-label','scope':'household'}],
            'categories':[{'external_id':'category-label','category_key':'routine'}]}]}


class CalendarSettingsTests(unittest.TestCase):
    def setUp(self):
        directory=self.enterContext(tempfile.TemporaryDirectory(prefix='calendar-settings-test-'))
        self.path=Path(directory)/'policy.json';self.manifest_path=Path(directory)/'manifest.json'
        self.raw=payload();self.write(self.raw);self.source=binding()
        self.socket=self.enterContext(patch('socket.socket.connect',side_effect=AssertionError('no network')))
        self.dns=self.enterContext(patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')))

    def tearDown(self):
        self.socket.assert_not_called();self.dns.assert_not_called()

    def write(self,value):
        self.path.write_text(json.dumps(value,ensure_ascii=False),encoding='utf-8')

    def prepare(self,rows=(),**kwargs):
        return cs.prepare_calendar_settings(policy_file=self.path,sources=(self.source,),rows=rows,**kwargs)

    def choice(self,normal=ca.CalendarAccessLevel.TITLES,private=ca.CalendarAccessLevel.HIDDEN):
        return ca.CalendarAccessRow(PERSON,self.source.source_id,self.source.provider_source_key,normal,private)

    def candidate(self,result):
        path=self.path.parent/'candidate.json';path.write_bytes(result.policy_bytes)
        return load_factory_config(path)

    def allowed(self,result,*,private=False,person=PERSON,source=None):
        candidate=self.candidate(result);source=source or self.source
        context=make_context(principal_id=person,household_id=HOUSE,policy_version=candidate.policy.version)
        resource=ResourceRef(HOUSE,'calendar.event','public-event',PERSON,sensitivity='calendar',
            collection_id=str(source.source_id),sharing_scope=SharingScope.PRIVATE if private else SharingScope.HOUSEHOLD)
        return tuple(PolicyEngine(candidate.policy).authorize(context,candidate.descriptors.require(name),resource,NOW).allowed
            for name,_,_ in CONTRACTS[1:])

    def test_default_hidden_public_loader_and_original_file_unchanged(self):
        before=self.path.read_bytes();result=self.prepare()
        self.assertEqual(self.path.read_bytes(),before);self.assertFalse(self.manifest_path.exists())
        self.assertEqual((result.base_policy_version,result.candidate_policy_version),(1,2))
        self.assertEqual(result.base_file_sha256,hashlib.sha256(before).hexdigest())
        self.assertEqual(self.allowed(result),(False,False,False))
        self.assertTrue(all(r.normal_ceiling is ca.CalendarAccessLevel.HIDDEN for r in result.review))
        self.assertEqual(len(self.candidate(result).descriptors.list()),5)

    def test_members_descriptors_unmanaged_rules_labels_directories_preserved(self):
        original=json.loads(self.path.read_bytes());result=self.prepare((self.choice(),));new=json.loads(result.policy_bytes)
        for key in ('members','person_labels','connector_directories'):
            self.assertEqual(new[key],original[key])
        self.assertEqual(new['rules'][0],original['rules'][0])
        self.assertEqual(new['descriptors'][0],original['descriptors'][0])
        self.assertEqual(new['household'],dict(original['household'],policy_version=2))
        self.assertNotIn('annotations',new['descriptors'][1])
        for d in new['descriptors'][1:]:
            self.assertEqual(d['descriptor_id'],'home-mcp.'+d['tool_name'])
            self.assertEqual(d['target_scope'],'server_resources')
            self.assertFalse({'resource_id','collection_id','sharing_scope','sensitivity'} & set(d))

    def test_real_policy_engine_lower_closure_private_explicit_other_scopes_deny(self):
        result=self.prepare((self.choice(ca.CalendarAccessLevel.DETAILS,ca.CalendarAccessLevel.BUSY),))
        self.assertEqual(self.allowed(result),(True,True,True))
        self.assertEqual(self.allowed(result,private=True),(True,False,False))
        self.assertEqual(self.allowed(result,person=OTHER),(False,False,False))
        self.assertEqual(self.allowed(result,source=binding(UUID(int=999))),(False,False,False))
        hidden=self.prepare((self.choice(),));self.assertEqual(self.allowed(hidden,private=True),(False,False,False))

    def test_manifest_roundtrip_next_version_removal_and_no_private_implicit_grant(self):
        first=self.prepare((self.choice(),));self.path.write_bytes(first.policy_bytes);self.manifest_path.write_bytes(first.managed_manifest_bytes)
        second=self.prepare(managed_manifest_file=self.manifest_path)
        self.assertEqual(second.candidate_policy_version,3)
        self.assertEqual(json.loads(second.policy_bytes)['rules'],self.raw['rules'])
        self.assertEqual(self.allowed(second),(False,False,False))
        self.assertEqual(json.loads(second.managed_manifest_bytes)['managed_rules'],[])
        self.assertEqual(json.loads(second.policy_bytes)['members'],self.raw['members'])

    def test_stale_or_forged_manifest_rule_digest_and_extra_fields_fail(self):
        first=self.prepare((self.choice(),));self.manifest_path.write_bytes(first.managed_manifest_bytes)
        with self.assertRaises(cs.CalendarSettingsError):self.prepare(managed_manifest_file=self.manifest_path)
        self.path.write_bytes(first.policy_bytes)
        original=json.loads(first.managed_manifest_bytes)
        for field,value in (('digest','0'*64),('policy_version',True),('extra','not accepted')):
            self.manifest_path.write_text(json.dumps(dict(original,**{field:value})))
            with self.assertRaises(cs.CalendarSettingsError):self.prepare(managed_manifest_file=self.manifest_path)
        altered=json.loads(first.managed_manifest_bytes);altered['managed_rules'][0]['sha256']='0'*64
        self.manifest_path.write_text(json.dumps(altered))
        with self.assertRaises(cs.CalendarSettingsError):self.prepare(managed_manifest_file=self.manifest_path)

    def test_catalog_rotation_requires_fresh_prepare_and_rebinding_rejected(self):
        first=self.prepare((self.choice(),));self.path.write_bytes(first.policy_bytes);self.manifest_path.write_bytes(first.managed_manifest_bytes)
        self.source=replace(self.source,binding_version=2)
        fresh=self.prepare((self.choice(),),managed_manifest_file=self.manifest_path)
        self.assertEqual(fresh.candidate_policy_version,3)
        self.source=replace(self.source,provider_source_key='different@example.invalid')
        with self.assertRaises(cs.CalendarSettingsError):self.prepare((self.choice(),),managed_manifest_file=self.manifest_path)

    def test_unsupported_expiry_and_lossy_authority_fields_reject(self):
        for where,key,value in (('rules','expires_at',None),('rules','extra',True),('descriptors','annotations',{}),
                                ('members','relationship','synthetic'),('members','active',1),
                                ('members','session_version',True)):
            bad=payload();bad[where][0][key]=value;self.write(bad)
            with self.subTest(key=key),self.assertRaises(cs.CalendarSettingsError):self.prepare()
        bad=payload();bad['policy_include']='relative/policy.json';self.write(bad)
        with self.assertRaises(cs.CalendarSettingsError):self.prepare()

    def test_closed_json_duplicate_float_nonfinite_utf8_bounds(self):
        for raw in (b'{"household":{},"household":{}}',b'{"x":NaN}',b'{"x":1.5}',b'\xff',b'{}',b'x'*(cs.MAX_BYTES+1)):
            self.path.write_bytes(raw)
            with self.assertRaises(cs.CalendarSettingsError):self.prepare()

    def test_duplicate_rules_and_wrong_google_contract_are_not_replaced(self):
        bad=payload();bad['rules'].append(bad['rules'][0]);self.write(bad)
        with self.assertRaises(cs.CalendarSettingsError):self.prepare()
        self.write(payload());first=self.prepare();bad=json.loads(first.policy_bytes)
        bad['descriptors'][1]['descriptor_id']='different.contract';self.write(bad)
        with self.assertRaises(cs.CalendarSettingsError):self.prepare()
        bad=json.loads(first.policy_bytes);bad['descriptors'][1]['required_auth_freshness_seconds']=60;self.write(bad)
        with self.assertRaises(cs.CalendarSettingsError):self.prepare()

    def test_unknown_member_source_duplicate_rows_and_private_ceiling_fail(self):
        for rows in ((replace(self.choice(),member_principal_id=UUID(int=999)),),
                     (replace(self.choice(),source_id=UUID(int=999)),),(self.choice(),self.choice()),
                     [self.choice()]):
            with self.assertRaises(cs.CalendarSettingsError):self.prepare(rows)
        with self.assertRaises(ca.CalendarAccessError):self.choice(ca.CalendarAccessLevel.BUSY,ca.CalendarAccessLevel.DETAILS)
        self.source=replace(self.source,resource=replace(self.source.resource,sharing_scope=SharingScope.PRIVATE))
        with self.assertRaises(cs.CalendarSettingsError):self.prepare((self.choice(),))

    def test_path_and_readback_drift_and_global_loader_failure_fail_closed(self):
        with self.assertRaises(cs.CalendarSettingsError):cs.prepare_calendar_settings(policy_file=Path('relative.json'),sources=(self.source,))
        original=cs._read;count=0
        def changed(path):
            nonlocal count
            raw=original(path);count+=1
            return raw if count==1 else raw+b' '
        with patch.object(cs,'_read',side_effect=changed),self.assertRaises(cs.CalendarSettingsError):self.prepare()
        with patch.object(cs,'load_factory_config',side_effect=OSError('PRIVATE_PARSER_CONFIG_BODY')):
            try:self.prepare()
            except cs.CalendarSettingsError as error:
                self.assertIsNone(error.__cause__);self.assertIsNone(error.__context__)
                self.assertEqual(str(error),'calendar_settings.invalid_input')
                rendered=''.join(traceback.TracebackException.from_exception(error,capture_locals=True).format())
        self.assertNotIn('PRIVATE_PARSER_CONFIG_BODY',rendered)

    def test_immutable_output_no_apply_or_secret_fields_deterministic(self):
        first=self.prepare((self.choice(),));second=self.prepare((self.choice(),))
        self.assertEqual(first,second)
        with self.assertRaises(FrozenInstanceError):first.policy_bytes=b'bad'
        self.assertNotIn('member10@example.invalid',repr(first))
        self.assertFalse(any('token' in f.name or 'secret' in f.name for f in fields(first)))
        self.assertFalse(hasattr(cs,'apply_calendar_settings'))
        with self.assertRaises(TypeError):cs.prepare_calendar_settings(policy_file=self.path,sources=(self.source,),admin=True)

    def test_existing_self_collection_and_opaque_relative_looking_ids_not_paths(self):
        original=payload();d=original['descriptors'][0]
        d['resource_id']='collection:public-project';d['target_scope']='self_collection'
        original['connector_directories'][0]['categories'][0]['category_key']='public/category'
        self.write(original);result=self.prepare((self.choice(),));new=json.loads(result.policy_bytes)
        self.assertEqual(new['descriptors'][0],d)
        self.assertEqual(new['connector_directories'],original['connector_directories'])
        self.assertEqual(self.candidate(result).descriptors.require('existing_task').target_resolver(
            make_context(principal_id=PERSON,household_id=HOUSE),{}).owner_principal_id,PERSON)
        original['descriptors'][0]['config_file']='relative/config.json';self.write(original)
        with self.assertRaises(cs.CalendarSettingsError):self.prepare()

    def test_fd_mutation_and_manifest_closed_rule_fields_fail(self):
        real=cs.os.fstat;count=0
        def changed(fd):
            nonlocal count
            count+=1;value=real(fd)
            if count==2:
                class Different:
                    def __getattr__(self,name):
                        return value.st_size+1 if name=='st_size' else getattr(value,name)
                return Different()
            return value
        with patch.object(cs.os,'fstat',side_effect=changed),self.assertRaises(cs.CalendarSettingsError):self.prepare()
        first=self.prepare((self.choice(),));self.path.write_bytes(first.policy_bytes)
        bad=json.loads(first.managed_manifest_bytes);bad['managed_rules'][0]['rule']['expires_at']=None
        self.manifest_path.write_text(json.dumps(bad))
        with self.assertRaises(cs.CalendarSettingsError):self.prepare(managed_manifest_file=self.manifest_path)

    def test_prepare_does_not_seed_spawn_or_leave_persistent_candidate_files(self):
        before={p.name:p.read_bytes() for p in self.path.parent.iterdir()}
        with patch('sqlite3.connect',side_effect=AssertionError('no database')) as database, \
                patch('subprocess.Popen',side_effect=AssertionError('no process')) as process:
            result=self.prepare((self.choice(),))
        database.assert_not_called();process.assert_not_called()
        self.assertEqual({p.name:p.read_bytes() for p in self.path.parent.iterdir()},before)
        self.assertIs(type(result.policy_bytes),bytes)
        self.assertIs(type(result.managed_manifest_bytes),bytes)


if __name__=='__main__':unittest.main()

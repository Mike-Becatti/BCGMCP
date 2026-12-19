"""Prepare operator-reviewed calendar policy bytes. Never seed, publish or apply."""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import unicodedata
from uuid import UUID

from . import calendar_access as ca
from .factory_config import load_factory_config
from .models import Action, MembershipRole
from .policy import DescriptorRegistry, OwnershipScope, PolicyRule, RuleEffect
from .source_bindings import SourceBinding

MAX_BYTES = 4_194_304
_CONTRACTS = (
    ('home_google_source_view', 'calendar.source.read', 'calendar.source'),
    ('home_google_read_freebusy', 'calendar.read.free_busy', 'calendar.event'),
    ('home_google_read_summary', 'calendar.read.summary', 'calendar.event'),
    ('home_google_read_details', 'calendar.read.details', 'calendar.event'),
)
_RULE_KEYS = {'id','effect','action','operation','resource_type','principal_id','role',
              'resource_id','collection_id','ownership_scope'}


class CalendarSettingsError(ValueError):
    """Fixed code; no original configuration, file or parser diagnostics."""


@dataclass(frozen=True, slots=True, repr=False)
class PreparedCalendarSettings:
    policy_bytes: bytes
    managed_manifest_bytes: bytes
    base_policy_version: int
    candidate_policy_version: int
    base_file_sha256: str
    candidate_digest: str
    manifest_digest: str
    review: tuple[ca.CalendarAccessRow, ...]


def _fail():
    raise CalendarSettingsError('calendar_settings.invalid_input')


def _integer(value):
    if type(value) is not int or not 1 <= value <= ca.MAX_VERSION:
        _fail()


def _uuid(value):
    if type(value) is not str:
        _fail()
    result = UUID(value)
    if not result.int or str(result) != value:
        _fail()
    return result


def _hex(value):
    if type(value) is not str or re.fullmatch('[0-9a-f]{64}',value) is None:
        _fail()
    return value


def _closed(value, required, optional=()):
    if type(value) is not dict or not set(required) <= set(value) or set(value)-set(required)-set(optional):
        _fail()
    return value


def _decode(raw):
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_BYTES:
        _fail()
    def pairs(items):
        result = {}
        for key,value in items:
            if key in result:
                _fail()
            result[key] = value
        return result
    def number(value):
        if len(value) > 19:
            _fail()
        return int(value)
    def reject_number(_):
        _fail()
    value = json.loads(raw.decode('utf-8'),object_pairs_hook=pairs,parse_int=number,
                       parse_float=reject_number,parse_constant=reject_number)
    pending = [(value,0)];count = 0
    while pending:
        item,depth = pending.pop();count += 1
        if depth > 64 or count > 100_000:
            _fail()
        if type(item) is str:
            if len(item)>65536 or unicodedata.normalize('NFC',item)!=item:
                _fail()
        elif type(item) is dict:
            pending.extend((part,depth+1) for pair in item.items() for part in pair)
        elif type(item) is list:
            pending.extend((part,depth+1) for part in item)
    return value


def _encode(value):
    raw = (json.dumps(value,sort_keys=True,ensure_ascii=False,allow_nan=False,separators=(',',':'))+'\n').encode('utf-8')
    _decode(raw)
    return raw


def _read(path):
    # Trusted operator-selected path, not a deployment ACL/UID authority proof.
    if not isinstance(path,Path) or not path.is_absolute() or path.resolve(strict=True)!=path:
        _fail()
    before = path.stat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or not 1<=before.st_size<=MAX_BYTES:
        _fail()
    with path.open('rb') as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or opened.st_nlink!=1 or not 1<=opened.st_size<=MAX_BYTES:
            _fail()
        raw = stream.read(MAX_BYTES+1)
        after = os.fstat(stream.fileno())
    names = ('st_dev','st_ino','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
    # Compare timestamps through the SAME fd API: Windows path.stat/fstat may
    # report different creation-time precision. Keep inode/path binding checks.
    current = path.stat()
    if ((before.st_dev,before.st_ino)!=(opened.st_dev,opened.st_ino)
            or tuple(getattr(opened,k) for k in names)!=tuple(getattr(after,k) for k in names)
            or (current.st_dev,current.st_ino)!=(after.st_dev,after.st_ino)
            or len(raw)!=opened.st_size):
        _fail()
    _decode(raw)
    return raw


def _load_public(raw):
    # The only policy parser is the existing PUBLIC loader on an exact snapshot.
    with tempfile.TemporaryDirectory(prefix='home-calendar-prepare-') as directory:
        path = Path(directory)/'policy.json'
        fd = os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'wb') as stream:
            stream.write(raw)
        return load_factory_config(path)


def _validate_wire(payload):
    _closed(payload,('household','members','descriptors','rules'),('person_labels','connector_directories'))
    household = _closed(payload.get('household'),('id','name','policy_version'))
    _uuid(household['id']);_integer(household['policy_version'])
    for key in ('members','descriptors','rules'):
        if type(payload.get(key)) is not list:
            _fail()
    if not 1<=len(payload['members'])<=ca.MAX_ROWS or len(payload['descriptors'])>256 or len(payload['rules'])>ca.MAX_RULES:
        _fail()
    for member in payload['members']:
        _closed(member,('principal_id','membership_id','login','display_name','role'),
                ('session_version','active','tailscale_subject','tailscale_login'))
        _uuid(member['principal_id']);_uuid(member['membership_id'])
        _integer(member.get('session_version',1))
        if type(member.get('active',True)) is not bool:
            _fail()
        for key in ('login','display_name','role','tailscale_subject','tailscale_login'):
            if key in member and (type(member[key]) is not str or member[key]!=member[key].strip()):
                _fail()
    for rule in payload['rules']:
        _closed(rule,('id','effect','action','operation','resource_type'),_RULE_KEYS)
        _uuid(rule['id'])
        for key in ('principal_id','role','resource_id','collection_id'):
            if rule.get(key) is not None and type(rule[key]) is not str:
                _fail()
        if rule.get('principal_id') is not None:
            _uuid(rule['principal_id'])
    for descriptor in payload['descriptors']:
        _closed(descriptor,('descriptor_id','tool_name','action','operation','resource_type','connector_audience'),
                ('descriptor_version','risk_class','required_auth_freshness_seconds','requires_prepared_mutation',
                 'target_scope','resource_id','collection_id','sharing_scope','sensitivity'))
        _integer(descriptor.get('descriptor_version',1))
        if type(descriptor.get('requires_prepared_mutation',False)) is not bool:
            _fail()
        freshness = descriptor.get('required_auth_freshness_seconds')
        if freshness is not None:
            _integer(freshness)
    if len({r['id'] for r in payload['rules']})!=len(payload['rules']):
        _fail()
    if 'person_labels' in payload:
        if type(payload['person_labels']) is not list:
            _fail()
        for entry in payload['person_labels']:
            _closed(entry,('label','principal_id'))
            if entry['principal_id'] is not None:
                _uuid(entry['principal_id'])


def _rule_json(rule):
    # Existing file format, no unsupported expires_at and no caller rule fields.
    if rule.expires_at is not None:
        _fail()
    return {'id':str(rule.rule_id),'effect':rule.effect.value,'action':rule.action.value,
        'operation':rule.operation,'resource_type':rule.resource_type,
        'principal_id':str(rule.principal_id) if rule.principal_id else None,
        'role':rule.role.value if rule.role else None,'resource_id':rule.resource_id,
        'collection_id':rule.collection_id,'ownership_scope':rule.ownership_scope.value}


def _rule(value):
    _closed(value,_RULE_KEYS)
    return PolicyRule(_uuid(value['id']),RuleEffect(value['effect']),Action(value['action']),
        value['operation'],value['resource_type'],
        principal_id=_uuid(value['principal_id']) if value['principal_id'] is not None else None,
        role=MembershipRole(value['role']) if value['role'] is not None else None,
        resource_id=value['resource_id'],collection_id=value['collection_id'],
        ownership_scope=OwnershipScope(value['ownership_scope']))


def _manifest_json(value):
    return {'schema_version':1,'policy_version':value.policy_version,'policy_digest':value.policy_digest,
        'descriptor_digest':value.descriptor_digest,
        'catalog_pins':[[str(sid),fp] for sid,fp in value.catalog_pins],
        'catalog_identity_pins':[[str(sid),fp] for sid,fp in value.catalog_identity_pins],
        'managed_rules':[{'rule':_rule_json(r.rule),'sha256':r.sha256} for r in value.managed_rules],
        'digest':value.digest}


def _manifest(raw):
    value = _closed(_decode(raw),('schema_version','policy_version','policy_digest','descriptor_digest',
        'catalog_pins','catalog_identity_pins','managed_rules','digest'))
    if type(value['schema_version']) is not int or value['schema_version']!=1:
        _fail()
    _integer(value['policy_version'])
    def pins(key):
        items = value[key]
        if type(items) is not list or len(items)>ca.MAX_SOURCES:
            _fail()
        result = []
        for item in items:
            if type(item) is not list or len(item)!=2:
                _fail()
            result.append((_uuid(item[0]),_hex(item[1])))
        return tuple(result)
    if type(value['managed_rules']) is not list or len(value['managed_rules'])>ca.MAX_RULES:
        _fail()
    rules = []
    for entry in value['managed_rules']:
        _closed(entry,('rule','sha256'))
        rules.append(ca.CalendarManagedRule(_rule(entry['rule']),_hex(entry['sha256'])))
    return ca.CalendarRuleManifest(value['policy_version'],_hex(value['policy_digest']),
        _hex(value['descriptor_digest']),pins('catalog_pins'),pins('catalog_identity_pins'),tuple(rules),_hex(value['digest']))


def _prepare(policy_file,sources,rows,manifest_file):
    original = _read(policy_file);payload = _decode(original);_validate_wire(payload)
    base = _load_public(original)
    previous_raw = _read(manifest_file) if manifest_file is not None else None
    previous = _manifest(previous_raw) if previous_raw is not None else None
    # These are the actual committed Root Google4 CONFIGURATION declarations.
    # Advisory runtime annotations are outside this file format and no grant.
    declarations = []
    for name,operation,kind in _CONTRACTS:
        declarations.append({'descriptor_id':'home-mcp.'+name,'descriptor_version':1,'tool_name':name,
            'action':'view','operation':operation,'resource_type':kind,'connector_audience':'calendar',
            'risk_class':'standard','requires_prepared_mutation':False,'target_scope':'server_resources'})
    present = {d.tool_name for d in base.descriptors.list()}
    existing_by_name = {d['tool_name']:d for d in payload['descriptors']}
    for d in declarations:
        if d['tool_name'] not in present:
            payload['descriptors'].append(d)
        else:
            old = existing_by_name[d['tool_name']]
            # Reject a different contract rather than silently replacing it.
            if (old.get('required_auth_freshness_seconds') is not None
                    or any(old.get(k,False if k=='requires_prepared_mutation' else 'standard' if k=='risk_class' else 1 if k=='descriptor_version' else None)!=v
                           for k,v in d.items())):
                _fail()
    expanded = _load_public(_encode(payload))
    google_names = {name for name,_,_ in _CONTRACTS}
    registry = DescriptorRegistry((*base.descriptors.list(),*(d for d in expanded.descriptors.list()
        if d.tool_name in google_names and d.tool_name not in present)))
    draft = ca.CalendarAccessDraft(base.household_id,base.policy.version,ca.calendar_base_digest(base),
        ca.calendar_descriptor_digest(registry),ca.calendar_member_digest(base),ca.calendar_catalog_digest(sources),
        rows,previous.digest if previous else None)
    compiled = ca.compile_calendar_access(draft,base=base,sources=sources,registry=registry,managed_manifest=previous)
    remove = {str(r.rule.rule_id) for r in previous.managed_rules} if previous else set()
    payload['rules'] = [r for r in payload['rules'] if r['id'] not in remove]
    payload['rules'].extend(_rule_json(r.rule) for r in compiled.manifest.managed_rules)
    payload['household']['policy_version'] = compiled.candidate_policy.version
    candidate = _encode(payload);_validate_wire(_decode(candidate));roundtrip = _load_public(candidate)
    if (roundtrip.members!=base.members or roundtrip.household_id!=base.household_id
            or roundtrip.household_name!=base.household_name or roundtrip.policy!=compiled.candidate_policy
            or roundtrip.person_labels!=base.person_labels
            or roundtrip.connector_directories.to_json()!=base.connector_directories.to_json()
            or ca.calendar_descriptor_digest(roundtrip.descriptors)!=ca.calendar_descriptor_digest(registry)):
        _fail()
    manifest_bytes = _encode(_manifest_json(compiled.manifest))
    if _manifest(manifest_bytes)!=compiled.manifest:
        _fail()
    if _read(policy_file)!=original or manifest_file is not None and _read(manifest_file)!=previous_raw:
        _fail()
    return PreparedCalendarSettings(candidate,manifest_bytes,base.policy.version,compiled.candidate_policy.version,
        hashlib.sha256(original).hexdigest(),compiled.candidate_digest,compiled.manifest.digest,compiled.review)


def prepare_calendar_settings(*,policy_file:Path,sources:tuple[SourceBinding,...],
                              rows:tuple[ca.CalendarAccessRow,...]=(),
                              managed_manifest_file:Path|None=None)->PreparedCalendarSettings:
    """Trusted local operator preparation only. Paths are never UI/chat inputs."""
    try:
        return _prepare(policy_file,sources,rows,managed_manifest_file)
    except Exception:
        pass
    raise CalendarSettingsError('calendar_settings.invalid_input')

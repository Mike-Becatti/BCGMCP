"""Refresh-only immutable bearer publication. No OAuth, grants or runtime wiring."""
from __future__ import annotations

import base64
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from enum import Enum
import hashlib
import inspect
import json
import os
from pathlib import PurePosixPath
import re
import stat
import sys
from typing import Callable
import unicodedata
from uuid import UUID, uuid4

from .integrations.calendar.google_oauth_contracts import CalendarChoiceBatch
from .security.contracts import SecretReference
from .security.google_token_file import (
    GoogleTokenIdentity, GoogleTokenRecord, LockedGoogleTokenFile, TokenFileError, TokenPhase, TokenFailure,
)
from .security.mounted_secrets import mounted_secret_filename
from .security.models import ResourceRef, SharingScope
from .security.protected_files import read_protected_linux_file
from .security.source_bindings import AccountBinding, SourceBinding, SourceProvider
from .source_read_bindings import ReadSpec, SourceInterpretation, TransportSpec
from .source_read_registry import (
    ProtectedReadSpecRegistry, ReadSpecDocument, ReadSpecDocumentSnapshot, SourceRegistryError,
    encode_read_spec_document, decode_read_spec_document,
)

MAX_VERSION = (1 << 63) - 1


class AccessPublicationError(ValueError):
    """Fixed non-identifying errors; no raw filesystem or credential cause."""


def _fail(code='invalid_input'):
    raise AccessPublicationError('google_setup.' + code)


@dataclass(frozen=True, slots=True, repr=False)
class AccessPublicationPlan:
    reference: SecretReference
    registry_bytes: bytes
    registry_sha256: str


@dataclass(frozen=True, slots=True)
class PublishedAccess:
    version: int
    generation: int


@dataclass(frozen=True, slots=True, repr=False)
class InitialConnectionCandidate:
    operation_id: UUID
    expected_registry_generation: int
    expected_registry_digest: str
    candidate: ReadSpecDocument

    def __post_init__(self):
        if (type(self.operation_id) is not UUID or not self.operation_id.int
                or type(self.expected_registry_generation) is not int
                or not 1 <= self.expected_registry_generation < MAX_VERSION
                or type(self.expected_registry_digest) is not str
                or re.fullmatch('[0-9a-f]{64}',self.expected_registry_digest) is None
                or type(self.candidate) is not ReadSpecDocument
                or self.candidate.generation != self.expected_registry_generation+1):
            _fail('invalid_profile')


@dataclass(frozen=True, slots=True, repr=False)
class ConnectionProfile:
    identity: GoogleTokenIdentity
    pending_initial: InitialConnectionCandidate | None = None

    def __post_init__(self):
        if type(self.identity) is not GoogleTokenIdentity: _fail('invalid_profile')
        replace(self.identity)
        if self.pending_initial is not None:
            if type(self.pending_initial) is not InitialConnectionCandidate: _fail('invalid_profile')
            replace(self.pending_initial)


def encode_connection_profile(profile: ConnectionProfile) -> bytes:
    if type(profile) is not ConnectionProfile: _fail('invalid_profile')
    replace(profile); i=profile.identity; pending=profile.pending_initial
    value={'schema_version':1,'identity':{'household_id':str(i.household_id),'account_id':str(i.account_id),
        'client_id':i.client_id,'provider_subject':i.provider_subject,'approved_scopes':list(i.approved_scopes)},
        'pending_initial':None if pending is None else {'operation_id':str(pending.operation_id),
            'expected_registry_generation':pending.expected_registry_generation,
            'expected_registry_digest':pending.expected_registry_digest,
            'candidate':json.loads(encode_read_spec_document(pending.candidate))}}
    chunks=[];size=1
    for part in json.JSONEncoder(ensure_ascii=False,allow_nan=False,sort_keys=True,separators=(',',':')).iterencode(value):
        encoded=part.encode('utf8');size+=len(encoded)
        if size>1_048_576: _fail('profile_too_large')
        chunks.append(encoded)
    return b''.join(chunks)+b'\n'


def decode_connection_profile(raw: bytes, *, expected_household_id: UUID, expected_client_id: str,
                              expected_scopes: tuple[str,...]) -> ConnectionProfile:
    error=False; result=None
    try:
        if type(raw) is not bytes or not 0<len(raw)<=1_048_576: _fail('invalid_profile')
        def pairs(items):
            obj={}
            for k,v in items:
                if k in obj: _fail('invalid_profile')
                obj[k]=v
            return obj
        def bad(_): _fail('invalid_profile')
        def closed(obj,keys):
            if type(obj) is not dict or set(obj)!=set(keys): _fail('invalid_profile')
            return obj
        def uid(value):
            if type(value) is not str: _fail('invalid_profile')
            parsed=UUID(value)
            if not parsed.int or str(parsed)!=value: _fail('invalid_profile')
            return parsed
        value=closed(json.loads(raw.decode('utf8'),object_pairs_hook=pairs,parse_float=bad,parse_constant=bad),
                     ('schema_version','identity','pending_initial'))
        if type(value['schema_version']) is not int or value['schema_version']!=1: _fail('invalid_profile')
        i=closed(value['identity'],('household_id','account_id','client_id','provider_subject','approved_scopes'))
        if type(i['approved_scopes']) is not list: _fail('invalid_profile')
        identity=GoogleTokenIdentity(uid(i['household_id']),uid(i['account_id']),i['client_id'],
                                     i['provider_subject'],tuple(i['approved_scopes']))
        if (type(expected_household_id) is not UUID or type(expected_client_id) is not str
                or type(expected_scopes) is not tuple or identity.household_id!=expected_household_id
                or identity.client_id!=expected_client_id or identity.approved_scopes!=expected_scopes):
            _fail('identity_mismatch')
        pending=None
        if value['pending_initial'] is not None:
            p=closed(value['pending_initial'],('operation_id','expected_registry_generation','expected_registry_digest','candidate'))
            candidate=decode_read_spec_document(json.dumps(p['candidate'],ensure_ascii=False,allow_nan=False,separators=(',',':')).encode('utf8'))
            pending=InitialConnectionCandidate(uid(p['operation_id']),p['expected_registry_generation'],p['expected_registry_digest'],candidate)
        result=ConnectionProfile(identity,pending)
    except Exception:
        error=True
    if error: _fail('invalid_profile')
    return result


def read_connection_profile(fixed_path: str, *, expected_household_id: UUID, expected_client_id: str,
                            expected_scopes: tuple[str,...], enabled: bool=False) -> ConnectionProfile:
    if enabled is not True or type(enabled) is not bool: _fail('disabled')
    return decode_connection_profile(read_protected_linux_file(fixed_path,max_bytes=1_048_576),
        expected_household_id=expected_household_id,expected_client_id=expected_client_id,expected_scopes=expected_scopes)


def plan_initial_publication(snapshot: ReadSpecDocumentSnapshot, *, identity: GoogleTokenIdentity,
                             choices: CalendarChoiceBatch, selected_calendar_ids: tuple[str,...],
                             custodian_principal_id: UUID, source_sharing_scope: SharingScope,
                             source_owner_principal_id: UUID|None, week_start: int,
                             reserved_access_version: int=1) -> AccessPublicationPlan:
    if (type(snapshot) is not ReadSpecDocumentSnapshot or type(identity) is not GoogleTokenIdentity
            or identity.account_id.version!=4 or type(choices) is not CalendarChoiceBatch
            or type(selected_calendar_ids) is not tuple or not selected_calendar_ids
            or len(selected_calendar_ids)>64 or any(type(v) is not str or v.casefold() in {'primary','default','*','last-used'} for v in selected_calendar_ids)
            or len(set(selected_calendar_ids))!=len(selected_calendar_ids)
            or type(custodian_principal_id) is not UUID or not custodian_principal_id.int
            or source_sharing_scope is not SharingScope.HOUSEHOLD or source_owner_principal_id is not None
            or type(reserved_access_version) is not int or not 1<=reserved_access_version<=MAX_VERSION
            or snapshot.document.generation>=MAX_VERSION): _fail('invalid_initial')
    replace(identity);replace(choices)
    replace(choices.account)
    for choice in choices.choices:replace(choice)
    if (choices.account.account_version!=1 or choices.account.account_id!=identity.account_id or choices.account.household_id!=identity.household_id
            or choices.account.provider_account_key!=identity.provider_subject): _fail('identity_mismatch')
    existing=snapshot.document.specs
    if any(s.binding.account.account_id==identity.account_id or
           (s.binding.account.household_id==identity.household_id and s.binding.account.provider_kind is SourceProvider.GOOGLE
            and s.binding.account.provider_account_key==identity.provider_subject) for s in existing):
        _fail('account_exists')
    by_id={c.provider_calendar_id:c for c in choices.choices}
    if any(v not in by_id for v in selected_calendar_ids): _fail('unknown_selection')
    ref=SecretReference('mounted-versioned','google-'+identity.account_id.hex,reserved_access_version,
                         owner_principal_id=custodian_principal_id)
    account=AccountBinding(identity.account_id,identity.household_id,'calendar',SourceProvider.GOOGLE,1,ref,
                            identity.provider_subject,False)
    transport=TransportSpec('google-https-expanded-window-v1',('https://www.googleapis.com',))
    known={s.binding.source_id for s in existing};added=[]
    for key in selected_calendar_ids:
        choice=by_id[key];sid=uuid4()
        if type(sid) is not UUID or sid.version!=4 or sid in known: _fail('uuid_conflict')
        known.add(sid)
        interpretation=SourceInterpretation(SourceProvider.GOOGLE,choice.label,'google-event-v1',
            'google-expanded-window-v1',calendar_timezone=choice.timezone_name,week_start=week_start)
        resource=ResourceRef(identity.household_id,'calendar.source',str(sid),None,
            sensitivity='calendar',collection_id=str(sid),sharing_scope=SharingScope.HOUSEHOLD)
        binding=SourceBinding(sid,account,1,resource,key,'google-calendar-read-v1',1,
                              transport.fingerprint,interpretation.fingerprint,False)
        added.append(ReadSpec(binding,transport,interpretation))
    raw=encode_read_spec_document(ReadSpecDocument(snapshot.document.generation+1,existing+tuple(added)))
    return AccessPublicationPlan(ref,raw,hashlib.sha256(raw).hexdigest())


def _account_specs(document, identity):
    if type(identity) is not GoogleTokenIdentity:
        _fail()
    replace(identity)
    specs = tuple(s for s in document.specs if s.binding.account.account_id == identity.account_id)
    if not specs:
        _fail('account_missing')
    for s in specs:
        a = s.binding.account
        if (a.household_id != identity.household_id or a.provider_kind is not SourceProvider.GOOGLE
                or a.connector_audience != 'calendar' or a.provider_account_key != identity.provider_subject
                or a.credential.provider != 'mounted-versioned'):
            _fail('identity_mismatch')
    return specs


def prepare_refresh_publication(snapshot: ReadSpecDocumentSnapshot, *, identity: GoogleTokenIdentity,
                                published_access_version: int, reserved_access_version: int) -> AccessPublicationPlan:
    """Pure deterministic plan BEFORE encrypted PUBLISH_PENDING persistence."""
    if (type(snapshot) is not ReadSpecDocumentSnapshot or type(published_access_version) is not int
            or type(reserved_access_version) is not int
            or not 1 <= published_access_version < reserved_access_version <= MAX_VERSION
            or snapshot.document.generation >= MAX_VERSION):
        _fail()
    specs = _account_specs(snapshot.document, identity)
    old_account = specs[0].binding.account
    if (old_account.credential.version != published_access_version or old_account.account_version >= MAX_VERSION
            or any(s.binding.account != old_account or s.binding.binding_version >= MAX_VERSION for s in specs)):
        _fail('version_conflict')
    reference = replace(old_account.credential, version=reserved_access_version)
    mounted_secret_filename(reference)  # Public exact-reference validation, no I/O.
    account = replace(old_account, credential=reference, account_version=old_account.account_version + 1)
    updated = tuple(replace(s, binding=replace(s.binding, account=account,
        binding_version=s.binding.binding_version + 1)) if s in specs else s for s in snapshot.document.specs)
    raw = encode_read_spec_document(ReadSpecDocument(snapshot.document.generation + 1, updated))
    return AccessPublicationPlan(reference, raw, hashlib.sha256(raw).hexdigest())


def _parts(path):
    if (type(path) is not str or not path.startswith('/') or path.startswith('//') or path == '/'
            or '\\' in path or len(path.encode('utf8')) > 4096
            or any(c.isspace() or unicodedata.category(c) in {'Cc', 'Cf', 'Cs'} for c in path)):
        _fail('invalid_path')
    p = PurePosixPath(path)
    if str(p) != path or '..' in p.parts or len(p.parts) > 128:
        _fail('invalid_path')
    return p.parts[1:]


def _platform():
    if (sys.platform != 'linux' or any(not hasattr(os, k) for k in (
            'geteuid','getegid','O_NOFOLLOW','O_DIRECTORY','O_CLOEXEC','O_NONBLOCK','listxattr','fchmod'))
            or os.geteuid() != 0 or os.getegid() != 10001):
        _fail('platform_unavailable')


def _directory_stamp(fd, private):
    s = os.fstat(fd); mode = stat.S_IMODE(s.st_mode)
    if (s.st_uid != 0 or not stat.S_ISDIR(s.st_mode) or mode & 0o7022
            or private and (s.st_gid != 10001 or mode not in {0o750, 0o550})
            or any(x in {'system.posix_acl_access','system.posix_acl_default'} for x in os.listxattr(fd))):
        _fail('unprotected')
    return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid)


def _directory(path):
    parts = _parts(path); owned = []
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
        fd = os.open('/', flags); owned.append(fd)
        stamps = [_directory_stamp(fd, False)]
        for index, part in enumerate(parts):
            fd = os.open(part, flags, dir_fd=fd); owned.append(fd)
            stamps.append(_directory_stamp(fd, index == len(parts)-1))
        return owned, tuple(stamps)
    except BaseException:
        _close(owned)
        raise


def _close(fds):
    failed = False
    for fd in reversed(fds):
        try: os.close(fd)
        except Exception: failed = True
    if failed: _fail('cleanup_failed')


def _recheck_directory(path, stamps):
    fds, current = _directory(path)
    try:
        if current != stamps: _fail('path_changed')
    finally:
        _close(fds)


def _file_stamp(fd):
    s = os.fstat(fd)
    if (s.st_uid != 0 or s.st_gid != 10001 or not stat.S_ISREG(s.st_mode)
            or stat.S_IMODE(s.st_mode) != 0o440 or s.st_nlink != 1
            or any(x in {'system.posix_acl_access','system.posix_acl_default'} for x in os.listxattr(fd))):
        _fail('unprotected')
    return s.st_dev, s.st_ino


def _write(fd, raw):
    offset = 0
    while offset < len(raw):
        count = os.write(fd, raw[offset:])
        if type(count) is not int or not 0 < count <= len(raw)-offset: _fail('write_failed')
        offset += count
    os.fsync(fd)


def _bearer_bytes(reference, token):
    value = token.reveal()
    if type(value) is not bytes or not 1 <= len(value) <= 8192 or re.fullmatch(rb'[A-Za-z0-9._~+/-]+=*',value) is None:
        _fail('invalid_bearer')
    ref = {'provider':reference.provider,'opaque_id':reference.opaque_id,'version':reference.version,
        'owner_principal_id':str(reference.owner_principal_id) if reference.owner_principal_id else None,
        'service_account_id':str(reference.service_account_id) if reference.service_account_id else None}
    return (json.dumps({'schema_version':1,'active':True,'reference':ref,
        'value_base64':base64.b64encode(value).decode('ascii')},sort_keys=True,separators=(',',':'))+'\n').encode()


def _install_bearer(root, reference, raw):
    fds, stamps = _directory(root); fd = None
    name = mounted_secret_filename(reference)
    try:
        exists = False
        try:
            fd = os.open(name, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,
                         0o440, dir_fd=fds[-1])
        except FileExistsError:
            exists = True
        if exists:
            # Resume only the identical intended reference/payload; never overwrite.
            if read_protected_linux_file(root+'/'+name,max_bytes=65536) != raw:
                _fail('immutable_conflict')
            fd = os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=fds[-1])
            _file_stamp(fd); os.fsync(fd)
        else:
            os.fchmod(fd,0o440); _file_stamp(fd); _write(fd,raw)
        _recheck_directory(root,stamps)
        path = os.stat(name,dir_fd=fds[-1],follow_symlinks=False)
        if (path.st_dev,path.st_ino) != _file_stamp(fd): _fail('path_changed')
        os.fsync(fds[-1])
        if read_protected_linux_file(root+'/'+name,max_bytes=65536) != raw: _fail('immutable_conflict')
    finally:
        _close(fds + ([fd] if fd is not None else []))


def _current(registry, clock, record):
    instant = clock()
    if inspect.iscoroutine(instant):
        instant.close()
        _fail('invalid_clock')
    if (type(instant) is not datetime or instant.utcoffset() != timedelta(0)
            or not record.issued_at <= instant < record.expires_at):
        _fail('access_expired')
    return registry.snapshot_document_current(now=instant)


def _initial_plan(profile, record, base=None):
    if type(profile) is not ConnectionProfile or profile.identity!=record.identity or profile.pending_initial is None:
        _fail('invalid_profile')
    p=profile.pending_initial;r=record.pending;candidate=p.candidate
    raw=encode_read_spec_document(candidate);digest=hashlib.sha256(raw).hexdigest()
    if (record.published_access_version!=0 or record.identity.account_id.version!=4
            or p.operation_id!=r.operation_id or p.expected_registry_generation!=r.expected_registry_generation
            or p.expected_registry_digest!=r.expected_registry_digest or digest!=r.publication_digest):
        _fail('candidate_conflict')
    added=_account_specs(candidate,record.identity);account=added[0].binding.account;ref=account.credential
    if (account.account_version!=1 or account.active is not False or ref.version!=r.reserved_access_version
            or ref.opaque_id!='google-'+record.identity.account_id.hex
            or ref.owner_principal_id is None or ref.service_account_id is not None): _fail('candidate_conflict')
    for s in added:
        b=s.binding;i=s.interpretation
        if (b.account!=account or b.active is not False or b.binding_version!=1 or b.source_id.version!=4
                or b.resource.sharing_scope is not SharingScope.HOUSEHOLD or b.resource.owner_principal_id is not None
                or b.endpoint_policy_id!='google-calendar-read-v1' or b.endpoint_policy_version!=1
                or s.transport!=TransportSpec('google-https-expanded-window-v1',('https://www.googleapis.com',))
                or i.parser_profile!='google-event-v1' or i.query_profile!='google-expanded-window-v1'):
            _fail('candidate_conflict')
    if base is not None:
        old={s.binding.source_id:s for s in base.specs};new={s.binding.source_id:s for s in candidate.specs}
        if (any(s.binding.account.account_id==record.identity.account_id or
                (s.binding.account.household_id==record.identity.household_id and s.binding.account.provider_kind is SourceProvider.GOOGLE
                 and s.binding.account.provider_account_key==record.identity.provider_subject) for s in base.specs)
                or any(new.get(sid)!=spec for sid,spec in old.items())
                or set(new)-set(old)!={s.binding.source_id for s in added}
                or any(s.binding.source_id in old for s in added)):
            _fail('candidate_conflict')
    return AccessPublicationPlan(ref,raw,digest)


def write_connection_profile(lease: LockedGoogleTokenFile, profile: ConnectionProfile, *, fixed_path: str,
                              expected_raw_sha256: str|None, expected_identity: GoogleTokenIdentity,
                              enabled: bool=False) -> str:
    """Same operator lease; absent-only creation or exact current digest update."""
    error=None;replacing=False
    try:
        if enabled is not True or type(enabled) is not bool: _fail('disabled')
        _platform();_parts(fixed_path)
        if type(lease) is not LockedGoogleTokenFile or type(profile) is not ConnectionProfile or profile.identity!=expected_identity:
            _fail('invalid_profile')
        if expected_raw_sha256 is not None and (type(expected_raw_sha256) is not str or re.fullmatch('[0-9a-f]{64}',expected_raw_sha256) is None):
            _fail('invalid_profile')
        record=lease.load()
        if record is None:
            if expected_raw_sha256 is not None or profile.pending_initial is None: _fail('orphan_profile')
        elif record.identity!=expected_identity: _fail('identity_mismatch')
        elif profile.pending_initial is None:
            if record.phase is not TokenPhase.READY: _fail('record_conflict')
        elif record.phase is not TokenPhase.PUBLISH_PENDING: _fail('record_conflict')
        else:_initial_plan(profile,record)
        raw=encode_connection_profile(profile)
        parent=str(PurePosixPath(fixed_path).parent);name=PurePosixPath(fixed_path).name
        fds,stamps=_directory(parent);fd=None;created=False;temporary='.google-connection-'+os.urandom(16).hex()
        try:
            def check():
                exists=True
                try:os.stat(name,dir_fd=fds[-1],follow_symlinks=False)
                except FileNotFoundError:exists=False
                if expected_raw_sha256 is None:
                    if exists:_fail('profile_conflict')
                else:
                    if not exists:_fail('profile_conflict')
                    current=read_protected_linux_file(fixed_path,max_bytes=1_048_576)
                    if hashlib.sha256(current).hexdigest()!=expected_raw_sha256:_fail('profile_conflict')
                    old=decode_connection_profile(current,expected_household_id=expected_identity.household_id,
                        expected_client_id=expected_identity.client_id,expected_scopes=expected_identity.approved_scopes)
                    if old.identity!=expected_identity:_fail('identity_mismatch')
            check()
            fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o440,dir_fd=fds[-1]);created=True
            os.fchmod(fd,0o440);_file_stamp(fd);_write(fd,raw)
            closing=fd;fd=None;os.close(closing)
            _recheck_directory(parent,stamps);check();replacing=True
            os.replace(temporary,name,src_dir_fd=fds[-1],dst_dir_fd=fds[-1]);os.fsync(fds[-1])
            if read_protected_linux_file(fixed_path,max_bytes=1_048_576)!=raw:_fail('profile_conflict')
        finally:
            try:
                if created:
                    try:os.unlink(temporary,dir_fd=fds[-1])
                    except FileNotFoundError:pass
            finally:_close(fds+([fd] if fd is not None else []))
        return hashlib.sha256(raw).hexdigest()
    except TokenFileError:
        raise
    except Exception:
        error='profile_write_uncertain' if replacing else 'profile_write_failed'
    _fail(error)


def publish_pending(lease: LockedGoogleTokenFile, *, registry_path: str, mounted_secret_root: str,
                    expected_identity: GoogleTokenIdentity, clock: Callable[[],datetime],
                    enabled: bool = False, connection_profile_path: str|None=None) -> PublishedAccess:
    """Use an ALREADY active token lease, no new source/settings/policy or provider."""
    error = None; replacing = False
    try:
        if enabled is not True or type(enabled) is not bool: _fail('disabled')
        _platform(); _parts(registry_path); _parts(mounted_secret_root)
        if type(lease) is not LockedGoogleTokenFile or not callable(clock) or inspect.iscoroutinefunction(clock): _fail()
        record = lease.load()
        if (type(record) is not GoogleTokenRecord or record.identity != expected_identity
                or record.phase is not TokenPhase.PUBLISH_PENDING
                or record.record_version >= MAX_VERSION): _fail('record_conflict')
        replace(record)
        registry = ProtectedReadSpecRegistry(registry_path)
        current = _current(registry,clock,record); pending = record.pending
        if record.published_access_version==0:
            if connection_profile_path is None:_fail('invalid_profile')
            profile=read_connection_profile(connection_profile_path,expected_household_id=expected_identity.household_id,
                expected_client_id=expected_identity.client_id,expected_scopes=expected_identity.approved_scopes,enabled=True)
            if (current.document.generation==pending.expected_registry_generation
                    and current.raw_sha256==pending.expected_registry_digest):
                plan=_initial_plan(profile,record,current.document);already=False
            elif (current.document.generation==pending.expected_registry_generation+1
                    and current.raw_sha256==pending.publication_digest):
                # Base bytes are gone: authenticate the ORIGINAL candidate, not
                # a new independent proof of historical unchanged entries.
                plan=_initial_plan(profile,record);already=True
            else:_fail('registry_conflict')
        elif current.document.generation == pending.expected_registry_generation and current.raw_sha256 == pending.expected_registry_digest:
            plan = prepare_refresh_publication(current,identity=expected_identity,
                published_access_version=record.published_access_version,
                reserved_access_version=pending.reserved_access_version)
            if plan.registry_sha256 != pending.publication_digest: _fail('candidate_conflict')
            already = False
        elif (current.document.generation == pending.expected_registry_generation+1
                and current.raw_sha256 == pending.publication_digest):
            specs = _account_specs(current.document,expected_identity)
            reference = specs[0].binding.account.credential
            if any(s.binding.account != specs[0].binding.account for s in specs) or reference.version != pending.reserved_access_version:
                _fail('candidate_conflict')
            plan = AccessPublicationPlan(reference,encode_read_spec_document(current.document),current.raw_sha256)
            if hashlib.sha256(plan.registry_bytes).hexdigest() != plan.registry_sha256: _fail('candidate_conflict')
            already = True
        else: _fail('registry_conflict')
        _install_bearer(mounted_secret_root,plan.reference,_bearer_bytes(plan.reference,record.access_token))
        checked = _current(registry,clock,record)
        if checked.raw_sha256 != current.raw_sha256 or checked.document.generation != current.document.generation:
            _fail('registry_conflict')
        if not already:
            parent = str(PurePosixPath(registry_path).parent); name = PurePosixPath(registry_path).name
            fds, stamps = _directory(parent); fd = None; created = False
            temporary = '.google-source-'+os.urandom(16).hex()
            try:
                fd = os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o440,dir_fd=fds[-1])
                created = True
                os.fchmod(fd,0o440); _file_stamp(fd); _write(fd,plan.registry_bytes)
                closing = fd; fd = None; os.close(closing)
                _recheck_directory(parent,stamps)
                checked = _current(registry,clock,record)
                if checked.raw_sha256 != current.raw_sha256: _fail('registry_conflict')
                replacing = True
                os.replace(temporary,name,src_dir_fd=fds[-1],dst_dir_fd=fds[-1])
                os.fsync(fds[-1])
            finally:
                try:
                    if created:
                        try: os.unlink(temporary,dir_fd=fds[-1])
                        except FileNotFoundError: pass
                finally:
                    _close(fds + ([fd] if fd is not None else []))
        verified = _current(registry,clock,record)
        if (verified.raw_sha256 != plan.registry_sha256
                or verified.document.generation != pending.expected_registry_generation+1): _fail('registry_conflict')
        ready = replace(record,record_version=record.record_version+1,phase=TokenPhase.READY,
                        pending=None,published_access_version=pending.reserved_access_version)
        lease.replace(expected_record_version=record.record_version,next_record=ready)
        _current(registry,clock,record)
        return PublishedAccess(pending.reserved_access_version,verified.document.generation)
    except AccessPublicationError as caught:
        allowed = {'invalid_input','account_missing','identity_mismatch','version_conflict','invalid_path',
            'platform_unavailable','unprotected','path_changed','write_failed','invalid_bearer','immutable_conflict',
            'cleanup_failed','access_expired','invalid_clock','disabled','record_conflict','candidate_conflict','registry_conflict','invalid_profile'}
        error = str(caught) if str(caught) in {'google_setup.'+code for code in allowed} else 'google_setup.unavailable'
    except (TokenFileError,SourceRegistryError):
        raise
    except Exception:
        error = 'google_setup.publication_uncertain' if replacing else 'google_setup.unavailable'
    raise AccessPublicationError(error)


class ExpiredPendingOutcome(str, Enum):
    EFFECT_RECONCILED = 'expired_effect_reconciled_new_attempt_required'
    RESERVATION_BURNED = 'expired_unpublished_reservation_burned_new_attempt_required'


class InitialProfileOutcome(str, Enum):
    RECONCILED = 'initial_profile_reconciled_publication_still_required'


def _recovery_now(clock):
    if not callable(clock) or inspect.iscoroutinefunction(clock) or inspect.isasyncgenfunction(clock):_fail('recovery_attention')
    now=clock()
    if inspect.iscoroutine(now):now.close();_fail('recovery_attention')
    if type(now) is not datetime or now.utcoffset()!=timedelta(0):_fail('recovery_attention')
    return now


def _recovery_record(lease,identity,enabled):
    if type(enabled) is not bool or enabled is not True:_fail('disabled')
    _platform()
    if type(lease) is not LockedGoogleTokenFile or type(identity) is not GoogleTokenIdentity:_fail('recovery_attention')
    record=lease.load()
    if (type(record) is not GoogleTokenRecord or record.identity!=identity or record.record_version>=MAX_VERSION):_fail('recovery_attention')
    replace(record)
    return record


def _recovery_profile(path,identity):
    if path is None:_fail('recovery_attention')
    return read_connection_profile(path,expected_household_id=identity.household_id,expected_client_id=identity.client_id,
        expected_scopes=identity.approved_scopes,enabled=True)


def _observe_existing_bearer(root,reference,record,required):
    fds,stamps=_directory(root);fd=None
    try:
        name=mounted_secret_filename(reference)
        try:os.stat(name,dir_fd=fds[-1],follow_symlinks=False)
        except FileNotFoundError:
            if required:_fail('recovery_attention')
            return
        fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=fds[-1])
        stamp=_file_stamp(fd)
        if read_protected_linux_file(root+'/'+name,max_bytes=65536)!=_bearer_bytes(reference,record.access_token):_fail('recovery_attention')
        path=os.stat(name,dir_fd=fds[-1],follow_symlinks=False)
        if (path.st_dev,path.st_ino)!=stamp or _file_stamp(fd)!=stamp:_fail('recovery_attention')
        _recheck_directory(root,stamps)
    finally:_close(fds+([fd] if fd is not None else []))


def reconcile_expired_pending(lease: LockedGoogleTokenFile, *, registry_path: str, mounted_secret_root: str,
                              expected_identity: GoogleTokenIdentity, clock: Callable[[],datetime],
                              connection_profile_path: str|None=None, enabled: bool=False) -> ExpiredPendingOutcome:
    """ACK only an already-observed expired effect, never authorize credential use."""
    record=_recovery_record(lease,expected_identity,enabled)
    if (record.phase is not TokenPhase.PUBLISH_PENDING or record.pending is None or record.access_token is None
            or _recovery_now(clock)<record.expires_at):_fail('recovery_attention')
    _parts(registry_path);_parts(mounted_secret_root)
    registry=ProtectedReadSpecRegistry(registry_path);pending=record.pending
    current=registry.snapshot_document_current(now=_recovery_now(clock))
    base=current.raw_sha256==pending.expected_registry_digest and current.document.generation==pending.expected_registry_generation
    candidate=current.raw_sha256==pending.publication_digest and current.document.generation==pending.expected_registry_generation+1
    if not base and not candidate:_fail('recovery_attention')
    if record.published_access_version==0:
        profile=_recovery_profile(connection_profile_path,expected_identity)
        plan=_initial_plan(profile,record,current.document if base else None)
        if candidate and (plan.registry_sha256!=current.raw_sha256 or plan.registry_bytes!=encode_read_spec_document(current.document)):_fail('recovery_attention')
        reference=plan.reference
    else:
        specs=_account_specs(current.document,expected_identity);account=specs[0].binding.account
        if any(s.binding.account!=account for s in specs):_fail('recovery_attention')
        expected_version=pending.reserved_access_version if candidate else record.published_access_version
        if account.credential.version!=expected_version:_fail('recovery_attention')
        reference=replace(account.credential,version=pending.reserved_access_version)
        if candidate and hashlib.sha256(encode_read_spec_document(current.document)).hexdigest()!=pending.publication_digest:_fail('recovery_attention')
        if base and prepare_refresh_publication(current,identity=expected_identity,published_access_version=record.published_access_version,
                reserved_access_version=pending.reserved_access_version).registry_sha256!=pending.publication_digest:_fail('recovery_attention')
    _observe_existing_bearer(mounted_secret_root,reference,record,candidate)
    def unchanged():
        fresh=_recovery_record(lease,expected_identity,enabled)
        if (not _activation_same_record(fresh,record) or _recovery_now(clock)<record.expires_at
                or registry.snapshot_document_current(now=_recovery_now(clock))!=current):_fail('recovery_attention')
        _observe_existing_bearer(mounted_secret_root,reference,record,candidate)
        if _recovery_now(clock)<record.expires_at:_fail('recovery_attention')
    unchanged()
    if candidate:
        next_record=replace(record,record_version=record.record_version+1,phase=TokenPhase.READY,
            pending=None,published_access_version=pending.reserved_access_version)
        outcome=ExpiredPendingOutcome.EFFECT_RECONCILED
    else:
        next_record=replace(record,record_version=record.record_version+1,phase=TokenPhase.BLOCKED,failure_kind=TokenFailure.AMBIGUOUS)
        outcome=ExpiredPendingOutcome.RESERVATION_BURNED
    lease.replace(expected_record_version=record.record_version,next_record=next_record)
    observed=lease.load()
    if not _activation_same_record(observed,next_record) or registry.snapshot_document_current(now=_recovery_now(clock))!=current:_fail('recovery_attention')
    _observe_existing_bearer(mounted_secret_root,reference,record,candidate)
    if _recovery_now(clock)<record.expires_at:_fail('recovery_attention')
    return outcome


def _reconsent_initial_plan(snapshot,identity,template,reserved):
    if type(template) is not ConnectionProfile or template.identity!=identity or template.pending_initial is None:_fail('recovery_attention')
    sources=_account_specs(template.pending_initial.candidate,identity);old=sources[0].binding.account
    if (old.credential.version>=reserved or any(s.binding.account!=old for s in sources)
            or any(s.binding.account.account_id==identity.account_id or
                (s.binding.account.household_id==identity.household_id and s.binding.account.provider_kind is SourceProvider.GOOGLE
                 and s.binding.account.provider_account_key==identity.provider_subject) for s in snapshot.document.specs)):_fail('recovery_attention')
    known={s.binding.source_id for s in snapshot.document.specs}
    if any(s.binding.source_id in known for s in sources):_fail('recovery_attention')
    ref=replace(old.credential,version=reserved);account=replace(old,credential=ref)
    updated=tuple(replace(s,binding=replace(s.binding,account=account)) for s in sources)
    raw=encode_read_spec_document(ReadSpecDocument(snapshot.document.generation+1,snapshot.document.specs+updated))
    return AccessPublicationPlan(ref,raw,hashlib.sha256(raw).hexdigest())


def prepare_reconsent_publication(lease: LockedGoogleTokenFile, expected_snapshot: ReadSpecDocumentSnapshot, *,
                                  registry_path: str, expected_identity: GoogleTokenIdentity,
                                  clock: Callable[[],datetime], connection_profile_path: str|None=None,
                                  enabled: bool=False) -> AccessPublicationPlan:
    """Before reservation: metadata only, no new grant, ID, token or provider call."""
    record=_recovery_record(lease,expected_identity,enabled)
    if (record.phase is not TokenPhase.READY and not (record.phase is TokenPhase.BLOCKED and record.failure_kind is TokenFailure.AMBIGUOUS)
            or record.access_version_highwater>=MAX_VERSION or record.record_version>MAX_VERSION-3):_fail('recovery_attention')
    registry=ProtectedReadSpecRegistry(registry_path);current=registry.snapshot_document_current(now=_recovery_now(clock))
    if type(expected_snapshot) is not ReadSpecDocumentSnapshot or current!=expected_snapshot:_fail('recovery_attention')
    reserved=record.access_version_highwater+1
    if record.published_access_version:
        plan=prepare_refresh_publication(current,identity=expected_identity,published_access_version=record.published_access_version,
            reserved_access_version=reserved)
    else:
        if record.phase is not TokenPhase.BLOCKED or record.pending is None or record.pending.publication_digest is None:_fail('recovery_attention')
        profile=_recovery_profile(connection_profile_path,expected_identity)
        _initial_plan(profile,record)  # OLD template bound to OLD actual AEAD pending BEFORE reservation
        plan=_reconsent_initial_plan(current,expected_identity,profile,reserved)
    fresh=_recovery_record(lease,expected_identity,enabled)
    if not _activation_same_record(fresh,record) or registry.snapshot_document_current(now=_recovery_now(clock))!=current:_fail('recovery_attention')
    return plan


def reconcile_initial_connection_profile(lease: LockedGoogleTokenFile, *, registry_path: str,
                                         connection_profile_path: str, expected_identity: GoogleTokenIdentity,
                                         clock: Callable[[],datetime], enabled: bool=False) -> InitialProfileOutcome:
    """Recover only metadata AFTER an actual new digest-bearing PUBLISH_PENDING."""
    record=_recovery_record(lease,expected_identity,enabled)
    if (record.phase is not TokenPhase.PUBLISH_PENDING or record.published_access_version!=0
            or record.pending is None or record.pending.publication_digest is None):_fail('recovery_attention')
    raw=read_protected_linux_file(connection_profile_path,max_bytes=1_048_576)
    old=decode_connection_profile(raw,expected_household_id=expected_identity.household_id,
        expected_client_id=expected_identity.client_id,expected_scopes=expected_identity.approved_scopes)
    registry=ProtectedReadSpecRegistry(registry_path);current=registry.snapshot_document_current(now=_recovery_now(clock));pending=record.pending
    if current.raw_sha256==pending.expected_registry_digest and current.document.generation==pending.expected_registry_generation:
        if old.pending_initial is not None and old.pending_initial.operation_id==pending.operation_id:
            plan=_initial_plan(old,record,current.document)
        else:plan=_reconsent_initial_plan(current,expected_identity,old,pending.reserved_access_version)
        candidate=decode_read_spec_document(plan.registry_bytes)
    elif current.raw_sha256==pending.publication_digest and current.document.generation==pending.expected_registry_generation+1:
        candidate=current.document
    else:_fail('recovery_attention')
    intended=ConnectionProfile(expected_identity,InitialConnectionCandidate(pending.operation_id,pending.expected_registry_generation,
        pending.expected_registry_digest,candidate))
    plan=_initial_plan(intended,record,current.document if current.raw_sha256==pending.expected_registry_digest else None)
    if plan.registry_sha256!=pending.publication_digest:_fail('recovery_attention')
    fresh=_recovery_record(lease,expected_identity,enabled)
    if not _activation_same_record(fresh,record) or registry.snapshot_document_current(now=_recovery_now(clock))!=current:_fail('recovery_attention')
    if encode_connection_profile(intended)!=raw:
        write_connection_profile(lease,intended,fixed_path=connection_profile_path,expected_raw_sha256=hashlib.sha256(raw).hexdigest(),
            expected_identity=expected_identity,enabled=enabled)
    if registry.snapshot_document_current(now=_recovery_now(clock))!=current or not _activation_same_record(lease.load(),record):_fail('recovery_attention')
    return InitialProfileOutcome.RECONCILED


@dataclass(frozen=True, slots=True, repr=False)
class PreparedCalendarActivation:
    """Bounded reviewed metadata, not a maintenance permit or policy grant."""
    identity: GoogleTokenIdentity
    source_ids: tuple[UUID,...]
    published_access_version: int
    base: ReadSpecDocumentSnapshot
    registry_bytes: bytes
    registry_sha256: str


def prepare_calendar_activation(snapshot: ReadSpecDocumentSnapshot, *, identity: GoogleTokenIdentity,
                                source_ids: tuple[UUID,...],
                                published_access_version: int) -> PreparedCalendarActivation:
    """Whole inactive account only; no partial/mixed changes or token rotation."""
    if (type(snapshot) is not ReadSpecDocumentSnapshot or type(snapshot.document) is not ReadSpecDocument
            or type(snapshot.raw_sha256) is not str or re.fullmatch('[0-9a-f]{64}',snapshot.raw_sha256) is None
            or type(identity) is not GoogleTokenIdentity or identity.account_id.version!=4
            or type(source_ids) is not tuple or not 1<=len(source_ids)<=64
            or any(type(sid) is not UUID or sid.version!=4 for sid in source_ids)
            or source_ids!=tuple(sorted(set(source_ids),key=str))
            or type(published_access_version) is not int or not 1<=published_access_version<=MAX_VERSION
            or snapshot.document.generation>=MAX_VERSION): _fail('invalid_activation')
    # The existing full codec is the sole document/type/fingerprint validation.
    decode_read_spec_document(encode_read_spec_document(snapshot.document))
    specs=_account_specs(snapshot.document,identity);account=specs[0].binding.account;ref=account.credential
    if (tuple(sorted((s.binding.source_id for s in specs),key=str))!=source_ids
            or account.active is not False or account.account_version>=MAX_VERSION
            or ref.version!=published_access_version or ref.opaque_id!='google-'+identity.account_id.hex
            or ref.owner_principal_id is None or ref.service_account_id is not None): _fail('invalid_activation')
    for s in specs:
        b=s.binding;i=s.interpretation
        if (b.account!=account or b.active is not False or b.binding_version>=MAX_VERSION
                or b.resource.sharing_scope is not SharingScope.HOUSEHOLD or b.resource.owner_principal_id is not None
                or b.endpoint_policy_id!='google-calendar-read-v1' or b.endpoint_policy_version!=1
                or s.transport!=TransportSpec('google-https-expanded-window-v1',('https://www.googleapis.com',))
                or i.parser_profile!='google-event-v1' or i.query_profile!='google-expanded-window-v1'):
            _fail('invalid_activation')
    active_account=replace(account,account_version=account.account_version+1,active=True)
    updated=tuple(replace(s,binding=replace(s.binding,account=active_account,binding_version=s.binding.binding_version+1,active=True))
                  if s in specs else s for s in snapshot.document.specs)
    raw=encode_read_spec_document(ReadSpecDocument(snapshot.document.generation+1,updated))
    return PreparedCalendarActivation(identity,source_ids,published_access_version,snapshot,raw,hashlib.sha256(raw).hexdigest())


def _activation_observation(lease,registry,plan,expected_identity,clock,mounted_secret_root):
    record=lease.load()
    if (type(record) is not GoogleTokenRecord or record.identity!=expected_identity
            or record.identity!=plan.identity or record.phase is not TokenPhase.READY or record.pending is not None
            or record.published_access_version!=plan.published_access_version or record.access_token is None):
        _fail('record_conflict')
    replace(record)
    current=_current(registry,clock,record)
    if not ((current.raw_sha256==plan.base.raw_sha256 and current.document==plan.base.document)
            or (current.raw_sha256==plan.registry_sha256
                and current.document==decode_read_spec_document(plan.registry_bytes))):
        _fail('registry_conflict')
    specs=_account_specs(current.document,expected_identity)
    reference=specs[0].binding.account.credential
    planned_reference=_account_specs(plan.base.document,expected_identity)[0].binding.account.credential
    if (reference!=planned_reference or reference.version!=record.published_access_version
            or any(s.binding.account!=specs[0].binding.account for s in specs)):
        _fail('identity_mismatch')
    # Observe ONLY the already immutable exact reference; never install/rewrite it.
    expected=_bearer_bytes(reference,record.access_token)
    if read_protected_linux_file(mounted_secret_root+'/'+mounted_secret_filename(reference),max_bytes=65536)!=expected:
        _fail('immutable_conflict')
    # Re-read UTC/context after bearer IO without creating a reusable permit.
    checked=_current(registry,clock,record)
    if checked!=current: _fail('registry_conflict')
    _activation_check_time(clock,record)
    return record,current


def _activation_check_time(clock,record):
    instant=clock()
    if inspect.iscoroutine(instant):instant.close();_fail('invalid_clock')
    if (type(instant) is not datetime or instant.utcoffset()!=timedelta(0)
            or not record.issued_at<=instant<record.expires_at): _fail('access_expired')


def _activation_same_record(a,b):
    # Public redacted containers intentionally use object identity for equality.
    # Compare their actual authenticated bytes only inside this private function.
    return (a.record_version,a.identity,a.phase,a.pending,a.failure_kind,a.access_version_highwater,
            a.published_access_version,a.issued_at,a.expires_at,a.refresh_token.reveal(),a.access_token.reveal()) == (
            b.record_version,b.identity,b.phase,b.pending,b.failure_kind,b.access_version_highwater,
            b.published_access_version,b.issued_at,b.expires_at,b.refresh_token.reveal(),b.access_token.reveal())


def publish_calendar_activation(lease: LockedGoogleTokenFile, plan: PreparedCalendarActivation, *,
                                registry_path: str, mounted_secret_root: str,
                                expected_identity: GoogleTokenIdentity, clock: Callable[[],datetime],
                                enabled: bool=False) -> PublishedAccess:
    """Caller owns the actual stopped-family lifecycle and matching policy plan.

    No token/reference change, policy write, authority decision or fake
    maintenance flag. Retain the same bounded static plan for exact replay.
    """
    error=None;replacing=False
    try:
        if enabled is not True or type(enabled) is not bool: _fail('disabled')
        _platform();_parts(registry_path);_parts(mounted_secret_root)
        if (type(lease) is not LockedGoogleTokenFile or type(plan) is not PreparedCalendarActivation
                or type(expected_identity) is not GoogleTokenIdentity
                or not callable(clock) or inspect.iscoroutinefunction(clock) or inspect.isasyncgenfunction(clock)): _fail('invalid_activation')
        validated=prepare_calendar_activation(plan.base,identity=plan.identity,source_ids=plan.source_ids,
            published_access_version=plan.published_access_version)
        if validated!=plan or expected_identity!=plan.identity: _fail('invalid_activation')
        registry=ProtectedReadSpecRegistry(registry_path)
        record,current=_activation_observation(lease,registry,plan,expected_identity,clock,mounted_secret_root)
        base=plan.base
        if current.raw_sha256==base.raw_sha256 and current.document==base.document:
            already=False
        elif (current.raw_sha256==plan.registry_sha256
                and current.document==decode_read_spec_document(plan.registry_bytes)):
            already=True
        else: _fail('registry_conflict')
        if not already:
            parent=str(PurePosixPath(registry_path).parent);name=PurePosixPath(registry_path).name
            fds,stamps=_directory(parent);fd=None;created=False
            temporary='.google-activation-'+os.urandom(16).hex()
            try:
                fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o440,dir_fd=fds[-1])
                created=True
                os.fchmod(fd,0o440);_file_stamp(fd);_write(fd,plan.registry_bytes)
                closing=fd;fd=None;os.close(closing)
                _recheck_directory(parent,stamps)
                fresh,checked=_activation_observation(lease,registry,plan,expected_identity,clock,mounted_secret_root)
                if not _activation_same_record(fresh,record) or checked!=current: _fail('registry_conflict')
                replacing=True
                os.replace(temporary,name,src_dir_fd=fds[-1],dst_dir_fd=fds[-1])
                os.fsync(fds[-1])
            finally:
                try:
                    if created:
                        try:os.unlink(temporary,dir_fd=fds[-1])
                        except FileNotFoundError:pass
                finally:_close(fds+([fd] if fd is not None else []))
        fresh,verified=_activation_observation(lease,registry,plan,expected_identity,clock,mounted_secret_root)
        if not _activation_same_record(fresh,record) or verified.raw_sha256!=plan.registry_sha256 or verified.document.generation!=base.document.generation+1:
            _fail('registry_conflict')
        _activation_check_time(clock,record)
        return PublishedAccess(record.published_access_version,verified.document.generation)
    except (TokenFileError,SourceRegistryError):raise
    except Exception: error='google_setup.activation_uncertain' if replacing else 'google_setup.activation_rejected'
    raise AccessPublicationError(error)

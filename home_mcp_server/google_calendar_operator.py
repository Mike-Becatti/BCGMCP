"""Fixed-path, private Linux operator program. Never a family RPC or credential UI."""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
import json
import inspect
import hashlib
import hmac
import logging
import math
import os
import re
import sys
import time
import stat
import tempfile
import unicodedata
from pathlib import Path, PurePosixPath
from uuid import UUID, uuid4

from . import google_calendar_setup as publication
from .integrations.calendar.google_oauth_contracts import OAuthClientProfile, OAuthFlow, GoogleReadScope
from .integrations.calendar.google_setup_callback import LocalGoogleSetupCallback, CallbackMode, LOCAL_CODES
from .integrations.calendar.models import CalendarError
from .integrations.calendar.google_setup_flow import GoogleSetupFlow
from .integrations.calendar.google_setup_http import FixedGoogleSetupHttp
from .security.contracts import SecretValue
from .security.google_token_file import (GoogleTokenFile, GoogleTokenIdentity, GoogleTokenRecord,
    PendingAccessPublication, TokenPhase, TokenFailure)
from .security.models import SharingScope
from .security.protected_files import read_protected_linux_file
from .source_read_registry import ProtectedReadSpecRegistry, decode_read_spec_document

CONFIG = '/operator-private/operator.json'
CLIENT = '/operator-private/desktop-client.json'
CONNECTION = '/operator-private/connection.json'
TOKENS = '/operator-private/tokens'
KEY = '/operator-key/token-key'
REGISTRY = '/source-read/specs.json'
ACCESS = '/source-read/access'
POLICY_INPUT = '/operator-input/security-config.json'
MANAGED_INPUT = '/operator-input/calendar-managed.json'
REVIEW = '/operator-private/sharing-review.json'
EXCHANGE = '/operator-exchange'
EXPORT_POLICY = 'candidate-policy.json'
EXPORT_MANAGED = 'candidate-managed.json'
REDIRECT = 'http://127.0.0.1:8765/oauth/callback'
SCOPES = tuple(sorted(s.value for s in GoogleReadScope))
METADATA_CAP = 1_048_576


class GoogleOperatorError(ValueError):
    """Fixed local status only; no credential, response, path or account detail."""


def _fail():
    raise GoogleOperatorError('google_operator.operator_attention')


def _json(raw):
    if type(raw) is not bytes or not 0 < len(raw) <= 32768: _fail()
    def pairs(items):
        obj = {}
        for k, v in items:
            if k in obj: _fail()
            obj[k] = v
        return obj
    def reject(_): _fail()
    try:
        obj = json.loads(raw.decode('utf8'), object_pairs_hook=pairs, parse_float=reject, parse_constant=reject)
        if type(obj) is not dict: _fail()
        return obj
    except Exception:
        pass
    _fail()


def _uuid(value):
    if type(value) is not str: _fail()
    try: result = UUID(value)
    except ValueError: result = None
    if result is None or not result.int or str(result) != value: _fail()
    return result


@dataclass(frozen=True, slots=True, repr=False)
class OperatorConfiguration:
    household_id: UUID
    custodian_principal_id: UUID
    week_start: int


def decode_operator_configuration(raw: bytes) -> OperatorConfiguration:
    obj = _json(raw)
    if (set(obj) != {'schema_version','household_id','custodian_principal_id','week_start'}
            or type(obj['schema_version']) is not int or obj['schema_version'] != 1
            or type(obj['week_start']) is not int or not 1 <= obj['week_start'] <= 7): _fail()
    return OperatorConfiguration(_uuid(obj['household_id']), _uuid(obj['custodian_principal_id']), obj['week_start'])


def _desktop_client(raw: bytes) -> tuple[OAuthClientProfile, SecretValue]:
    """Protected input decoder, not a credential-provisioning or permission API."""
    obj = _json(raw)
    if set(obj) != {'installed'} or type(obj['installed']) is not dict: _fail()
    v = obj['installed']
    required = {'client_id','client_secret','auth_uri','token_uri'}
    if (not required <= set(v) or set(v)-required-{'project_id','auth_provider_x509_cert_url','redirect_uris'}
            or type(v['client_id']) is not str or re.fullmatch(r'[A-Za-z0-9._-]{1,480}\.apps\.googleusercontent\.com',v['client_id']) is None
            or v['auth_uri'] not in {'https://accounts.google.com/o/oauth2/auth','https://accounts.google.com/o/oauth2/v2/auth'}
            or v['token_uri'] != 'https://oauth2.googleapis.com/token'
            or v.get('auth_provider_x509_cert_url','https://www.googleapis.com/oauth2/v1/certs') != 'https://www.googleapis.com/oauth2/v1/certs'
            or type(v['client_secret']) is not str or not 1 <= len(v['client_secret']) <= 8192
            or any(not 33 <= ord(c) <= 126 for c in v['client_secret'])): _fail()
    if 'project_id' in v and (type(v['project_id']) is not str or re.fullmatch('[a-zA-Z0-9_-]{1,128}',v['project_id']) is None): _fail()
    if 'redirect_uris' in v and (type(v['redirect_uris']) is not list or not 1 <= len(v['redirect_uris']) <= 4
            or any(type(x) is not str or x not in {'http://localhost','http://127.0.0.1',REDIRECT} for x in v['redirect_uris'])): _fail()
    return (OAuthClientProfile(OAuthFlow.DESKTOP_LOOPBACK,v['client_id'],REDIRECT,tuple(GoogleReadScope)),
            SecretValue(v['client_secret'].encode('ascii')))


def decode_desktop_client(raw: bytes) -> tuple[OAuthClientProfile, SecretValue]:
    try: return _desktop_client(raw)
    except Exception: pass
    _fail()


@dataclass(frozen=True, slots=True)
class OperatorOutcome:
    state: str  # inactive publication is deliberately not read-ready
    access_version: int


def _metadata_object(raw):
    if type(raw) is not bytes or not 0<len(raw)<=METADATA_CAP:_fail()
    def pairs(items):
        obj={}
        for k,v in items:
            if k in obj:_fail()
            obj[k]=v
        return obj
    def bad(_):_fail()
    try:
        obj=json.loads(raw.decode('utf8'),object_pairs_hook=pairs,parse_float=bad,parse_constant=bad)
        stack=[(obj,0)];count=0
        while stack:
            value,depth=stack.pop();count+=1
            if depth>64 or count>100000:_fail()
            if type(value) is str and (unicodedata.normalize('NFC',value)!=value or any(unicodedata.category(c) in {'Cc','Cf','Cs'} for c in value)):_fail()
            if type(value) is dict:stack.extend((x,depth+1) for pair in value.items() for x in pair)
            elif type(value) is list:stack.extend((x,depth+1) for x in value)
        if type(obj) is not dict:_fail()
        return obj
    except Exception:pass
    _fail()


def _metadata_bytes(value):
    raw=(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False)+'\n').encode('utf8')
    _metadata_object(raw)
    return raw


def _optional_metadata(path):
    try:os.lstat(path)
    except FileNotFoundError:return None
    return read_protected_linux_file(path,max_bytes=METADATA_CAP)


def _write_metadata(path,raw,expected):
    # Fixed private destinations only. No generic file writer or key provisioning.
    if path not in {CONFIG,REVIEW} or type(raw) is not bytes or len(raw)>METADATA_CAP:_fail()
    parts=PurePosixPath(path).parts
    if len(parts)!=3 or parts[0]!='/' or str(PurePosixPath(path))!=path:_fail()
    owned=[];fd=None;created=False;temporary='.google-metadata-'+os.urandom(16).hex()
    try:
        flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
        root=os.open('/',flags);owned.append(root)
        parent=os.open(parts[1],flags,dir_fd=root);owned.append(parent)
        stamps=[]
        for i,d in enumerate(owned):
            s=os.fstat(d)
            if (s.st_uid!=0 or not stat.S_ISDIR(s.st_mode) or s.st_mode & 0o7022
                    or i==1 and (s.st_gid!=10001 or stat.S_IMODE(s.st_mode)!=0o750)
                    or any(a in {'system.posix_acl_access','system.posix_acl_default'} for a in os.listxattr(d))):_fail()
            stamps.append((s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid))
        if _optional_metadata(path)!=expected:_fail()
        if expected==raw:return
        fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o440,dir_fd=parent);created=True
        os.fchmod(fd,0o440);s=os.fstat(fd)
        if (s.st_uid,s.st_gid,stat.S_IMODE(s.st_mode),s.st_nlink)!=(0,10001,0o440,1):_fail()
        offset=0
        while offset<len(raw):
            n=os.write(fd,raw[offset:])
            if type(n) is not int or not 0<n<=len(raw)-offset:_fail()
            offset+=n
        os.fsync(fd);os.close(fd);fd=None
        s=os.stat(parts[1],dir_fd=root,follow_symlinks=False)
        if (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid)!=stamps[1] or _optional_metadata(path)!=expected:_fail()
        if expected is None:
            # Atomic absent-only installation; never replace a concurrent file.
            os.link(temporary,parts[2],src_dir_fd=parent,dst_dir_fd=parent,follow_symlinks=False)
            os.unlink(temporary,dir_fd=parent);created=False
        else:
            os.replace(temporary,parts[2],src_dir_fd=parent,dst_dir_fd=parent);created=False
        os.fsync(parent)
        if read_protected_linux_file(path,max_bytes=METADATA_CAP)!=raw:_fail()
    finally:
        if created:
            try:os.unlink(temporary,dir_fd=owned[-1])
            except FileNotFoundError:pass
        if fd is not None:os.close(fd)
        for d in reversed(owned):os.close(d)


def _policy_snapshot():
    from .security.factory_config import load_factory_config
    raw=_capture_input(POLICY_INPUT)
    _metadata_object(raw)
    with tempfile.TemporaryDirectory(prefix='google-operator-policy-') as folder:
        path=Path(folder)/'policy.json';path.write_bytes(raw)
        config=load_factory_config(path)
    from .security.models import MembershipRole
    members=tuple(m for m in config.members if m.active and m.role is not MembershipRole.SERVICE_ACCOUNT)
    if not 1<=len(members)<=64:_fail()
    return config,members,raw


def _capture_input(path):
    # Input may be a read-only Windows bind: NO Linux-owner/mode authority claim.
    # The actual launcher must establish its fixed real-policy provenance/ACL.
    if path not in {POLICY_INPUT,MANAGED_INPUT}:_fail()
    owned=[]
    try:
        flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC
        root=os.open('/',flags|os.O_DIRECTORY);owned.append(root)
        parent=os.open('operator-input',flags|os.O_DIRECTORY,dir_fd=root);owned.append(parent)
        name=PurePosixPath(path).name
        fd=os.open(name,flags|os.O_NONBLOCK,dir_fd=parent);owned.append(fd)
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or not 0<before.st_size<=METADATA_CAP:_fail()
        chunks=[];size=0
        while True:
            chunk=os.read(fd,min(65536,METADATA_CAP+1-size))
            if not chunk:break
            size+=len(chunk)
            if size>METADATA_CAP:_fail()
            chunks.append(chunk)
        after=os.fstat(fd);current=os.stat(name,dir_fd=parent,follow_symlinks=False)
        keys=('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_mode','st_nlink')
        if (tuple(getattr(before,k) for k in keys)!=tuple(getattr(after,k) for k in keys)
                or (current.st_dev,current.st_ino)!=(after.st_dev,after.st_ino) or size!=before.st_size):_fail()
        p=os.stat('operator-input',dir_fd=root,follow_symlinks=False);opened=os.fstat(parent)
        if (p.st_dev,p.st_ino)!=(opened.st_dev,opened.st_ino):_fail()
        return b''.join(chunks)
    finally:
        for fd in reversed(owned):os.close(fd)


def _optional_input(path):
    try:os.lstat(path)
    except FileNotFoundError:return None
    return _capture_input(path)


def _exchange_read(parent,name):
    if name not in {EXPORT_POLICY,EXPORT_MANAGED}:_fail()
    try:fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=parent)
    except FileNotFoundError:return None
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink!=1 or not 0<before.st_size<=METADATA_CAP:_fail()
        chunks=[];size=0
        while True:
            part=os.read(fd,min(65536,METADATA_CAP+1-size))
            if not part:break
            size+=len(part)
            if size>METADATA_CAP:_fail()
            chunks.append(part)
        after=os.fstat(fd);path=os.stat(name,dir_fd=parent,follow_symlinks=False)
        names=('st_dev','st_ino','st_size','st_nlink','st_mode','st_mtime_ns','st_ctime_ns')
        if (tuple(getattr(before,n) for n in names)!=tuple(getattr(after,n) for n in names)
                or (path.st_dev,path.st_ino)!=(after.st_dev,after.st_ino) or size!=before.st_size):_fail()
        return b''.join(chunks)
    finally:os.close(fd)


def _exchange_open(policy,managed):
    owned=[]
    try:
        flags=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
        root=os.open('/',flags);owned.append(root)
        if EXCHANGE!='/operator-exchange':_fail()
        parent=os.open('operator-exchange',flags,dir_fd=root);owned.append(parent)
        stamp=os.fstat(parent)
        if not stat.S_ISDIR(stamp.st_mode):_fail()
        expected=((EXPORT_POLICY,policy),(EXPORT_MANAGED,managed))
        for name,raw in expected:
            if type(raw) is not bytes or not 0<len(raw)<=METADATA_CAP:_fail()
            current=_exchange_read(parent,name)
            if current is not None and current!=raw:_fail()
        return owned,(stamp.st_dev,stamp.st_ino),expected
    except BaseException:
        for fd in reversed(owned):os.close(fd)
        raise


def _exchange_check(owned,stamp):
    current=os.stat('operator-exchange',dir_fd=owned[0],follow_symlinks=False)
    opened=os.fstat(owned[1])
    if ((current.st_dev,current.st_ino)!=stamp or (opened.st_dev,opened.st_ino)!=stamp
            or not stat.S_ISDIR(current.st_mode)):_fail()


def _exchange_write(owned,stamp,expected,check_current):
    # NTFS metadata is transport only; actual Windows ACL/mount trust is outer.
    # Fixed names are absent-only/exact replay. Partial files are NEVER repaired.
    parent=owned[1]
    for name,raw in expected:
        check_current();_exchange_check(owned,stamp)
        current=_exchange_read(parent,name)
        if current is not None:
            if current!=raw:_fail()
            continue
        fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,0o600,dir_fd=parent)
        try:
            s=os.fstat(fd)
            if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1:_fail()
            offset=0
            while offset<len(raw):
                n=os.write(fd,raw[offset:])
                if type(n) is not int or not 0<n<=len(raw)-offset:_fail()
                offset+=n
            os.fsync(fd)
            path=os.stat(name,dir_fd=parent,follow_symlinks=False);opened=os.fstat(fd)
            if (path.st_dev,path.st_ino)!=(opened.st_dev,opened.st_ino):_fail()
        finally:os.close(fd)
        os.fsync(parent);_exchange_check(owned,stamp)
        if _exchange_read(parent,name)!=raw:_fail()
    check_current();_exchange_check(owned,stamp)
    if any(_exchange_read(parent,name)!=raw for name,raw in expected):_fail()


class GoogleCalendarOperator:
    """Trusted local composition only. Constructor performs no protected reads.

    Docker callback mode depends on the reviewed launcher publishing HOST
    127.0.0.1:8765 only; a Python value cannot prove that external mapping.
    """
    def __init__(self, *, enabled=False, clock=time.monotonic,
                 now=lambda: datetime.now(timezone.utc)):
        if type(enabled) is not bool or not callable(clock) or not callable(now): _fail()
        self.enabled, self.clock, self.now = enabled, clock, now
        self.last_mono = None

    def _check(self):
        if (self.enabled is not True or sys.platform != 'linux' or not hasattr(os,'geteuid')
                or os.geteuid() != 0 or os.getegid() != 10001
                or logging.root.manager.disable < sys.maxsize): _fail()
        stamp = self.clock(); utc = self.now()
        if (type(stamp) not in {int,float} or not math.isfinite(stamp) or stamp < 0
                or self.last_mono is not None and stamp < self.last_mono
                or type(utc) is not datetime or utc.utcoffset() is None): _fail()
        self.last_mono = stamp
        return utc.astimezone(timezone.utc)

    def _load(self):
        self._check()  # before protected input or optional SDK acquisition
        config = decode_operator_configuration(read_protected_linux_file(CONFIG,max_bytes=32768))
        profile, secret = decode_desktop_client(read_protected_linux_file(CLIENT,max_bytes=32768))
        return config, profile, secret

    def _fresh_grant(self, grant):
        now = self._check()
        if not grant.issued_at <= now < grant.expires_at or self.last_mono >= grant.expires_monotonic: _fail()
        return now

    def _publish(self, lease, identity, grant=None):
        self._check()
        def publication_clock():
            return self._check() if grant is None else self._fresh_grant(grant)
        result = publication.publish_pending(lease,registry_path=REGISTRY,mounted_secret_root=ACCESS,
            expected_identity=identity,clock=publication_clock,enabled=True,connection_profile_path=CONNECTION)
        return OperatorOutcome('access_published_activation_not_verified',result.version)

    def refresh(self) -> OperatorOutcome:
        config, profile, secret = self._load()
        connection = publication.read_connection_profile(CONNECTION,expected_household_id=config.household_id,
            expected_client_id=profile.client_id,expected_scopes=SCOPES,enabled=True)
        identity = connection.identity
        store = GoogleTokenFile(TOKENS,KEY,identity,enabled=True)
        registry = ProtectedReadSpecRegistry(REGISTRY)
        with store.locked() as lease:
            record = lease.load()  # actual AEAD authentication, never metadata-only proof
            if record is None or record.identity != identity: _fail()
            if record.phase is TokenPhase.PUBLISH_PENDING:
                return self._resume_pending(lease,identity,record)  # NEVER another POST
            if record.phase is TokenPhase.REFRESHING:
                blocked = replace(record,record_version=record.record_version+1,phase=TokenPhase.BLOCKED,
                                  failure_kind=TokenFailure.AMBIGUOUS)
                lease.replace(expected_record_version=record.record_version,next_record=blocked)
                _fail()
            durable_blocked=(record.phase is TokenPhase.BLOCKED and record.failure_kind is TokenFailure.AMBIGUOUS
                and record.pending is not None and record.pending.publication_digest is not None)
            if record.phase not in {TokenPhase.READY,TokenPhase.RETRYABLE} and not durable_blocked:_fail()
            snapshot = registry.snapshot_document_current(now=self._check())
            if durable_blocked:
                old=record.pending
                if snapshot.document.generation!=old.expected_registry_generation or snapshot.raw_sha256!=old.expected_registry_digest:_fail()
                if record.published_access_version:
                    previous=publication.prepare_refresh_publication(snapshot,identity=identity,
                        published_access_version=record.published_access_version,reserved_access_version=old.reserved_access_version)
                    if previous.registry_sha256!=old.publication_digest:_fail()
            reserved = record.access_version_highwater+1
            if record.phase is TokenPhase.RETRYABLE:
                if record.published_access_version<1:_fail()
                plan=publication.prepare_refresh_publication(snapshot,identity=identity,
                    published_access_version=record.published_access_version,reserved_access_version=reserved)
            else:
                plan=publication.prepare_reconsent_publication(lease,snapshot,registry_path=REGISTRY,expected_identity=identity,
                    clock=self._check,connection_profile_path=CONNECTION,enabled=self.enabled)
            if plan.reference.version!=reserved:_fail()
            pending = PendingAccessPublication(uuid4(),reserved,snapshot.document.generation,snapshot.raw_sha256)
            refreshing = replace(record,record_version=record.record_version+1,phase=TokenPhase.REFRESHING,
                failure_kind=None,access_version_highwater=reserved,pending=pending)
            lease.replace(expected_record_version=record.record_version,next_record=refreshing)
            # Any exception/unknown rotation leaves REFRESHING for explicit attention.
            specs = tuple(s for s in snapshot.document.specs if s.binding.account.account_id == identity.account_id)
            flow = GoogleSetupFlow(profile,secret,account_id=identity.account_id,household_id=identity.household_id,
                account_version=specs[0].binding.account.account_version if specs else 1,expected_sub=identity.provider_subject,
                http=FixedGoogleSetupHttp(enabled=True),clock=self.clock,now=self.now)
            grant = flow.refresh_known_account(provider_subject=identity.provider_subject,
                approved_scopes=identity.approved_scopes,refresh_token=refreshing.refresh_token)
            if (grant.account.account_id!=identity.account_id or grant.account.household_id!=identity.household_id
                    or grant.account.provider_account_key!=identity.provider_subject or grant.client_id!=identity.client_id
                    or grant.approved_scopes!=identity.approved_scopes):_fail()
            self._fresh_grant(grant)
            updated = replace(refreshing,record_version=refreshing.record_version+1,
                phase=TokenPhase.PUBLISH_PENDING,refresh_token=grant.refresh_token,access_token=grant.access_token,
                issued_at=grant.issued_at,expires_at=grant.expires_at,
                pending=replace(pending,publication_digest=plan.registry_sha256))
            lease.replace(expected_record_version=refreshing.record_version,next_record=updated)
            self._fresh_grant(grant)
            if updated.published_access_version==0:
                publication.reconcile_initial_connection_profile(lease,registry_path=REGISTRY,connection_profile_path=CONNECTION,
                    expected_identity=identity,clock=self._check,enabled=self.enabled)
            return self._publish(lease,identity,grant)

    def _resume_pending(self,lease,identity,record):
        if record.published_access_version==0:
            publication.reconcile_initial_connection_profile(lease,registry_path=REGISTRY,connection_profile_path=CONNECTION,
                expected_identity=identity,clock=self._check,enabled=self.enabled)
        if self._check()>=record.expires_at:
            result=publication.reconcile_expired_pending(lease,registry_path=REGISTRY,mounted_secret_root=ACCESS,
                expected_identity=identity,clock=self._check,connection_profile_path=CONNECTION,enabled=self.enabled)
            return OperatorOutcome(result.value,lease.load().published_access_version)
        return self._publish(lease,identity)

    def reconnect(self, *, present_consent) -> OperatorOutcome:
        """Explicit same-account NEW consent; no account replacement or old POST retry."""
        if not callable(present_consent) or inspect.iscoroutinefunction(present_consent):_fail()
        config,profile,secret=self._load()
        connection=publication.read_connection_profile(CONNECTION,expected_household_id=config.household_id,
            expected_client_id=profile.client_id,expected_scopes=SCOPES,enabled=True)
        identity=connection.identity
        store=GoogleTokenFile(TOKENS,KEY,identity,enabled=True);registry=ProtectedReadSpecRegistry(REGISTRY)
        with store.locked() as lease:
            record=lease.load()
            if record is None or record.identity!=identity:_fail()
            if record.phase is TokenPhase.PUBLISH_PENDING:return self._resume_pending(lease,identity,record)
            if record.phase is TokenPhase.REFRESHING:
                if record.published_access_version==0:_fail()  # old pub0 template unbound
                blocked=replace(record,record_version=record.record_version+1,phase=TokenPhase.BLOCKED,failure_kind=TokenFailure.AMBIGUOUS)
                lease.replace(expected_record_version=record.record_version,next_record=blocked);record=blocked
            snapshot=registry.snapshot_document_current(now=self._check())
            plan=publication.prepare_reconsent_publication(lease,snapshot,registry_path=REGISTRY,expected_identity=identity,
                clock=self._check,connection_profile_path=CONNECTION,enabled=self.enabled)
            planned=decode_read_spec_document(plan.registry_bytes)
            selected=tuple(s for s in planned.specs if s.binding.account.account_id==identity.account_id)
            if not selected:_fail()
            account_version=selected[0].binding.account.account_version if record.published_access_version==0 else selected[0].binding.account.account_version-1
            flow=GoogleSetupFlow(profile,secret,account_id=identity.account_id,household_id=identity.household_id,
                account_version=account_version,expected_sub=identity.provider_subject,
                http=FixedGoogleSetupHttp(enabled=True),clock=self.clock,now=self.now)
            with LocalGoogleSetupCallback(profile,flow,mode=CallbackMode.DOCKER_HOST_LOOPBACK,enabled=True) as callback:
                launch=callback.begin()  # bound before URL; no provider exchange yet
                presented=present_consent(launch.url)
                if presented is not None:
                    if inspect.iscoroutine(presented):presented.close()
                    _fail()
                # Recheck the actual selected full base before burning a reservation.
                if registry.snapshot_document_current(now=self._check())!=snapshot:_fail()
                pending=PendingAccessPublication(uuid4(),plan.reference.version,snapshot.document.generation,snapshot.raw_sha256)
                refreshing=replace(record,record_version=record.record_version+1,phase=TokenPhase.REFRESHING,failure_kind=None,
                    access_version_highwater=plan.reference.version,pending=pending)
                lease.replace(expected_record_version=record.record_version,next_record=refreshing)
                result=callback.receive()  # exactly one NEW provider POST only AFTER reservation
            grant=result.grant
            if (grant.account.account_id!=identity.account_id or grant.account.household_id!=identity.household_id
                    or grant.account.provider_account_key!=identity.provider_subject or grant.client_id!=identity.client_id
                    or tuple(sorted(s.value for s in grant.scopes))!=identity.approved_scopes
                    or result.choices.account!=grant.account):_fail()
            present_ids={choice.provider_calendar_id for choice in result.choices.choices}
            if any(s.binding.provider_source_key not in present_ids for s in selected):_fail()
            self._fresh_grant(grant)
            updated=replace(refreshing,record_version=refreshing.record_version+1,phase=TokenPhase.PUBLISH_PENDING,
                refresh_token=grant.refresh_token,access_token=grant.access_token,issued_at=grant.issued_at,expires_at=grant.expires_at,
                pending=replace(pending,publication_digest=plan.registry_sha256))
            lease.replace(expected_record_version=refreshing.record_version,next_record=updated)
            self._fresh_grant(grant)
            if updated.published_access_version==0:
                publication.reconcile_initial_connection_profile(lease,registry_path=REGISTRY,connection_profile_path=CONNECTION,
                    expected_identity=identity,clock=self._check,enabled=self.enabled)
            return self._publish(lease,identity,grant)

    def connect(self, *, present_consent, select_calendars) -> OperatorOutcome:
        # Local terminal adapters are trusted IO, never chat/request callbacks.
        if (not callable(present_consent) or not callable(select_calendars)
                or inspect.iscoroutinefunction(present_consent) or inspect.iscoroutinefunction(select_calendars)): _fail()
        config, profile, secret = self._load()
        try: os.lstat(CONNECTION)
        except FileNotFoundError: pass
        else: _fail()  # an orphan descriptor requires attention, not re-consent overwrite
        account_id = uuid4()
        flow = GoogleSetupFlow(profile,secret,account_id=account_id,household_id=config.household_id,
            account_version=1,http=FixedGoogleSetupHttp(enabled=True),clock=self.clock,now=self.now)
        with LocalGoogleSetupCallback(profile,flow,mode=CallbackMode.DOCKER_HOST_LOOPBACK,enabled=True) as callback:
            launch = callback.begin()  # fixed listener bound BEFORE consent presentation
            presented = present_consent(launch.url)
            if presented is not None:
                if inspect.iscoroutine(presented): presented.close()
                _fail()
            result = callback.receive()
        grant = result.grant
        self._fresh_grant(grant)
        selected = select_calendars(result.choices)
        if type(selected) is not tuple:
            if inspect.iscoroutine(selected): selected.close()
            _fail()
        self._fresh_grant(grant)
        identity = GoogleTokenIdentity(config.household_id,account_id,grant.client_id,
            grant.account.provider_account_key,tuple(sorted(s.value for s in grant.scopes)))
        registry = ProtectedReadSpecRegistry(REGISTRY)
        snapshot = registry.snapshot_document_current(now=self._check())
        plan = publication.plan_initial_publication(snapshot,identity=identity,choices=result.choices,
            selected_calendar_ids=selected,custodian_principal_id=config.custodian_principal_id,
            source_sharing_scope=SharingScope.HOUSEHOLD,source_owner_principal_id=None,week_start=config.week_start)
        pending = PendingAccessPublication(uuid4(),1,snapshot.document.generation,snapshot.raw_sha256,plan.registry_sha256)
        connection = publication.ConnectionProfile(identity,publication.InitialConnectionCandidate(pending.operation_id,
            snapshot.document.generation,snapshot.raw_sha256,decode_read_spec_document(plan.registry_bytes)))
        store = GoogleTokenFile(TOKENS,KEY,identity,enabled=True)
        with store.locked() as lease:
            if lease.load() is not None: _fail()
            self._fresh_grant(grant)
            publication.write_connection_profile(lease,connection,fixed_path=CONNECTION,
                expected_raw_sha256=None,expected_identity=identity,enabled=True)
            self._fresh_grant(grant)
            record = GoogleTokenRecord(1,identity,grant.refresh_token,grant.access_token,grant.issued_at,
                grant.expires_at,TokenPhase.PUBLISH_PENDING,None,1,0,pending)
            lease.replace(expected_record_version=None,next_record=record)
            self._fresh_grant(grant)
            return self._publish(lease,identity,grant)


    def initialize(self, *, select_custodian) -> OperatorOutcome:
        """Gated future user command; never run at import or construction."""
        if not callable(select_custodian) or inspect.iscoroutinefunction(select_custodian):_fail()
        self._check()  # actual enabled=True, private process and Linux0:G10001
        policy,members,raw=_policy_snapshot()
        existing=_optional_metadata(CONFIG)
        if existing is not None:
            configured=decode_operator_configuration(existing)
            if (configured.household_id!=policy.household_id
                    or configured.custodian_principal_id not in {m.principal_id for m in members}):_fail()
            intended=existing
        else:
            principal=select_custodian(members)
            if type(principal) is not UUID or principal not in {m.principal_id for m in members}:_fail()
            intended=_metadata_bytes({'schema_version':1,'household_id':str(policy.household_id),
                'custodian_principal_id':str(principal),'week_start':1})
            decode_operator_configuration(intended)
        if _capture_input(POLICY_INPUT)!=raw:_fail()
        from .security.google_operator_provision import provision_google_operator_storage
        receipt=provision_google_operator_storage(enabled=self.enabled)
        if not (receipt.key_ready is True and receipt.client_ready is True and receipt.registry_ready is True):_fail()
        self._check()
        if _capture_input(POLICY_INPUT)!=raw:_fail()
        _write_metadata(CONFIG,intended,existing)
        return OperatorOutcome('storage_initialized_connection_not_verified',0)

    def prepare_sharing(self, *, select_rows) -> OperatorOutcome:
        if not callable(select_rows) or inspect.iscoroutinefunction(select_rows):_fail()
        config,profile,_secret=self._load()
        policy,members,policy_raw=_policy_snapshot()
        if (policy.household_id!=config.household_id
                or config.custodian_principal_id not in {m.principal_id for m in members}):_fail()
        connection=publication.read_connection_profile(CONNECTION,expected_household_id=config.household_id,
            expected_client_id=profile.client_id,expected_scopes=SCOPES,enabled=True)
        identity=connection.identity
        store=GoogleTokenFile(TOKENS,KEY,identity,enabled=True)
        registry=ProtectedReadSpecRegistry(REGISTRY)
        managed=_optional_input(MANAGED_INPUT)
        if managed is not None:_metadata_object(managed)
        existing=_optional_metadata(REVIEW)
        if existing is not None and _decode_sharing_review(existing)['identity']!=_identity_metadata(identity):_fail()
        with store.locked() as lease:
            record=lease.load();self._sharing_record(record,identity)
            base=registry.snapshot_document_current(now=self._check())
            targets=tuple(s for s in base.document.specs if s.binding.account.account_id==identity.account_id)
            if not targets:_fail()
            if all(not s.binding.active and not s.binding.account.active for s in targets):
                ids=tuple(sorted((s.binding.source_id for s in targets),key=str))
                activation=publication.prepare_calendar_activation(base,identity=identity,source_ids=ids,
                    published_access_version=record.published_access_version)
                prospective=decode_read_spec_document(activation.registry_bytes)
                change={'state':'activate','document':json.loads(activation.registry_bytes),'sha256':activation.registry_sha256}
            elif all(s.binding.active and s.binding.account.active for s in targets):
                prospective=base.document
                change={'state':'no_change','document':None,'sha256':base.raw_sha256}
            else:_fail()
            for spec in targets:
                a=spec.binding.account
                if (a.household_id!=identity.household_id or a.provider_account_key!=identity.provider_subject
                        or a.credential.version!=record.published_access_version):_fail()
            from .security.source_bindings import SourceProvider
            catalogue=tuple(s for s in prospective.specs if s.binding.account.household_id==config.household_id
                and s.binding.account.provider_kind is SourceProvider.GOOGLE)
            rows=select_rows(members,catalogue)
            if type(rows) is not tuple:
                if inspect.iscoroutine(rows):rows.close()
                _fail()
            from .security.calendar_settings import prepare_calendar_settings
            with tempfile.TemporaryDirectory(prefix='google-operator-sharing-') as folder:
                policy_path=Path(folder)/'policy.json';policy_path.write_bytes(policy_raw)
                manifest_path=None
                if managed is not None:
                    manifest_path=Path(folder)/'managed.json';manifest_path.write_bytes(managed)
                prepared=prepare_calendar_settings(policy_file=policy_path,sources=tuple(s.binding for s in catalogue),
                    rows=rows,managed_manifest_file=manifest_path)
            review={'schema_version':1,'identity':_identity_metadata(identity),
                'published_access_version':record.published_access_version,
                'base_registry':{'generation':base.document.generation,'sha256':base.raw_sha256,
                    'document':json.loads(publication.encode_read_spec_document(base.document))},
                'registry_change':change,'base_policy_sha256':hashlib.sha256(policy_raw).hexdigest(),
                'base_managed_sha256':None if managed is None else hashlib.sha256(managed).hexdigest(),
                'candidate_policy':json.loads(prepared.policy_bytes),'candidate_managed':json.loads(prepared.managed_manifest_bytes),
                'candidate_policy_sha256':hashlib.sha256(prepared.policy_bytes).hexdigest(),
                'candidate_managed_sha256':hashlib.sha256(prepared.managed_manifest_bytes).hexdigest(),
                'rows':[{'member_id':str(r.member_principal_id),'source_id':str(r.source_id),
                    'normal':r.normal_ceiling.value,'private':r.private_ceiling.value} for r in prepared.review]}
            encoded=_metadata_bytes(review);_decode_sharing_review(encoded)
            fresh=lease.load();self._sharing_record(fresh,identity)
            if (fresh.record_version!=record.record_version or registry.snapshot_document_current(now=self._check())!=base
                    or _capture_input(POLICY_INPUT)!=policy_raw or _optional_input(MANAGED_INPUT)!=managed):_fail()
            _write_metadata(REVIEW,encoded,existing)
            self._sharing_record(lease.load(),identity)
            return OperatorOutcome('sharing_prepared_NOT_applied',record.published_access_version)

    def apply_sharing(self) -> OperatorOutcome:
        """Only the trusted Windows caller can establish real stopped services.

        No boolean, class, file or method call is a maintenance permission.
        This method never stops/restarts services or writes canonical databases.
        """
        config,profile,_secret=self._load()
        policy,members,policy_raw=_policy_snapshot()
        if (policy.household_id!=config.household_id
                or config.custodian_principal_id not in {m.principal_id for m in members}):_fail()
        connection=publication.read_connection_profile(CONNECTION,expected_household_id=config.household_id,
            expected_client_id=profile.client_id,expected_scopes=SCOPES,enabled=True)
        identity=connection.identity
        raw_review=read_protected_linux_file(REVIEW,max_bytes=METADATA_CAP)
        review=_decode_sharing_review(raw_review)
        if review['identity']!=_identity_metadata(identity):_fail()
        managed=_optional_input(MANAGED_INPUT)
        ph=hashlib.sha256(policy_raw).hexdigest();mh=None if managed is None else hashlib.sha256(managed).hexdigest()
        base_pair=ph==review['base_policy_sha256'] and mh==review['base_managed_sha256']
        candidate_pair=ph==review['candidate_policy_sha256'] and mh==review['candidate_managed_sha256']
        if not base_pair and not candidate_pair:_fail()
        policy_bytes=_metadata_bytes(review['candidate_policy']);managed_bytes=_metadata_bytes(review['candidate_managed'])
        candidate_version=review['candidate_policy']['household']['policy_version']
        if (type(candidate_version) is not int or policy.policy.version != candidate_version-(1 if base_pair else 0)):_fail()
        typed_base=decode_read_spec_document(_metadata_bytes(review['base_registry']['document']))
        change=review['registry_change']
        prospective=typed_base if change['state']=='no_change' else decode_read_spec_document(_metadata_bytes(change['document']))
        from .security.source_bindings import SourceProvider
        from .security.calendar_access import CalendarAccessRow,CalendarAccessLevel
        from .security.calendar_settings import prepare_calendar_settings
        catalogue=tuple(s.binding for s in prospective.specs if s.binding.account.household_id==identity.household_id
            and s.binding.account.provider_kind is SourceProvider.GOOGLE)
        by_id={str(s.source_id):s for s in catalogue}
        rows=tuple(CalendarAccessRow(_uuid(r['member_id']),_uuid(r['source_id']),by_id[r['source_id']].provider_source_key,
            CalendarAccessLevel(r['normal']),CalendarAccessLevel(r['private'])) for r in review['rows'])
        if base_pair:
            with tempfile.TemporaryDirectory(prefix='google-operator-apply-') as folder:
                path=Path(folder)/'policy.json';path.write_bytes(policy_raw);mp=None
                if managed is not None:mp=Path(folder)/'managed.json';mp.write_bytes(managed)
                prepared=prepare_calendar_settings(policy_file=path,sources=catalogue,rows=rows,managed_manifest_file=mp)
            if prepared.policy_bytes!=policy_bytes or prepared.managed_manifest_bytes!=managed_bytes:_fail()
        # Exact candidate pair replay was already checked by the actual public
        # compiler inside the review decoder. Never compile/apply version+1 here.
        registry=ProtectedReadSpecRegistry(REGISTRY)
        store=GoogleTokenFile(TOKENS,KEY,identity,enabled=True)
        with store.locked() as lease:
            record=lease.load();self._sharing_record(record,identity)
            if record.published_access_version!=review['published_access_version']:_fail()
            current=registry.snapshot_document_current(now=self._check())
            base_match=(current.raw_sha256==review['base_registry']['sha256']
                and publication.encode_read_spec_document(current.document)==publication.encode_read_spec_document(typed_base))
            candidate_match=(change['state']=='activate' and current.raw_sha256==change['sha256']
                and current.document==prospective)
            if not base_match and not candidate_match:_fail()
            current_targets=tuple(s for s in current.document.specs if s.binding.account.account_id==identity.account_id)
            if not current_targets:_fail()
            reference=current_targets[0].binding.account.credential
            if (reference.version!=record.published_access_version
                    or any(s.binding.account.credential!=reference for s in current_targets)):_fail()
            from .security.mounted_secrets import MountedVersionedSecretStore
            credentials=MountedVersionedSecretStore(ACCESS,enabled=self.enabled)
            if not hmac.compare_digest(credentials.resolve(reference).reveal(),record.access_token.reveal()):_fail()
            owned,stamp,exports=_exchange_open(policy_bytes,managed_bytes)  # BOTH before activation
            try:
                expected_registry=current.raw_sha256
                def check_current():
                    fresh=lease.load();self._sharing_record(fresh,identity)
                    if (fresh.record_version!=record.record_version or fresh.published_access_version!=record.published_access_version
                            or registry.snapshot_document_current(now=self._check()).raw_sha256!=expected_registry
                            or _capture_input(POLICY_INPUT)!=policy_raw or _optional_input(MANAGED_INPUT)!=managed
                            or read_protected_linux_file(REVIEW,max_bytes=METADATA_CAP)!=raw_review):_fail()
                    if not hmac.compare_digest(credentials.resolve(reference).reveal(),fresh.access_token.reveal()):_fail()
                    self._sharing_record(fresh,identity)  # UTC AFTER the final input IO
                check_current()  # current inputs/expiry BEFORE any registry/output write
                if change['state']=='activate':
                    activation_base=current if base_match else publication.ReadSpecDocumentSnapshot(typed_base,review['base_registry']['sha256'])
                    activation=publication.prepare_calendar_activation(activation_base,identity=identity,
                        source_ids=tuple(sorted((s.binding.source_id for s in typed_base.specs
                            if s.binding.account.account_id==identity.account_id),key=str)),
                        published_access_version=record.published_access_version)
                    if activation.registry_sha256!=change['sha256']:_fail()
                    publication.publish_calendar_activation(lease,activation,registry_path=REGISTRY,mounted_secret_root=ACCESS,
                        expected_identity=identity,clock=self._check,enabled=self.enabled)
                expected_registry=change['sha256'] if change['state']=='activate' else current.raw_sha256
                _exchange_write(owned,stamp,exports,check_current)
                check_current()
                return OperatorOutcome('sharing_exported_NOT_restarted',record.published_access_version)
            finally:
                for fd in reversed(owned):os.close(fd)

    def _sharing_record(self, record, identity):
        if (type(record) is not GoogleTokenRecord or record.identity!=identity or record.phase is not TokenPhase.READY
                or record.pending is not None or record.published_access_version<1 or record.access_token is None):_fail()
        now=self._check()
        if not record.issued_at<=now<record.expires_at:
            raise GoogleOperatorError('google_operator.need_refresh')


def _identity_metadata(identity):
    return {'household_id':str(identity.household_id),'account_id':str(identity.account_id),
        'client_id':identity.client_id,'provider_subject':identity.provider_subject,'approved_scopes':list(identity.approved_scopes)}


def _decode_sharing_review(raw):
    obj=_metadata_object(raw)
    keys={'schema_version','identity','published_access_version','base_registry','registry_change','base_policy_sha256',
        'base_managed_sha256','candidate_policy','candidate_managed','candidate_policy_sha256','candidate_managed_sha256','rows'}
    if set(obj)!=keys or type(obj['schema_version']) is not int or obj['schema_version']!=1:_fail()
    i=obj['identity']
    if type(i) is not dict or set(i)!={'household_id','account_id','client_id','provider_subject','approved_scopes'}:_fail()
    identity=GoogleTokenIdentity(_uuid(i['household_id']),_uuid(i['account_id']),i['client_id'],i['provider_subject'],tuple(i['approved_scopes']))
    if _identity_metadata(identity)!=i or type(obj['published_access_version']) is not int or obj['published_access_version']<1:_fail()
    base=obj['base_registry'];change=obj['registry_change']
    if type(base) is not dict or set(base)!={'generation','sha256','document'} or type(change) is not dict or set(change)!={'state','document','sha256'}:_fail()
    if type(base['generation']) is not int or not 1<=base['generation']<=(1<<63)-1:_fail()
    for value in (base['sha256'],change['sha256'],obj['base_policy_sha256'],obj['candidate_policy_sha256'],obj['candidate_managed_sha256']):
        if type(value) is not str or re.fullmatch('[0-9a-f]{64}',value) is None:_fail()
    if obj['base_managed_sha256'] is not None and (type(obj['base_managed_sha256']) is not str or re.fullmatch('[0-9a-f]{64}',obj['base_managed_sha256']) is None):_fail()
    doc=decode_read_spec_document(_metadata_bytes(base['document']))
    if doc.generation!=base['generation']:_fail()
    if change['state']=='no_change':
        if change['document'] is not None or change['sha256']!=base['sha256']:_fail()
        targets=tuple(s for s in doc.specs if s.binding.account.account_id==identity.account_id)
        if not targets or any(not s.binding.active or not s.binding.account.active
                or s.binding.account.household_id!=identity.household_id
                or s.binding.account.provider_account_key!=identity.provider_subject
                or s.binding.account.credential.version!=obj['published_access_version'] for s in targets):_fail()
        prospective=doc
    elif change['state']=='activate':
        candidate=decode_read_spec_document(_metadata_bytes(change['document']))
        expected=publication.prepare_calendar_activation(publication.ReadSpecDocumentSnapshot(doc,base['sha256']),identity=identity,
            source_ids=tuple(sorted((s.binding.source_id for s in doc.specs if s.binding.account.account_id==identity.account_id),key=str)),
            published_access_version=obj['published_access_version'])
        if candidate!=decode_read_spec_document(expected.registry_bytes) or change['sha256']!=expected.registry_sha256:_fail()
        prospective=candidate
    else:_fail()
    if type(obj['rows']) is not list or len(obj['rows'])>4096:_fail()
    seen=set()
    for row in obj['rows']:
        if type(row) is not dict or set(row)!={'member_id','source_id','normal','private'}:_fail()
        _uuid(row['member_id']);_uuid(row['source_id'])
        pair=(row['member_id'],row['source_id'])
        if pair in seen:_fail()
        seen.add(pair)
        levels=('hidden','busy','titles','details')
        if row['normal'] not in levels or row['private'] not in levels or levels.index(row['private'])>levels.index(row['normal']):_fail()
    for field,digest in (('candidate_policy','candidate_policy_sha256'),('candidate_managed','candidate_managed_sha256')):
        if hashlib.sha256(_metadata_bytes(obj[field])).hexdigest()!=obj[digest]:_fail()
    # Validate nested policy/manifest using the actual PUBLIC compiler, including
    # ownership and closed schemas. This is no current-policy authorization.
    from .security.calendar_access import CalendarAccessRow,CalendarAccessLevel
    from .security.calendar_settings import prepare_calendar_settings
    from .security.source_bindings import SourceProvider
    sources=tuple(s.binding for s in prospective.specs if s.binding.account.household_id==identity.household_id
        and s.binding.account.provider_kind is SourceProvider.GOOGLE)
    by_id={str(s.source_id):s for s in sources}
    if any(r['source_id'] not in by_id for r in obj['rows']):_fail()
    rows=tuple(CalendarAccessRow(_uuid(r['member_id']),_uuid(r['source_id']),by_id[r['source_id']].provider_source_key,
        CalendarAccessLevel(r['normal']),CalendarAccessLevel(r['private'])) for r in obj['rows'])
    with tempfile.TemporaryDirectory(prefix='google-operator-review-') as folder:
        policy=Path(folder)/'policy.json';manifest=Path(folder)/'managed.json'
        policy.write_bytes(_metadata_bytes(obj['candidate_policy']));manifest.write_bytes(_metadata_bytes(obj['candidate_managed']))
        repeated=prepare_calendar_settings(policy_file=policy,sources=sources,rows=rows,managed_manifest_file=manifest)
    next_policy=json.loads(repeated.policy_bytes)
    expected_policy=json.loads(_metadata_bytes(obj['candidate_policy']))
    expected_policy['household']['policy_version']+=1
    if next_policy!=expected_policy:_fail()
    expected_rows=[{'member_id':str(r.member_principal_id),'source_id':str(r.source_id),
        'normal':r.normal_ceiling.value,'private':r.private_ceiling.value} for r in repeated.review]
    if expected_rows!=obj['rows']:_fail()
    return obj


def _select_family_calendar(batch):
    from .integrations.calendar.google_oauth_contracts import GoogleCalendarRole
    # Need private-event visibility to distinguish AW from a redacted busy slot.
    # The OAuth scopes remain read-only even when the account owns this calendar.
    choices = [c for c in batch.choices if c.access_role in
               {GoogleCalendarRole.OWNER, GoogleCalendarRole.WRITER}]
    if not choices:
        print("No eligible calendar. Connect the account that can see private event details.")
        _fail()
    for index, choice in enumerate(choices, 1):
        print(f"{index}. {choice.label}")
    number = input("Select the single shared family calendar by number: ").strip()
    if not re.fullmatch("[1-9][0-9]*", number) or int(number) > len(choices):
        _fail()
    return (choices[int(number) - 1].provider_calendar_id,)


def family_calendar_rows(members, source, parent_ids):
    """One household calendar. Bind the two reviewed people by principal UUID."""
    from .security.calendar_access import CalendarAccessLevel as Level, CalendarAccessRow
    from .security.models import MembershipRole
    by_id = {m.principal_id: m for m in members}
    if (len(members) != 5 or len(by_id) != 5 or len(parent_ids) != 2 or len(set(parent_ids)) != 2
            or any(not m.active or m.role in {MembershipRole.GUEST, MembershipRole.SERVICE_ACCOUNT}
                   for m in members)
            or any(pid not in by_id or by_id[pid].role in {MembershipRole.CHILD_MEMBER, MembershipRole.TEEN_MEMBER}
                   for pid in parent_ids)
            or source.resource.sharing_scope is not SharingScope.HOUSEHOLD):
        _fail()
    return tuple(CalendarAccessRow(m.principal_id, source.source_id, source.provider_source_key,
        Level.DETAILS if m.principal_id in parent_ids else Level.TITLES,
        Level.DETAILS if m.principal_id in parent_ids else Level.HIDDEN) for m in members)


def _family_review(members, catalogue):
    if len(catalogue) != 1:
        _fail()
    source = catalogue[0]
    print("Family calendar: " + source.interpretation.label)
    print("Parents see the full calendar. Kids see ordinary times and titles only.")
    print("AW, private, confidential and unclassified entries are hidden from Kids.")
    for index, member in enumerate(members, 1):
        print(f"{index}. {member.display_name} ({member.login})")
    numbers = input("Two parent numbers, comma separated: ").split(",")
    if len(numbers) != 2 or any(not re.fullmatch("[1-5]", n.strip()) for n in numbers) or len(members) != 5:
        _fail()
    parents = tuple(members[int(n) - 1].principal_id for n in numbers)
    rows = family_calendar_rows(members, source.binding, parents)
    for member, row in zip(members, rows):
        group = "Parent" if row.member_principal_id in parents else "Kid"
        print(f"{group} | {member.display_name} ({member.login})")
    if input("Verify the calendar and both parent logins. Type PREPARE to save this review only: ") != "PREPARE":
        _fail()
    return rows


def main(argv=None):
    """Run only inside the isolated reviewed operator launcher, never family startup."""
    logging.disable(sys.maxsize)  # BEFORE optional SDK imports/credential handling
    args = sys.argv[1:] if argv is None else argv
    if args not in (['connect'],['refresh'],['initialize'],['prepare-sharing'],['apply-sharing'],['reconnect']):
        print('Usage: python -m home_mcp_server.google_calendar_operator initialize|connect|refresh|reconnect|prepare-sharing|apply-sharing',file=sys.stderr)
        return 2
    def present(url):
        print('Open this consent URL in your local browser. Do not copy it into chat.\n'+url,flush=True)
    def custodian(members):
        for i,m in enumerate(members,1):print(str(i)+': '+m.display_name+' ('+m.login+')')
        value=input('Credential custodian number: ')
        if re.fullmatch('[1-9][0-9]*',value) is None or int(value)>len(members):_fail()
        return members[int(value)-1].principal_id
    try:
        operator = GoogleCalendarOperator(enabled=True)
        if args==['initialize']:result=operator.initialize(select_custodian=custodian)
        elif args==['prepare-sharing']:result=operator.prepare_sharing(select_rows=_family_review)
        elif args==['apply-sharing']:result=operator.apply_sharing()
        elif args==['reconnect']:result=operator.reconnect(present_consent=present)
        elif args==['refresh']:result=operator.refresh()
        else:result=operator.connect(present_consent=present,select_calendars=_select_family_calendar)
        print(result.state)
        return 0
    except CalendarError as error:
        key = error.args[0] if len(error.args) == 1 and type(error.args[0]) is str else None
        if args == ['refresh']:
            # Only fixed categories cross the private operator boundary.
            if key == 'calendar.flow_clock_early': return 31
            if key == 'calendar.flow_refresh_exchange_rejected': return 32
            if key == 'calendar.flow_scope_changed': return 33
            if key and key.startswith('calendar.flow_refresh_exchange_'): return 34
            if key and (key == 'calendar.flow_invalid_identity' or key.startswith('calendar.flow_refresh_identity_')): return 35
            return 36
        if args in (['connect'],['reconnect']) and key in LOCAL_CODES:
            print("Home Calendar setup code: " + LOCAL_CODES[key], file=sys.stderr)
            return 1
    except GoogleOperatorError as error:
        if str(error)=='google_operator.need_refresh':
            print('Refresh access first, then prepare sharing again.',file=sys.stderr)
            return 1
    except Exception:
        pass
    print('Calendar setup needs operator attention; no read-ready claim.',file=sys.stderr)
    return 1


if __name__ == '__main__':
    raise SystemExit(main())

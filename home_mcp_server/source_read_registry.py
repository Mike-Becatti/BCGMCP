"""Fresh protected-file ReadSpec lookup; no defaults, secrets, grants or activation."""
from __future__ import annotations

from datetime import datetime
import hashlib
import json
import os
from pathlib import PurePosixPath
import stat
import sys
from threading import RLock
from uuid import UUID

from .integrations.home_assistant.models import BindingState, EntityBinding, EntityIdentity
from .security.contracts import SecretReference
from .security.models import ResourceRef, ResourceTargetKind, SharingScope, require_aware
from .security.source_bindings import AccountBinding, SourceBinding, SourceBindingSnapshot, SourceProvider
from .source_read_bindings import DeviceInterpretation, ReadLimits, ReadSpec, SourceInterpretation, TransportSpec


MAX_DOCUMENT_BYTES = 1_048_576
MAX_SPECS = 64
RUNTIME_UID = 10001
RUNTIME_GID = 10001


class SourceRegistryError(PermissionError):
    """Redacted failure; never include the private path or document contents."""


def _fields(value: object, names: tuple[str, ...] | list[str]) -> dict:
    if type(value) is not dict or set(value) != set(names):
        raise SourceRegistryError("source_registry.invalid_document")
    return value


def _uuid(value: object, *, nullable: bool = False) -> UUID | None:
    if value is None and nullable:
        return None
    if type(value) is not str:
        raise ValueError
    result = UUID(value)
    if str(result) != value or result.int == 0:
        raise ValueError
    return result


def _pairs(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _no_float(value: str) -> None:
    raise ValueError


def _sequence(value: object, maximum: int) -> tuple:
    if type(value) is not list or len(value) > maximum:
        raise ValueError
    return tuple(value)


def _spec(value: object) -> ReadSpec:
    entry = _fields(value, ['binding', 'transport', 'interpretation', 'binding_fingerprint'])
    b = _fields(entry['binding'], list(SourceBinding.__dataclass_fields__))
    a = _fields(b['account'], list(AccountBinding.__dataclass_fields__))
    ref = _fields(a['credential'], list(SecretReference.__dataclass_fields__))
    if type(ref['version']) is not int or ref['version'] < 1:
        raise ValueError
    credential = SecretReference(ref['provider'], ref['opaque_id'], ref['version'],
        _uuid(ref['owner_principal_id'], nullable=True), _uuid(ref['service_account_id'], nullable=True))
    account = AccountBinding(_uuid(a['account_id']), _uuid(a['household_id']), a['connector_audience'],
        SourceProvider(a['provider_kind']), a['account_version'], credential, a['provider_account_key'], a['active'])
    r = _fields(b['resource'], list(ResourceRef.__dataclass_fields__))
    resource = ResourceRef(_uuid(r['household_id']), r['resource_type'], r['resource_id'],
        _uuid(r['owner_principal_id'], nullable=True), r['sensitivity'], r['collection_id'],
        SharingScope(r['sharing_scope']), ResourceTargetKind(r['target_kind']))
    binding = SourceBinding(_uuid(b['source_id']), account, b['binding_version'], resource,
        b['provider_source_key'], b['endpoint_policy_id'], b['endpoint_policy_version'],
        b['transport_fingerprint'], b['interpretation_fingerprint'], b['active'])
    t = _fields(entry['transport'], list(TransportSpec.__dataclass_fields__))
    transport = TransportSpec(t['profile'], _sequence(t['endpoints'], 8), _sequence(t['methods'], 4))
    i = _fields(entry['interpretation'], list(SourceInterpretation.__dataclass_fields__))
    limits = ReadLimits(**_fields(i['limits'], list(ReadLimits.__dataclass_fields__)))
    devices = []
    for d in _sequence(i['devices'], 256):
        d = _fields(d, ['binding', 'label'])
        eb = _fields(d['binding'], list(EntityBinding.__dataclass_fields__))
        identity = EntityIdentity(**_fields(eb['identity'], list(EntityIdentity.__dataclass_fields__)))
        entity = EntityBinding(_uuid(eb['id']), _uuid(eb['household_id']), _uuid(eb['instance_id']), identity,
            BindingState(eb['status']), _sequence(eb['operations'], 8))
        devices.append(DeviceInterpretation(entity, d['label']))
    interpretation = SourceInterpretation(SourceProvider(i['provider']), i['label'], i['parser_profile'],
        i['query_profile'], limits, i['calendar_timezone'], i['week_start'], tuple(devices))
    result = ReadSpec(binding, transport, interpretation)
    if type(entry['binding_fingerprint']) is not str or entry['binding_fingerprint'] != result.fingerprint:
        raise ValueError
    return result


def _document(raw: bytes) -> tuple[int, dict]:
    try:
        if type(raw) is not bytes or not 0 < len(raw) <= MAX_DOCUMENT_BYTES:
            raise ValueError
        doc = _fields(json.loads(raw.decode('utf-8'), object_pairs_hook=_pairs,
            parse_constant=_no_float, parse_float=_no_float), ['schema_version', 'generation', 'specs'])
        if (type(doc['schema_version']) is not int or doc['schema_version'] != 1
                or type(doc['generation']) is not int or not 1 <= doc['generation'] < 2**63):
            raise ValueError
        specs = tuple(_spec(value) for value in _sequence(doc['specs'], MAX_SPECS))
        SourceBindingSnapshot(s.binding for s in specs)  # Canonical duplicate/account consistency checks.
        return doc['generation'], {(s.binding.account.household_id, s.binding.account.connector_audience,
                                  s.binding.source_id): s for s in specs}
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        raise SourceRegistryError('source_registry.invalid_document') from None


def _stamp(value: os.stat_result) -> tuple:
    return tuple(getattr(value, k) for k in ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid',
        'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))


def _runtime_permits(value: os.stat_result, required: int, *, uid: int = RUNTIME_UID,
                     groups: tuple[int, ...] = (RUNTIME_GID,)) -> bool:
    # POSIX selects ONE class. A missing owner permission cannot fall back to group.
    shift = 6 if value.st_uid == uid else 3 if value.st_gid in groups else 0
    return (value.st_mode >> shift) & required == required


def _check_fd(fd: int, *, directory: bool, private: bool) -> tuple:
    value = os.fstat(fd)
    if (value.st_uid != 0 or not (stat.S_ISDIR(value.st_mode) if directory else stat.S_ISREG(value.st_mode))
            or value.st_mode & (0o027 if private else 0o022)
            or directory and value.st_mode & 0o7000
            or private and (value.st_mode & 0o777) not in (
                {0o500, 0o700, 0o550, 0o750} if directory else {0o400, 0o600, 0o440, 0o640})
            or private and value.st_mode & 0o070 and value.st_gid != RUNTIME_GID
            or not directory and (value.st_mode & 0o7111 or value.st_nlink != 1)):
        raise SourceRegistryError('source_registry.unprotected_file')
    if not _runtime_permits(value, 1 if directory else 4):
        raise SourceRegistryError('source_registry.runtime_unreadable')
    # Any extended POSIX ACL makes the simple mode-bit proof insufficient.
    if any(name in {'system.posix_acl_access', 'system.posix_acl_default'} for name in os.listxattr(fd)):
        raise SourceRegistryError('source_registry.unprotected_file')
    return _stamp(value)


def _open_chain(path: str) -> tuple[list[int], tuple]:
    fds = []
    try:
        flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
        parts = PurePosixPath(path).parts[1:]
        fds.append(os.open('/', flags | os.O_DIRECTORY))
        stamps = [_check_fd(fds[-1], directory=True, private=len(parts) == 1)]
        for index, part in enumerate(parts[:-1]):
            fds.append(os.open(part, flags | os.O_DIRECTORY, dir_fd=fds[-1]))
            stamps.append(_check_fd(fds[-1], directory=True, private=index == len(parts)-2))
        fds.append(os.open(parts[-1], flags | os.O_NONBLOCK, dir_fd=fds[-1]))
        stamps.append(_check_fd(fds[-1], directory=False, private=True))
        return fds, tuple(stamps)
    except BaseException:
        for fd in reversed(fds):
            os.close(fd)
        raise


def _read_linux_file(path: str) -> bytes:
    if (sys.platform != 'linux' or any(not hasattr(os, name) for name in
            ('O_NOFOLLOW', 'O_DIRECTORY', 'O_CLOEXEC', 'O_NONBLOCK', 'listxattr'))):
        raise SourceRegistryError('source_registry.platform_unavailable')
    fds, second = [], []
    try:
        fds, stamps = _open_chain(path)
        size = stamps[-1][6]
        if not 0 < size <= MAX_DOCUMENT_BYTES:
            raise SourceRegistryError('source_registry.invalid_document')
        chunks, count = [], 0
        while True:
            chunk = os.read(fds[-1], min(65536, MAX_DOCUMENT_BYTES + 1 - count))
            if not chunk:
                break
            count += len(chunk)
            if count > MAX_DOCUMENT_BYTES:
                raise SourceRegistryError('source_registry.invalid_document')
            chunks.append(chunk)
        if count != size or _check_fd(fds[-1], directory=False, private=True) != stamps[-1]:
            raise SourceRegistryError('source_registry.file_changed')
        second, reopened = _open_chain(path)
        if reopened != stamps:
            raise SourceRegistryError('source_registry.file_changed')
        return b''.join(chunks)
    except SourceRegistryError:
        raise
    except (OSError, ValueError, AttributeError):
        raise SourceRegistryError('source_registry.file_unavailable') from None
    finally:
        for fd in reversed(second + fds):
            os.close(fd)


class ProtectedReadSpecRegistry:
    """One fixed trusted file, freshly opened each gate. No restart rollback proof."""

    def __init__(self, path: str):
        if (type(path) is not str or not path.startswith('/') or path.startswith('//') or path == '/'
                or str(PurePosixPath(path)) != path or '..' in PurePosixPath(path).parts
                or '\\' in path or any(ord(c) < 33 or ord(c) == 127 for c in path)
                or len(path) > 4096):
            raise SourceRegistryError('source_registry.invalid_path')
        self._path, self._lock = path, RLock()
        self._generation, self._digest = 0, None

    def __repr__(self):
        return 'ProtectedReadSpecRegistry(<protected>)'

    def _read_current_locked(self) -> dict:
        raw = _read_linux_file(self._path)
        generation, specs = _document(raw)
        digest = hashlib.sha256(raw).digest()
        if generation < self._generation or generation == self._generation and digest != self._digest:
            raise SourceRegistryError('source_registry.generation_changed')
        self._generation, self._digest = generation, digest
        return specs

    def enumerate_specs_current(self, household_id: UUID, connector_audience: str,
                                *, now: datetime) -> tuple[ReadSpec, ...]:
        """Bounded current maximum-scope metadata, NOT source authorization."""
        try:
            if type(now) is not datetime:
                raise ValueError
            require_aware(now, 'now')
            if (type(household_id) is not UUID or not household_id.int
                    or type(connector_audience) is not str
                    or connector_audience not in {'calendar', 'home_assistant'}):
                raise ValueError
        except (ValueError, TypeError):
            raise SourceRegistryError('source_registry.invalid_lookup') from None
        with self._lock:
            specs = self._read_current_locked()
            return tuple(sorted((spec for (household, audience, _), spec in specs.items()
                if household == household_id and audience == connector_audience
                and spec.binding.active is True and spec.binding.account.active is True),
                key=lambda spec: str(spec.binding.source_id)))

    def resolve_spec_current(self, household_id: UUID, connector_audience: str, source_id: UUID,
                             *, now: datetime) -> ReadSpec:
        try:
            if type(now) is not datetime:
                raise ValueError
            require_aware(now, 'now')
            if (type(household_id) is not UUID or not household_id.int or type(source_id) is not UUID
                    or not source_id.int or type(connector_audience) is not str
                    or connector_audience not in {'calendar', 'home_assistant'}):
                raise ValueError
        except (ValueError, TypeError):
            raise SourceRegistryError('source_registry.invalid_lookup') from None
        with self._lock:
            specs = self._read_current_locked()
            result = specs.get((household_id, connector_audience, source_id))
            if result is None or not result.binding.active or not result.binding.account.active:
                raise SourceRegistryError('source_registry.source_unavailable')
            return result

    def resolve_current(self, household_id: UUID, connector_audience: str, source_id: UUID,
                        *, now: datetime) -> SourceBinding:
        return self.resolve_spec_current(household_id, connector_audience, source_id, now=now).binding

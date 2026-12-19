"""One operator-owned encrypted account file. No OAuth, grants or publication."""
from __future__ import annotations

import base64
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from enum import Enum
import hashlib
import json
import os
from pathlib import PurePosixPath
import re
import stat
import sys
import unicodedata
from uuid import UUID

from .contracts import SecretValue
from .protected_files import read_protected_linux_file

MAX_VERSION = (1 << 63) - 1
MAX_OUTER = 131072
MAX_PLAIN = 65536
MAX_TOKEN = 16384
_FILE, _LOCK = 'google-token.json', 'google-token.lock'
_SCOPES = frozenset({'openid', 'https://www.googleapis.com/auth/calendar.readonly',
    'https://www.googleapis.com/auth/calendar.events.readonly',
    'https://www.googleapis.com/auth/calendar.calendarlist.readonly'})


class TokenFileError(PermissionError):
    """Fixed code only; no underlying exception or sensitive helper frame."""


class _Rejected(Exception):
    pass


def _reject(code='invalid_record'):
    raise _Rejected('token_file.' + code)


def _public_check(function):
    error = None
    try:
        return function()
    except _Rejected as caught:
        error = str(caught)
    except Exception:
        error = 'token_file.unavailable'
    raise TokenFileError(error)


def _integer(value, minimum=1):
    if type(value) is not int or not minimum <= value <= MAX_VERSION:
        _reject()


def _uuid(value):
    if type(value) is not UUID or not value.int:
        _reject()


def _text(value, limit):
    if (type(value) is not str or not 1 <= len(value) <= limit or value != value.strip()
            or unicodedata.normalize('NFC', value) != value
            or any(unicodedata.category(c) in {'Cc', 'Cf', 'Cs'} for c in value)):
        _reject()


def _hex(value):
    if type(value) is not str or re.fullmatch('[0-9a-f]{64}', value) is None:
        _reject()


def _token(value):
    if type(value) is not SecretValue:
        _reject()
    raw = value.reveal()
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_TOKEN or any(c < 33 or c > 126 for c in raw):
        _reject()


def _utc(value):
    if type(value) is not datetime or value.utcoffset() != timedelta(0):
        _reject()


class TokenPhase(str, Enum):
    READY = 'ready'
    REFRESHING = 'refreshing'
    PUBLISH_PENDING = 'publish_pending'
    RETRYABLE = 'retryable'
    BLOCKED = 'blocked'


class TokenFailure(str, Enum):
    TEMPORARY = 'temporary'
    INVALID_GRANT = 'invalid_grant'
    BINDING_MISMATCH = 'binding_mismatch'
    AMBIGUOUS = 'ambiguous'


@dataclass(frozen=True, slots=True, repr=False)
class GoogleTokenIdentity:
    household_id: UUID
    account_id: UUID
    client_id: str
    provider_subject: str
    approved_scopes: tuple[str, ...]

    def __post_init__(self):
        def check():
            _uuid(self.household_id); _uuid(self.account_id)
            _text(self.client_id, 512); _text(self.provider_subject, 255)
            scopes = self.approved_scopes
            if (type(scopes) is not tuple or not 1 <= len(scopes) <= 4
                    or any(type(s) is not str or s not in _SCOPES for s in scopes)
                    or scopes != tuple(sorted(set(scopes))) or 'openid' not in scopes
                    or not set(scopes) & {'https://www.googleapis.com/auth/calendar.readonly',
                                        'https://www.googleapis.com/auth/calendar.events.readonly'}):
                _reject('invalid_identity')
        _public_check(check)


@dataclass(frozen=True, slots=True, repr=False)
class PendingAccessPublication:
    operation_id: UUID
    reserved_access_version: int
    expected_registry_generation: int
    expected_registry_digest: str
    publication_digest: str | None = None

    def __post_init__(self):
        def check():
            _uuid(self.operation_id); _integer(self.reserved_access_version)
            _integer(self.expected_registry_generation); _hex(self.expected_registry_digest)
            if self.publication_digest is not None:
                _hex(self.publication_digest)
        _public_check(check)


@dataclass(frozen=True, slots=True, repr=False)
class GoogleTokenRecord:
    record_version: int
    identity: GoogleTokenIdentity
    refresh_token: SecretValue
    access_token: SecretValue | None = None
    issued_at: datetime | None = None
    expires_at: datetime | None = None
    phase: TokenPhase = TokenPhase.READY
    failure_kind: TokenFailure | None = None
    access_version_highwater: int = 0
    published_access_version: int = 0
    pending: PendingAccessPublication | None = None

    def __post_init__(self):
        def check():
            _integer(self.record_version); _token(self.refresh_token)
            if type(self.identity) is not GoogleTokenIdentity or type(self.phase) is not TokenPhase:
                _reject()
            replace(self.identity)
            _integer(self.access_version_highwater, 0); _integer(self.published_access_version, 0)
            if self.published_access_version > self.access_version_highwater:
                _reject()
            if self.access_token is None:
                if self.issued_at is not None or self.expires_at is not None:
                    _reject()
            else:
                _token(self.access_token); _utc(self.issued_at); _utc(self.expires_at)
                if not timedelta(0) < self.expires_at - self.issued_at <= timedelta(hours=2):
                    _reject()
            if self.pending is not None:
                if type(self.pending) is not PendingAccessPublication:
                    _reject()
                replace(self.pending)
                if not self.published_access_version < self.pending.reserved_access_version == self.access_version_highwater:
                    _reject()
            if self.phase in {TokenPhase.READY, TokenPhase.RETRYABLE} and self.pending is not None:
                _reject()
            if self.phase is TokenPhase.RETRYABLE:
                if self.failure_kind is not TokenFailure.TEMPORARY:
                    _reject()
            elif self.phase is TokenPhase.BLOCKED:
                if type(self.failure_kind) is not TokenFailure or self.failure_kind is TokenFailure.TEMPORARY:
                    _reject()
            elif self.failure_kind is not None:
                _reject()
            if self.phase in {TokenPhase.REFRESHING, TokenPhase.PUBLISH_PENDING}:
                if self.pending is None:
                    _reject()
                if self.phase is TokenPhase.REFRESHING and self.pending.publication_digest is not None:
                    _reject()
                if self.phase is TokenPhase.PUBLISH_PENDING and (self.pending.publication_digest is None or self.access_token is None):
                    _reject()
        _public_check(check)


def _identity(value):
    return {'household_id': str(value.household_id), 'account_id': str(value.account_id),
        'client_id': value.client_id, 'provider_subject': value.provider_subject,
        'approved_scopes': list(value.approved_scopes)}


def _time(value):
    return value.isoformat(timespec='microseconds').replace('+00:00', 'Z') if value is not None else None


def _payload(record):
    return {'record_version': record.record_version, 'identity': _identity(record.identity),
        'refresh_token': _b64(record.refresh_token.reveal()),
        'access_token': _b64(record.access_token.reveal()) if record.access_token else None,
        'issued_at': _time(record.issued_at), 'expires_at': _time(record.expires_at),
        'phase': record.phase.value, 'failure_kind': record.failure_kind.value if record.failure_kind else None,
        'access_version_highwater': record.access_version_highwater,
        'published_access_version': record.published_access_version,
        'pending': {'operation_id': str(record.pending.operation_id),
            'reserved_access_version': record.pending.reserved_access_version,
            'expected_registry_generation': record.pending.expected_registry_generation,
            'expected_registry_digest': record.pending.expected_registry_digest,
            'publication_digest': record.pending.publication_digest} if record.pending else None}


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False, separators=(',', ':')).encode('utf-8')


def _b64(value):
    return base64.b64encode(value).decode('ascii')


def _unb64(value, limit):
    if type(value) is not str or len(value) > 4 * ((limit + 2) // 3):
        _reject()
    raw = base64.b64decode(value, validate=True)
    if not raw or len(raw) > limit or _b64(raw) != value:
        _reject()
    return raw


def _decode_json(raw, limit):
    if type(raw) is not bytes or not 1 <= len(raw) <= limit:
        _reject()
    def pairs(items):
        result = {}
        for k, v in items:
            if k in result:
                _reject()
            result[k] = v
        return result
    def integer(text):
        if len(text) > 19:
            _reject()
        return int(text)
    def no_number(_):
        _reject()
    return json.loads(raw.decode('utf-8'), object_pairs_hook=pairs, parse_int=integer,
                      parse_float=no_number, parse_constant=no_number)


def _closed(value, keys):
    if type(value) is not dict or set(value) != set(keys):
        _reject()
    return value


def _record(value):
    _closed(value, ('record_version', 'identity', 'refresh_token', 'access_token', 'issued_at', 'expires_at',
        'phase', 'failure_kind', 'access_version_highwater', 'published_access_version', 'pending'))
    i = _closed(value['identity'], ('household_id', 'account_id', 'client_id', 'provider_subject', 'approved_scopes'))
    def uid(text):
        if type(text) is not str:
            _reject()
        result = UUID(text)
        if str(result) != text:
            _reject()
        return result
    if type(i['approved_scopes']) is not list:
        _reject()
    identity = GoogleTokenIdentity(uid(i['household_id']), uid(i['account_id']), i['client_id'],
                                   i['provider_subject'], tuple(i['approved_scopes']))
    pending = value['pending']
    if pending is not None:
        _closed(pending, ('operation_id', 'reserved_access_version', 'expected_registry_generation',
                          'expected_registry_digest', 'publication_digest'))
        pending = PendingAccessPublication(uid(pending['operation_id']), pending['reserved_access_version'],
            pending['expected_registry_generation'], pending['expected_registry_digest'], pending['publication_digest'])
    def instant(text):
        if text is None:
            return None
        if type(text) is not str or re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z', text) is None:
            _reject()
        return datetime.fromisoformat(text.replace('Z', '+00:00'))
    return GoogleTokenRecord(value['record_version'], identity, SecretValue(_unb64(value['refresh_token'], MAX_TOKEN)),
        SecretValue(_unb64(value['access_token'], MAX_TOKEN)) if value['access_token'] is not None else None,
        instant(value['issued_at']), instant(value['expires_at']), TokenPhase(value['phase']),
        TokenFailure(value['failure_kind']) if value['failure_kind'] is not None else None,
        value['access_version_highwater'], value['published_access_version'], pending)


def _aad(identity, version):
    return _json({'purpose': 'home-google-token-file-v1', 'schema_version': 1,
                  'identity': _identity(identity), 'record_version': version})


def _seal(record, key):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    replace(record)
    plain = _json(_payload(record))
    if len(plain) > MAX_PLAIN:
        _reject()
    nonce = os.urandom(12)
    encrypted = AESGCM(key.reveal()).encrypt(nonce, plain, _aad(record.identity, record.record_version))
    raw = _json({'schema_version': 1, 'record_version': record.record_version,
                 'nonce_base64': _b64(nonce), 'ciphertext_base64': _b64(encrypted)})
    if len(raw) > MAX_OUTER:
        _reject()
    return raw


def _unseal(raw, key, identity):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    data = _closed(_decode_json(raw, MAX_OUTER), ('schema_version', 'record_version', 'nonce_base64', 'ciphertext_base64'))
    if type(data['schema_version']) is not int or data['schema_version'] != 1:
        _reject()
    _integer(data['record_version'])
    nonce = _unb64(data['nonce_base64'], 12)
    if len(nonce) != 12:
        _reject()
    encrypted = _unb64(data['ciphertext_base64'], MAX_PLAIN + 16)
    plain = AESGCM(key.reveal()).decrypt(nonce, encrypted, _aad(identity, data['record_version']))
    record = _record(_decode_json(plain, MAX_PLAIN))
    if record.identity != identity or record.record_version != data['record_version']:
        _reject()
    return record


def _path(value):
    if (type(value) is not str or not 1 <= len(value.encode('utf-8')) <= 4096
            or not value.startswith('/') or value.startswith('//') or value == '/'
            or '\\' in value or any(c.isspace() or unicodedata.category(c) in {'Cc', 'Cf', 'Cs'} for c in value)):
        _reject('invalid_path')
    p = PurePosixPath(value)
    if str(p) != value or '..' in p.parts or len(p.parts) > 128:
        _reject('invalid_path')
    return p.parts[1:]


def _platform():
    if (sys.platform != 'linux' or any(not hasattr(os, name) for name in (
            'geteuid', 'getegid', 'O_NOFOLLOW', 'O_DIRECTORY', 'O_CLOEXEC', 'O_NONBLOCK', 'listxattr'))
            or os.geteuid() != 0 or os.getegid() != 10001):
        _reject('platform_unavailable')


def _stamp(fd, directory=False, private=False):
    s = os.fstat(fd); mode = stat.S_IMODE(s.st_mode)
    if (s.st_uid != 0 or not (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode))
            or mode & 0o7022 or private and (mode != (0o700 if directory else 0o600) or s.st_gid != 10001)
            or not directory and (s.st_nlink != 1 or mode & 0o111)
            or any(x in {'system.posix_acl_access', 'system.posix_acl_default'} for x in os.listxattr(fd))):
        _reject('unprotected')
    stable = (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid)
    return stable if directory else stable + (s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def _directories(path, owned):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
    parts = _path(path); fd = os.open('/', flags); owned.append(fd)
    stamps = [_stamp(fd, True)]
    for index, part in enumerate(parts):
        fd = os.open(part, flags, dir_fd=fd); owned.append(fd)
        stamps.append(_stamp(fd, True, index == len(parts) - 1))
    return fd, tuple(stamps)


def _flock(fd, acquire):
    import fcntl
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB if acquire else fcntl.LOCK_UN)


def _same_tokens(a, b):
    return (a.refresh_token.reveal() == b.refresh_token.reveal()
        and (a.access_token.reveal() if a.access_token else None) == (b.access_token.reveal() if b.access_token else None)
        and a.issued_at == b.issued_at and a.expires_at == b.expires_at)


def _transition(old, new):
    replace(new)
    if old is None:
        if (new.record_version != 1 or new.published_access_version != 0
                or new.phase not in {TokenPhase.READY, TokenPhase.PUBLISH_PENDING}
                or new.access_version_highwater != (1 if new.pending else 0)):
            _reject('transition')
        return
    if (new.identity != old.identity or new.record_version != old.record_version + 1
            or new.access_version_highwater < old.access_version_highwater
            or new.published_access_version < old.published_access_version):
        _reject('transition')
    if new.phase is TokenPhase.REFRESHING:
        if (old.phase not in {TokenPhase.READY, TokenPhase.RETRYABLE, TokenPhase.BLOCKED}
                or old.phase is TokenPhase.BLOCKED and old.failure_kind is not TokenFailure.AMBIGUOUS
                or old.pending is not None and new.pending.operation_id == old.pending.operation_id
                or new.access_version_highwater != old.access_version_highwater + 1
                or new.published_access_version != old.published_access_version or not _same_tokens(old, new)):
            _reject('transition')
    elif new.phase is TokenPhase.PUBLISH_PENDING:
        if old.phase is TokenPhase.REFRESHING:
            if (replace(new.pending, publication_digest=None) != old.pending
                    or new.access_version_highwater != old.access_version_highwater
                    or new.published_access_version != old.published_access_version):
                _reject('transition')
        elif (old.phase is not TokenPhase.BLOCKED or new.pending is None
                or not (new.access_version_highwater == old.access_version_highwater + 1
                        or new.pending == old.pending and _same_tokens(old, new))
                or new.published_access_version != old.published_access_version):
            _reject('transition')
    elif new.phase is TokenPhase.READY:
        if (old.phase is not TokenPhase.PUBLISH_PENDING or new.access_version_highwater != old.access_version_highwater
                or new.published_access_version != old.pending.reserved_access_version or not _same_tokens(old, new)):
            _reject('transition')
    elif new.phase in {TokenPhase.RETRYABLE, TokenPhase.BLOCKED}:
        if (old.phase not in {TokenPhase.READY, TokenPhase.REFRESHING, TokenPhase.PUBLISH_PENDING}
                or new.access_version_highwater != old.access_version_highwater
                or new.published_access_version != old.published_access_version or not _same_tokens(old, new)
                or new.pending is not None and new.pending != old.pending):
            _reject('transition')


class GoogleTokenFile:
    def __init__(self, fixed_directory: str, key_file: str, identity: GoogleTokenIdentity, *, enabled=False):
        def check():
            directory, key = _path(fixed_directory), _path(key_file)
            if type(enabled) is not bool or type(identity) is not GoogleTokenIdentity or key[:len(directory)] == directory:
                _reject('invalid_configuration')
            replace(identity)
        _public_check(check)
        self._directory, self._key_file, self._identity, self._enabled = fixed_directory, key_file, identity, enabled
        self._observed = None

    def locked(self):
        return LockedGoogleTokenFile(self)


class LockedGoogleTokenFile:
    def __init__(self, store):
        if type(store) is not GoogleTokenFile:
            raise TokenFileError('token_file.invalid_configuration')
        self._store, self._fds, self._key = store, [], None
        self._directory = self._lock = None
        self._stamps = None
        self._active = False

    def __enter__(self):
        return _public_check(self._enter)

    def _enter(self):
        try:
            if self._active or self._store._enabled is not True:
                _reject('disabled')
            _platform()
            self._directory, self._stamps = _directories(self._store._directory, self._fds)
            flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
            self._lock = os.open(_LOCK, flags, 0o600, dir_fd=self._directory); self._fds.append(self._lock)
            if _stamp(self._lock)[6] != 0:
                _reject('unprotected')
            _stamp(self._lock, private=True)
            try:
                _flock(self._lock, True)
            except BlockingIOError:
                _reject('locked')
            key = read_protected_linux_file(self._store._key_file, max_bytes=32)
            if type(key) is not bytes or len(key) != 32:
                _reject('invalid_key')
            self._key, self._active = SecretValue(key), True
            self._check()
            return self
        except BaseException:
            self._close()
            raise

    def _close(self):
        failed = False
        self._active = False; self._key = None
        if self._lock is not None:
            try:
                _flock(self._lock, False)
            except Exception:
                failed = True
        for fd in reversed(self._fds):
            try:
                os.close(fd)
            except Exception:
                failed = True
        self._fds = []; self._lock = self._directory = None
        return failed

    def __exit__(self, kind, value, trace):
        failed = self._close()
        if failed and kind is None:
            raise TokenFileError('token_file.cleanup_failed')
        return False

    def _check(self):
        if not self._active:
            _reject('closed_lease')
        _platform(); owned = []
        try:
            _, current = _directories(self._store._directory, owned)
            if current != self._stamps:
                _reject('changed')
            path = os.stat(_LOCK, dir_fd=self._directory, follow_symlinks=False)
            stamp = _stamp(self._lock, private=True)
            if (path.st_dev, path.st_ino, path.st_mode, path.st_uid, path.st_gid) != stamp[:5]:
                _reject('changed')
        finally:
            failed = False
            for fd in reversed(owned):
                try:
                    os.close(fd)
                except Exception:
                    failed = True
            if failed:
                _reject('unavailable')

    def _read(self):
        self._check()
        try:
            fd = os.open(_FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=self._directory)
        except FileNotFoundError:
            if self._store._observed is not None:
                _reject('changed')
            return None
        try:
            before = _stamp(fd, private=True); size = before[6]
            if not 1 <= size <= MAX_OUTER:
                _reject()
            parts, count = [], 0
            while True:
                part = os.read(fd, min(65536, MAX_OUTER + 1 - count))
                if not part:
                    break
                count += len(part)
                if count > MAX_OUTER:
                    _reject()
                parts.append(part)
            if count != size or _stamp(fd, private=True) != before:
                _reject('changed')
            path = os.stat(_FILE, dir_fd=self._directory, follow_symlinks=False)
            if (path.st_dev, path.st_ino) != before[:2]:
                _reject('changed')
            raw = b''.join(parts)
            record = _unseal(raw, self._key, self._store._identity)
            observed = (record.record_version, hashlib.sha256(raw).digest())
            old = self._store._observed
            if old is not None and (observed[0] < old[0] or observed[0] == old[0] and observed[1] != old[1]):
                _reject('changed')
            self._store._observed = observed
            self._check()
            return record
        finally:
            os.close(fd)

    def load(self):
        return _public_check(self._read)

    def replace(self, *, expected_record_version, next_record):
        return _public_check(lambda: self._replace(expected_record_version, next_record))

    def _replace(self, expected, record):
        if expected is not None:
            _integer(expected)
        if type(record) is not GoogleTokenRecord or record.identity != self._store._identity:
            _reject()
        current = self._read()
        if (current.record_version if current else None) != expected:
            _reject('conflict')
        _transition(current, record)
        raw = _seal(record, self._key)
        temporary = '.google-token-' + os.urandom(16).hex()
        fd = None; created = False; replacing = False; error = None
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=self._directory)
            created = True
            _stamp(fd, private=True); offset = 0
            while offset < len(raw):
                count = os.write(fd, raw[offset:])
                if not 0 < count <= len(raw) - offset:
                    _reject()
                offset += count
            os.fsync(fd); _stamp(fd, private=True); os.close(fd); fd = None
            self._check(); replacing = True
            os.replace(temporary, _FILE, src_dir_fd=self._directory, dst_dir_fd=self._directory)
            os.fsync(self._directory)
            self._check()
        except Exception:
            error = 'write_ambiguous' if replacing else 'unavailable'
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except Exception:
                    error = 'write_ambiguous' if replacing else 'unavailable'
            if created:
                try:
                    os.unlink(temporary, dir_fd=self._directory)
                except FileNotFoundError:
                    pass
                except Exception:
                    error = 'write_ambiguous' if replacing else 'unavailable'
        if error:
            _reject(error)
        verified = False
        try:
            checked = self._read()
            verified = checked is not None and _payload(checked) == _payload(record)
        except Exception:
            pass
        if not verified:
            _reject('write_ambiguous')

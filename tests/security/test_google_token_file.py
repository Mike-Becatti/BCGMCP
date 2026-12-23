"""Real AESGCM; in-memory POSIX metadata/I/O on Windows, not native proof."""
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
import base64
import json
import os as real_os
import posixpath
import stat
from types import SimpleNamespace
import traceback
import unittest
from unittest.mock import patch
from uuid import UUID

from home_mcp_server.security import google_token_file as tf
from home_mcp_server.security.contracts import SecretValue

KEY = b'k' * 32  # Public dummy key, never a provisioned credential.
NOW = datetime(2026, 12, 13, 12, tzinfo=timezone.utc)
SCOPES = tuple(sorted(('openid', 'https://www.googleapis.com/auth/calendar.events.readonly',
                       'https://www.googleapis.com/auth/calendar.calendarlist.readonly')))


def identity():
    return tf.GoogleTokenIdentity(UUID(int=1), UUID(int=2), 'public-client.apps.example.invalid', 'public-subject', SCOPES)


def record():
    return tf.GoogleTokenRecord(1, identity(), SecretValue(b'public-refresh-fixture'))


def refreshing(old, operation=1):
    return replace(old, record_version=old.record_version + 1, phase=tf.TokenPhase.REFRESHING,
        failure_kind=None, access_version_highwater=old.access_version_highwater + 1,
        pending=tf.PendingAccessPublication(UUID(int=operation), old.access_version_highwater + 1, 1, 'a' * 64))


def pending(old):
    return replace(old, record_version=old.record_version + 1, phase=tf.TokenPhase.PUBLISH_PENDING,
        refresh_token=SecretValue(b'public-rotated-refresh'), access_token=SecretValue(b'public-access-fixture'),
        issued_at=NOW, expires_at=NOW + timedelta(hours=1),
        pending=replace(old.pending, publication_digest='b' * 64))


@dataclass
class Node:
    ino: int
    mode: int
    uid: int = 0
    gid: int = 10001
    links: int = 1
    data: bytes = b''
    stamp: int = 1
    acl: bool = False


class FakePosix:
    O_RDONLY=1; O_RDWR=2; O_WRONLY=4; O_CREAT=8; O_EXCL=16
    O_NOFOLLOW=32; O_DIRECTORY=64; O_CLOEXEC=128; O_NONBLOCK=256

    def __init__(self):
        self.nodes={'/':Node(1,stat.S_IFDIR|0o755,gid=0), '/vault':Node(2,stat.S_IFDIR|0o700)}
        self.fds={};self.counter=20;self.locks={};self.uid=0;self.gid=10001
        self.fault=None;self.short_write=None;self.read_change=False;self.log=[]

    def geteuid(self):return self.uid
    def getegid(self):return self.gid
    def urandom(self,n):return real_os.urandom(n)
    def path(self,name,fd=None):return posixpath.join(self.fds[fd][0],name) if fd is not None else name
    def open(self,name,flags,mode=0o777,*,dir_fd=None):
        path=self.path(name,dir_fd);self.log.append(('open',path,flags));node=self.nodes.get(path)
        if node is not None and flags & self.O_EXCL:raise FileExistsError()
        if node is None:
            if not flags & self.O_CREAT:raise FileNotFoundError()
            self.counter+=1;node=Node(self.counter,stat.S_IFREG|mode);self.nodes[path]=node
        if flags & self.O_NOFOLLOW and stat.S_ISLNK(node.mode):raise OSError('synthetic symlink')
        if flags & self.O_DIRECTORY and not stat.S_ISDIR(node.mode):raise NotADirectoryError()
        self.counter+=1;fd=self.counter;self.fds[fd]=[path,node,0];return fd
    def info(self,node):
        return SimpleNamespace(st_dev=1,st_ino=node.ino,st_mode=node.mode,st_uid=node.uid,st_gid=node.gid,
            st_nlink=node.links,st_size=len(node.data),st_mtime_ns=node.stamp,st_ctime_ns=node.stamp)
    def fstat(self,fd):return self.info(self.fds[fd][1])
    def stat(self,name,*,dir_fd,follow_symlinks):return self.info(self.nodes[self.path(name,dir_fd)])
    def listxattr(self,fd):return ['system.posix_acl_access'] if self.fds[fd][1].acl else []
    def read(self,fd,n):
        value=self.fds[fd];out=value[1].data[value[2]:value[2]+n];value[2]+=len(out)
        if self.read_change:value[1].stamp+=1;self.read_change=False
        return out
    def write(self,fd,data):
        if self.fault=='write':raise OSError('PRIVATE_FILE_ERROR')
        n=min(len(data),self.short_write) if self.short_write is not None else len(data)
        value=self.fds[fd];node=value[1];node.data=node.data[:value[2]]+data[:n];value[2]+=n;node.stamp+=1;return n
    def fsync(self,fd):
        directory=stat.S_ISDIR(self.fds[fd][1].mode);self.log.append(('fsync','directory' if directory else 'file'))
        if self.fault==('dirfsync' if directory else 'filefsync'):raise OSError('PRIVATE_FSYNC_ERROR')
    def replace(self,old,new,*,src_dir_fd,dst_dir_fd):
        self.log.append(('replace',))
        if self.fault=='replace_before':raise OSError('PRIVATE_RENAME_ERROR')
        self.nodes[self.path(new,dst_dir_fd)]=self.nodes.pop(self.path(old,src_dir_fd))
        if self.fault=='corrupt_after_replace':self.nodes[self.path(new,dst_dir_fd)].data=b'bad ciphertext'
        if self.fault=='replace_after':raise OSError('PRIVATE_RENAME_ERROR')
    def unlink(self,name,*,dir_fd):
        path=self.path(name,dir_fd)
        if path not in self.nodes:raise FileNotFoundError()
        del self.nodes[path]
    def close(self,fd):
        self.log.append(('close',fd));self.fds.pop(fd)
    def flock(self,fd,acquire):
        ino=self.fds[fd][1].ino
        if acquire:
            if ino in self.locks and self.locks[ino]!=fd:raise BlockingIOError()
            self.locks[ino]=fd
        elif self.locks.get(ino)==fd:del self.locks[ino]


class TokenFileTests(unittest.TestCase):
    def setUp(self):
        self.fs=FakePosix()
        self.enterContext(patch.object(tf,'os',self.fs));self.enterContext(patch.object(tf.sys,'platform','linux'))
        self.reader=self.enterContext(patch.object(tf,'read_protected_linux_file',return_value=KEY))
        self.enterContext(patch.object(tf,'_flock',side_effect=lambda fd, acquire:self.fs.flock(fd, acquire)))
        self.socket=self.enterContext(patch('socket.socket.connect',side_effect=AssertionError('no network')))
        self.dns=self.enterContext(patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')))
        self.store=tf.GoogleTokenFile('/vault','/keys/google-key',identity(),enabled=True)

    def tearDown(self):
        self.socket.assert_not_called();self.dns.assert_not_called();self.assertFalse(self.fs.fds)

    def save(self,record):
        with self.store.locked() as lease:lease.replace(expected_record_version=record.record_version-1 if record.record_version>1 else None,next_record=record)

    def test_real_aesgcm_roundtrip_and_no_plaintext_file_or_repr(self):
        value=record();self.save(value)
        self.assertNotIn(value.refresh_token.reveal(),self.fs.nodes['/vault/google-token.json'].data)
        with self.store.locked() as lease:
            loaded=lease.load();self.assertEqual(loaded.refresh_token.reveal(),value.refresh_token.reveal())
        self.assertNotIn('public-refresh',repr(loaded));self.assertNotIn('public-subject',repr(loaded))
        self.reader.assert_called_with('/keys/google-key',max_bytes=32)

    def test_default_off_constructor_zero_io_platform_and_key_bounds(self):
        self.reader.reset_mock();self.fs.log=[]
        disabled=tf.GoogleTokenFile('/vault','/keys/google-key',identity())
        self.assertFalse(self.fs.log);self.reader.assert_not_called()
        with self.assertRaises(tf.TokenFileError):
            with disabled.locked():pass
        self.assertFalse(self.fs.log)
        for uid,gid in ((10001,10001),(0,0)):
            self.fs.uid,self.fs.gid=uid,gid
            with self.assertRaises(tf.TokenFileError):
                with self.store.locked():pass
        self.fs.uid,self.fs.gid=0,10001
        for key in (b'x'*31,b'x'*33):
            self.reader.return_value=key
            with self.assertRaises(tf.TokenFileError):
                with self.store.locked():pass
        self.reader.return_value=KEY

    def test_token_lifecycle_reservation_response_ack_and_no_version_reuse(self):
        first=record();self.save(first);claim=refreshing(first);self.save(claim)
        response=pending(claim);self.save(response)
        with self.store.locked() as lease:self.assertEqual(lease.load().refresh_token.reveal(),response.refresh_token.reveal())
        ready=replace(response,record_version=4,phase=tf.TokenPhase.READY,pending=None,published_access_version=1)
        self.save(ready)
        with self.assertRaises(tf.TokenFileError):self.save(ready)
        self.save(refreshing(ready,2))

    def test_explicit_temporary_retry_and_ambiguous_retry_not_invalid_grant(self):
        old=record();claim=refreshing(old)
        for kind in (tf.TokenFailure.TEMPORARY,tf.TokenFailure.AMBIGUOUS,tf.TokenFailure.INVALID_GRANT):
            blocked=replace(claim,record_version=3,phase=tf.TokenPhase.RETRYABLE if kind is tf.TokenFailure.TEMPORARY else tf.TokenPhase.BLOCKED,
                failure_kind=kind,pending=None if kind is tf.TokenFailure.TEMPORARY else claim.pending)
            tf._transition(claim,blocked)
            retry=refreshing(blocked,2)
            if kind is tf.TokenFailure.INVALID_GRANT:
                with self.assertRaises(Exception):tf._transition(blocked,retry)
            else:tf._transition(blocked,retry)
        with self.assertRaises(Exception):tf._transition(claim,replace(claim,record_version=3))

    def test_blocked_pending_resume_and_fresh_reconnect_metadata_only(self):
        claim=refreshing(record());response=pending(claim)
        blocked=replace(response,record_version=4,phase=tf.TokenPhase.BLOCKED,failure_kind=tf.TokenFailure.AMBIGUOUS)
        tf._transition(response,blocked)
        resumed=replace(blocked,record_version=5,phase=tf.TokenPhase.PUBLISH_PENDING,failure_kind=None)
        tf._transition(blocked,resumed)
        invalid=replace(claim,record_version=3,phase=tf.TokenPhase.BLOCKED,failure_kind=tf.TokenFailure.INVALID_GRANT)
        reconnect=replace(response,record_version=4,access_version_highwater=2,
            pending=replace(response.pending,operation_id=UUID(int=2),reserved_access_version=2))
        tf._transition(invalid,reconnect)

    def test_crypto_tamper_wrong_key_and_aad_identity_fields(self):
        raw=tf._seal(record(),SecretValue(KEY))
        for identity_value in (replace(identity(),client_id='different-client'),replace(identity(),provider_subject='different-sub'),
            replace(identity(),household_id=UUID(int=3)),replace(identity(),account_id=UUID(int=3)),
            replace(identity(),approved_scopes=tuple(sorted(('openid','https://www.googleapis.com/auth/calendar.readonly'))))):
            with self.assertRaises(Exception):tf._unseal(raw,SecretValue(KEY),identity_value)
        with self.assertRaises(Exception):tf._unseal(raw,SecretValue(b'z'*32),identity())
        data=json.loads(raw)
        for key,value in (('record_version',2),('nonce_base64',base64.b64encode(b'x'*12).decode()),('ciphertext_base64',base64.b64encode(b'x'*32).decode())):
            with self.assertRaises(Exception):tf._unseal(tf._json(dict(data,**{key:value})),SecretValue(KEY),identity())

    def test_closed_outer_strict_base64_types_and_limits(self):
        raw=tf._seal(record(),SecretValue(KEY));data=json.loads(raw)
        variants=(b'{}',b'{"schema_version":1,"schema_version":1}',b'{"x":NaN}',b'{"x":1.1}',b'x'*(tf.MAX_OUTER+1),
            tf._json(dict(data,extra='bad')),tf._json(dict(data,schema_version=True)),tf._json(dict(data,record_version=True)),
            tf._json(dict(data,nonce_base64=data['nonce_base64']+' ')),tf._json(dict(data,ciphertext_base64='====')))
        for bad in variants:
            with self.subTest(length=len(bad)),self.assertRaises(Exception):tf._unseal(bad,SecretValue(KEY),identity())

    def test_authenticated_plaintext_still_needs_closed_identity_and_state(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        good=tf._payload(record())
        def encode(payload):
            nonce=real_os.urandom(12);cipher=AESGCM(KEY).encrypt(nonce,tf._json(payload),tf._aad(identity(),1))
            return tf._json({'schema_version':1,'record_version':1,'nonce_base64':tf._b64(nonce),'ciphertext_base64':tf._b64(cipher)})
        for payload in (dict(good,unknown='private'),dict(good,phase='unknown'),dict(good,record_version=2),
                        dict(good,identity=dict(good['identity'],provider_subject='other'))):
            with self.assertRaises(Exception):tf._unseal(encode(payload),SecretValue(KEY),identity())

    def test_model_strict_types_scope_expiry_and_expired_record_retained(self):
        for scopes in (('openid',),tuple(sorted(('openid','https://www.googleapis.com/auth/calendar'))),SCOPES+SCOPES, list(SCOPES)):
            with self.assertRaises(tf.TokenFileError):replace(identity(),approved_scopes=scopes)
        for version in (True,0,-1,'1',1.0,tf.MAX_VERSION+1):
            with self.assertRaises(tf.TokenFileError):replace(record(),record_version=version)
        for token in (b'',b'x'*(tf.MAX_TOKEN+1),b'bad\nvalue'):
            if token:
                with self.assertRaises(tf.TokenFileError):replace(record(),refresh_token=SecretValue(token))
        for expires in (NOW,NOW+timedelta(hours=3)):
            with self.assertRaises(tf.TokenFileError):replace(record(),access_token=SecretValue(b'access'),issued_at=NOW,expires_at=expires)
        expired=replace(record(),access_token=SecretValue(b'access'),issued_at=NOW-timedelta(days=2),expires_at=NOW-timedelta(days=2)+timedelta(hours=1))
        self.save(expired)
        with self.store.locked() as lease:self.assertLess(lease.load().expires_at,NOW)

    def test_lock_contention_closed_lease_and_conflicting_expected_version(self):
        with self.store.locked() as first:
            with self.assertRaisesRegex(tf.TokenFileError,'locked'):
                with self.store.locked():pass
            self.assertIsNone(first.load());first.replace(expected_record_version=None,next_record=record())
            with self.assertRaisesRegex(tf.TokenFileError,'conflict'):first.replace(expected_record_version=None,next_record=record())
        with self.assertRaises(tf.TokenFileError):first.load()

    def test_private_owner_mode_acl_symlink_and_hardlink_denials(self):
        for attribute,value in (('mode',stat.S_IFDIR|0o750),('uid',1),('gid',1),('acl',True),('mode',stat.S_IFLNK|0o700)):
            before=replace(self.fs.nodes['/vault']);setattr(self.fs.nodes['/vault'],attribute,value)
            with self.assertRaises(tf.TokenFileError):
                with self.store.locked():pass
            self.fs.nodes['/vault']=before
        self.save(record())
        for attribute,value in (('links',2),('mode',stat.S_IFREG|0o640),('uid',1),('gid',1),('acl',True),('mode',stat.S_IFLNK|0o600)):
            before=replace(self.fs.nodes['/vault/google-token.json']);setattr(self.fs.nodes['/vault/google-token.json'],attribute,value)
            with self.assertRaises(tf.TokenFileError):
                with self.store.locked() as lease:lease.load()
            self.fs.nodes['/vault/google-token.json']=before

    def test_root_paths_reopen_changes_lock_inode_and_read_mutation(self):
        self.save(record())
        with self.store.locked() as lease:
            before=self.fs.nodes['/vault/google-token.lock'];self.fs.nodes['/vault/google-token.lock']=replace(before,ino=999)
            with self.assertRaises(tf.TokenFileError):lease.load()
            self.fs.nodes['/vault/google-token.lock']=before
            before=self.fs.nodes['/vault'];self.fs.nodes['/vault']=replace(before,ino=998)
            with self.assertRaises(tf.TokenFileError):lease.load()
            self.fs.nodes['/vault']=before
            self.fs.read_change=True
            with self.assertRaises(tf.TokenFileError):lease.load()

    def test_atomic_write_order_short_writes_and_pre_effect_failures(self):
        self.fs.short_write=7;self.save(record());self.assertIn(('fsync','file'),self.fs.log)
        self.assertLess(self.fs.log.index(('fsync','file')),self.fs.log.index(('replace',)))
        self.assertLess(self.fs.log.index(('replace',)),self.fs.log.index(('fsync','directory')))
        for fault in ('write','filefsync'):
            self.fs.fault=fault
            with self.assertRaises(tf.TokenFileError):self.save(refreshing(record()))
            self.fs.fault=None
            with self.store.locked() as lease:self.assertEqual(lease.load().record_version,1)
            self.assertFalse(any('/.google-token-' in name for name in self.fs.nodes))

    def test_exclusive_temp_collision_never_deletes_preexisting_file(self):
        raw=b'z'*16;name='/vault/.google-token-'+raw.hex()
        self.fs.nodes[name]=Node(900,stat.S_IFREG|0o600,data=b'preexisting')
        original=self.fs.urandom
        self.fs.urandom=lambda n:raw if n==16 else original(n)
        with self.assertRaises(tf.TokenFileError):self.save(record())
        self.assertEqual(self.fs.nodes[name].data,b'preexisting')

    def test_zero_write_preserves_old_record_and_key_error_has_no_raw_cause(self):
        self.fs.short_write=0
        with self.assertRaises(tf.TokenFileError):self.save(record())
        self.assertNotIn('/vault/google-token.json',self.fs.nodes)
        self.reader.side_effect=OSError('PRIVATE_KEY_PATH_AND_BODY')
        try:
            with self.store.locked():pass
        except tf.TokenFileError as error:
            self.assertIsNone(error.__cause__);self.assertIsNone(error.__context__)
            rendered=''.join(traceback.TracebackException.from_exception(error,capture_locals=True).format())
        self.assertNotIn('PRIVATE_KEY_PATH_AND_BODY',rendered)

    def test_post_rename_uncertainty_recovered_without_retry_or_rollback(self):
        for fault in ('replace_after','dirfsync','corrupt_after_replace'):
            self.fs=FakePosix();tf.os=self.fs;self.store=tf.GoogleTokenFile('/vault','/keys/google-key',identity(),enabled=True)
            self.fs.fault=fault
            with self.assertRaisesRegex(tf.TokenFileError,'write_ambiguous'):self.save(record())
            self.fs.fault=None
            if fault!='corrupt_after_replace':
                with self.store.locked() as lease:self.assertEqual(lease.load().record_version,1)

    def test_in_process_rollback_missing_and_same_version_overwrite_fail(self):
        self.save(record());old=self.fs.nodes['/vault/google-token.json'].data;self.save(refreshing(record()))
        node=self.fs.nodes['/vault/google-token.json'];current=node.data;node.data=old;node.stamp+=1
        with self.assertRaises(tf.TokenFileError):
            with self.store.locked() as lease:lease.load()
        node.data=current;node.stamp+=1
        with self.store.locked() as lease:self.assertEqual(lease.load().record_version,2)
        node.data=tf._seal(refreshing(record()),SecretValue(KEY));node.stamp+=1
        with self.assertRaises(tf.TokenFileError):
            with self.store.locked() as lease:lease.load()
        del self.fs.nodes['/vault/google-token.json']
        with self.assertRaises(tf.TokenFileError):
            with self.store.locked() as lease:lease.load()

    def test_public_error_cause_context_and_sensitive_helpers_redacted(self):
        self.save(record());self.fs.nodes['/vault/google-token.json'].data=b'PRIVATE_CIPHER_MARKER'
        def run():
            try:
                with self.store.locked() as lease:lease.load()
            except tf.TokenFileError as error:
                self.assertIsNone(error.__cause__);self.assertIsNone(error.__context__)
                return ''.join(traceback.TracebackException.from_exception(error,capture_locals=True).format())
            self.fail()
        rendered=run()
        self.assertNotIn('PRIVATE_CIPHER_MARKER',rendered);self.assertNotIn('public-refresh-fixture',rendered)

    def test_fixed_path_no_uid_or_keyring_knobs(self):
        for path in ('relative','/','//vault','/vault/../x','/vault/','/vault with spaces'):
            with self.assertRaises(tf.TokenFileError):tf.GoogleTokenFile(path,'/keys/google-key',identity())
        with self.assertRaises(tf.TokenFileError):tf.GoogleTokenFile('/vault','/vault/key',identity())
        with self.assertRaises(TypeError):tf.GoogleTokenFile('/vault','/keys/key',identity(),uid=0)

    def test_phase_pending_and_counter_invariants_are_closed(self):
        first=record();claim=refreshing(first);response=pending(claim)
        invalid=(dict(phase=tf.TokenPhase.REFRESHING),dict(published_access_version=1),
            dict(phase='ready'),dict(failure_kind=tf.TokenFailure.TEMPORARY),
            dict(phase=tf.TokenPhase.RETRYABLE),dict(access_version_highwater=True))
        for fields in invalid:
            with self.subTest(fields=tuple(fields)),self.assertRaises(tf.TokenFileError):replace(first,**fields)
        for fields in (dict(pending=None),dict(pending=replace(claim.pending,publication_digest='c'*64)),
                       dict(published_access_version=1),dict(access_version_highwater=2)):
            with self.assertRaises(tf.TokenFileError):replace(claim,**fields)
        with self.assertRaises(tf.TokenFileError):replace(response,pending=claim.pending)
        for version in (True,0,tf.MAX_VERSION+1):
            with self.assertRaises(tf.TokenFileError):replace(claim.pending,reserved_access_version=version)
        for digest in ('A'*64,'a'*63,'g'*64):
            with self.assertRaises(tf.TokenFileError):replace(claim.pending,expected_registry_digest=digest)
        with self.assertRaises(tf.TokenFileError):replace(claim.pending,operation_id=UUID(int=0))
        with self.assertRaises(Exception):tf._transition(None,replace(response,record_version=1,access_version_highwater=2,
            pending=replace(response.pending,reserved_access_version=2)))


if __name__=='__main__':unittest.main()

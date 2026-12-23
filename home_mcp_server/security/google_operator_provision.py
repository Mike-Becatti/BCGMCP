"""Fixed-path local storage bootstrap. No OAuth or grant authority."""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
import re
import stat
import sys

from .contracts import SecretValue
from .protected_files import read_protected_linux_file
from ..source_read_registry import ReadSpecDocument, decode_read_spec_document, encode_read_spec_document

_PRIVATE = '/operator-private'
_KEY = '/operator-key'
_SOURCES = '/source-read'
_INPUT = '/operator-input/desktop-client.json'
_MAX_CLIENT = 32768


class OperatorProvisionError(PermissionError):
    """Fixed code without paths, credential values or chained raw errors."""


@dataclass(frozen=True, slots=True)
class OperatorStorageReceipt:
    key_ready: bool
    client_ready: bool
    registry_ready: bool


def _fail():
    raise OperatorProvisionError('google_operator.bootstrap_failed')


def _platform():
    if (sys.platform!='linux' or any(not hasattr(os,name) for name in (
            'geteuid','getegid','O_NOFOLLOW','O_DIRECTORY','O_CLOEXEC','O_NONBLOCK',
            'listxattr','scandir','fchmod','fchown','fstatvfs','ST_RDONLY','lseek','SEEK_SET'))
            or not callable(os.fstatvfs) or not callable(os.lseek)
            or type(os.ST_RDONLY) is not int or os.ST_RDONLY<=0
            or type(os.SEEK_SET) is not int or os.SEEK_SET!=0
            or os.geteuid()!=0 or os.getegid()!=10001):
        _fail()


def _stamp(fd,*,directory):
    s=os.fstat(fd);mode=stat.S_IMODE(s.st_mode)
    if (s.st_uid!=0 or mode & 0o7022
            or not (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode))
            or not directory and (s.st_nlink!=1 or mode & 0o111)
            or any(x in {'system.posix_acl_access','system.posix_acl_default'} for x in os.listxattr(fd))):
        _fail()
    return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid)


def _open_directory(name,parent,owned):
    fd=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=parent)
    owned.append(fd);_stamp(fd,directory=True)
    return fd


def _empty(fd):
    with os.scandir(fd) as entries:
        return next(entries,None) is None


def _root(name,parent,owned):
    # Mount roots MUST already exist: no creation on an unmounted root fallback.
    fd=_open_directory(name,parent,owned);s=os.fstat(fd);mode=stat.S_IMODE(s.st_mode)
    if s.st_gid!=10001 or mode!=0o750:
        if mode not in {0o700,0o750,0o755} or not _empty(fd):
            _fail()
        # Owner may select its own effective group; no CAP_CHOWN/UID change.
        os.fchown(fd,-1,10001);os.fchmod(fd,0o750);os.fsync(fd)
    _stamp(fd,directory=True)
    s=os.fstat(fd)
    if s.st_gid!=10001 or stat.S_IMODE(s.st_mode)!=0o750:
        _fail()
    return fd


def _child(name,parent,mode,owned):
    created=False
    try:
        os.stat(name,dir_fd=parent,follow_symlinks=False)
    except FileNotFoundError:
        os.mkdir(name,mode,dir_fd=parent);created=True
    fd=_open_directory(name,parent,owned);s=os.fstat(fd)
    if created:
        os.fchmod(fd,mode);os.fsync(fd);os.fsync(parent);s=os.fstat(fd)
    if s.st_gid!=10001 or stat.S_IMODE(s.st_mode)!=mode:
        _fail()
    return fd


def _exists(parent,name):
    try:
        os.stat(name,dir_fd=parent,follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False


def _protected(parent,name,path,maximum):
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=parent)
    try:
        before=_stamp(fd,directory=False);s=os.fstat(fd)
        if s.st_gid!=10001 or stat.S_IMODE(s.st_mode)!=0o440:
            _fail()
        raw=read_protected_linux_file(path,max_bytes=maximum)
        current=os.stat(name,dir_fd=parent,follow_symlinks=False)
        if (current.st_dev,current.st_ino)!=before[:2] or _stamp(fd,directory=False)!=before:
            _fail()
        return raw
    finally:
        os.close(fd)


def _client(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=_MAX_CLIENT:
        _fail()
    def pairs(items):
        value={}
        for key,item in items:
            if key in value:
                _fail()
            value[key]=item
        return value
    def no_number(_):
        _fail()
    value=json.loads(raw.decode('utf-8'),object_pairs_hook=pairs,parse_int=no_number,
                     parse_float=no_number,parse_constant=no_number)
    if type(value) is not dict or set(value)!={'installed'}:
        _fail()
    item=value['installed'];required={'client_id','client_secret','auth_uri','token_uri','redirect_uris'}
    if type(item) is not dict or not required<=set(item) or set(item)-required-{'project_id','auth_provider_x509_cert_url'}:
        _fail()
    if (type(item['client_id']) is not str or len(item['client_id'])>256
            or re.fullmatch(r'[A-Za-z0-9_-]+\.apps\.googleusercontent\.com',item['client_id']) is None
            or type(item['client_secret']) is not str or not 1<=len(item['client_secret'])<=4096
            or any(not 33<=ord(c)<=126 for c in item['client_secret'])
            or item['auth_uri'] not in {'https://accounts.google.com/o/oauth2/auth','https://accounts.google.com/o/oauth2/v2/auth'}
            or item['token_uri']!='https://oauth2.googleapis.com/token'
            or 'auth_provider_x509_cert_url' in item and item['auth_provider_x509_cert_url']!='https://www.googleapis.com/oauth2/v1/certs'):
        _fail()
    if 'project_id' in item and (type(item['project_id']) is not str
            or re.fullmatch('[a-z][a-z0-9-]{4,62}',item['project_id']) is None):
        _fail()
    redirects=item['redirect_uris']
    if (type(redirects) is not list or not 1<=len(redirects)<=3
            or any(type(v) is not str or v not in {'http://localhost','http://127.0.0.1'} for v in redirects)
            or len(set(redirects))!=len(redirects)):
        _fail()
    return item


def _incoming(parent,owned):
    try:
        folder=_open_directory('operator-input',parent,owned)
    except FileNotFoundError:
        return None
    if not _exists(folder,'desktop-client.json'):
        return None
    fd=os.open('desktop-client.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,dir_fd=folder)
    owned.append(fd);before=os.fstat(fd)
    # This ONE file is untrusted RO transport, not protected Linux storage.
    # NTFS projected uid/gid/mode/ACL are not authority. The parent stays strict.
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink!=1
            or not 1<=before.st_size<=_MAX_CLIENT
            or not os.fstatvfs(fd).f_flag & os.ST_RDONLY):
        _fail()
    names=('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
    def observation(value):
        return tuple(getattr(value,name) for name in names)
    def read_once():
        parts=[];size=0
        while True:
            part=os.read(fd,min(65536,_MAX_CLIENT+1-size))
            if not part:
                break
            size+=len(part)
            if size>_MAX_CLIENT:
                _fail()
            parts.append(part)
        if size!=before.st_size:
            _fail()
        return b''.join(parts)
    raw=read_once()
    if (observation(os.fstat(fd))!=observation(before)
            or not os.fstatvfs(fd).f_flag & os.ST_RDONLY
            or os.lseek(fd,0,os.SEEK_SET)!=0):
        _fail()
    if read_once()!=raw:
        _fail()
    after=os.fstat(fd);path=os.stat('desktop-client.json',dir_fd=folder,follow_symlinks=False)
    if (observation(before)!=observation(after) or not os.fstatvfs(fd).f_flag & os.ST_RDONLY
            or (path.st_dev,path.st_ino)!=(after.st_dev,after.st_ino)):
        _fail()
    _client(raw)
    return raw


def _write_new(parent,name,raw):
    # Never unlink/repair/overwrite a partial file. Explicit rerun must validate it.
    fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK,
               0o440,dir_fd=parent)
    try:
        os.fchmod(fd,0o440);_stamp(fd,directory=False);s=os.fstat(fd)
        if s.st_gid!=10001 or stat.S_IMODE(s.st_mode)!=0o440:
            _fail()
        offset=0
        while offset<len(raw):
            count=os.write(fd,raw[offset:])
            if type(count) is not int or not 0<count<=len(raw)-offset:
                _fail()
            offset+=count
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(parent)


def _provision():
    _platform();owned=[];failure=False
    try:
        root=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        owned.append(root);_stamp(root,directory=True)
        private=_root('operator-private',root,owned);keyroot=_root('operator-key',root,owned)
        sources=_root('source-read',root,owned)
        tokens=_child('tokens',private,0o700,owned);access=_child('access',sources,0o750,owned)
        # Validate both possible client inputs before generating any key.
        incoming=_incoming(root,owned)
        client_path=_PRIVATE+'/desktop-client.json'
        existing=_protected(private,'desktop-client.json',client_path,_MAX_CLIENT) if _exists(private,'desktop-client.json') else None
        if existing is not None:
            configured=_client(existing)
            if incoming is not None and _client(incoming)!=configured:
                _fail()
        elif incoming is None:
            _fail()
        intended_client=_client(existing if existing is not None else incoming)
        registry_path=_SOURCES+'/specs.json';registry_exists=_exists(sources,'specs.json')
        if registry_exists:
            decode_read_spec_document(_protected(sources,'specs.json',registry_path,1_048_576))
        key_path=_KEY+'/token-key'
        key_exists=_exists(keyroot,'token-key')
        # Absence alongside surviving encrypted state is recovery, not bootstrap.
        if (not key_exists and not _empty(tokens)
                or not registry_exists and (not _empty(tokens) or not _empty(access))):
            _fail()
        if key_exists:
            key=SecretValue(_protected(keyroot,'token-key',key_path,32))
            if len(key.reveal())!=32:
                _fail()
        else:
            generated=os.urandom(32)
            if type(generated) is not bytes or len(generated)!=32:
                _fail()
            key=SecretValue(generated);_write_new(keyroot,'token-key',key.reveal())
            if read_protected_linux_file(key_path,max_bytes=32)!=key.reveal():
                _fail()
        if existing is None:
            _write_new(private,'desktop-client.json',incoming)
            if read_protected_linux_file(client_path,max_bytes=_MAX_CLIENT)!=incoming:
                _fail()
        if not registry_exists:
            initial=encode_read_spec_document(ReadSpecDocument(1,()))
            _write_new(sources,'specs.json',initial)
            if read_protected_linux_file(registry_path,max_bytes=1_048_576)!=initial:
                _fail()
        # Fresh public readbacks and inode-bound directory checks before success.
        if _protected(keyroot,'token-key',key_path,32)!=key.reveal():
            _fail()
        if _client(_protected(private,'desktop-client.json',client_path,_MAX_CLIENT))!=intended_client:
            _fail()
        decode_read_spec_document(_protected(sources,'specs.json',registry_path,1_048_576))
        for name,fd in (('operator-private',private),('operator-key',keyroot),('source-read',sources)):
            path=os.stat(name,dir_fd=root,follow_symlinks=False);s=os.fstat(fd)
            if (path.st_dev,path.st_ino)!=(s.st_dev,s.st_ino) or s.st_gid!=10001 or stat.S_IMODE(s.st_mode)!=0o750:
                _fail()
            _stamp(fd,directory=True)
    finally:
        for fd in reversed(owned):
            try:
                os.close(fd)
            except Exception:
                failure=True
        if failure:
            _fail()
    return OperatorStorageReceipt(True,True,True)


def provision_google_operator_storage(*,enabled:bool=False)->OperatorStorageReceipt:
    """Fixed operator paths only. Default off; no secret values in the receipt."""
    try:
        if type(enabled) is not bool or enabled is not True:
            _fail()
        return _provision()
    except Exception:
        pass
    raise OperatorProvisionError('google_operator.bootstrap_failed')

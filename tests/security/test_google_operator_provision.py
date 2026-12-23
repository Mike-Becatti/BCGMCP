"""Fixed public dummy storage; real protected reader/AESGCM, modeled POSIX FD."""
from dataclasses import asdict, replace
import json
import posixpath
import stat
from types import SimpleNamespace
import traceback
import unittest
from unittest.mock import patch
from uuid import UUID

from home_mcp_server.security import google_operator_provision as gp, protected_files as pf, google_token_file as tf
from home_mcp_server.security.contracts import SecretValue
from home_mcp_server.source_read_registry import ReadSpecDocument, encode_read_spec_document, decode_read_spec_document
from .test_google_token_file import FakePosix, Node, identity
from tests.test_source_read_bindings import fixture


def client():
    return {'installed':{'client_id':'public-client.apps.googleusercontent.com','client_secret':'public-desktop-fixture',
        'project_id':'public-project','auth_uri':'https://accounts.google.com/o/oauth2/auth',
        'token_uri':'https://oauth2.googleapis.com/token','auth_provider_x509_cert_url':'https://www.googleapis.com/oauth2/v1/certs',
        'redirect_uris':['http://localhost']}}


class Entries:
    def __init__(self,values):self.values=iter(values)
    def __enter__(self):return self
    def __exit__(self,*args):return False
    def __iter__(self):return self
    def __next__(self):return next(self.values)


class OperatorPosix(FakePosix):
    ST_RDONLY=1
    SEEK_SET=0
    def __init__(self):
        super().__init__();del self.nodes['/vault']
        for index,path in enumerate(('/operator-private','/operator-key','/source-read','/operator-input'),100):
            self.nodes[path]=Node(index,stat.S_IFDIR|0o755,gid=0)
        self.nodes['/operator-input/desktop-client.json']=Node(200,stat.S_IFREG|0o644,gid=0,data=json.dumps(client()).encode())
        self.random_calls=[];self.input_readonly=True
    def fstatvfs(self,fd):
        path=self.fds[fd][0];flags=self.ST_RDONLY if path=='/operator-input/desktop-client.json' and self.input_readonly else 0
        self.log.append(('fstatvfs',path,flags))
        return SimpleNamespace(f_flag=flags)
    def lseek(self,fd,offset,whence):
        assert offset==0 and whence==self.SEEK_SET
        self.fds[fd][2]=0
        self.log.append(('lseek',self.fds[fd][0]))
        return 0
    def stat(self,name,*,dir_fd,follow_symlinks):
        path=self.path(name,dir_fd)
        if path not in self.nodes:raise FileNotFoundError()
        return self.info(self.nodes[path])
    def scandir(self,fd):
        prefix=self.fds[fd][0]+'/'
        return Entries(p for p in self.nodes if p.startswith(prefix))
    def mkdir(self,name,mode,*,dir_fd):
        path=self.path(name,dir_fd)
        if path in self.nodes:raise FileExistsError()
        self.counter+=1;self.nodes[path]=Node(self.counter,stat.S_IFDIR|mode)
        self.log.append(('mkdir',path,mode))
    def fchmod(self,fd,mode):
        node=self.fds[fd][1];node.mode=stat.S_IFMT(node.mode)|mode;node.stamp+=1
        self.log.append(('fchmod',self.fds[fd][0],mode))
    def fchown(self,fd,uid,gid):
        assert uid==-1 and gid==10001 and self.uid==0 and self.gid==10001
        node=self.fds[fd][1];node.gid=gid;node.stamp+=1
        self.log.append(('fchown',self.fds[fd][0],uid,gid))
    def urandom(self,n):
        self.random_calls.append(n);return super().urandom(n)
    def write(self,fd,data):
        self.log.append(('data_write',self.fds[fd][0]))
        return super().write(fd,data)


class OperatorProvisionTests(unittest.TestCase):
    def setUp(self):
        self.fs=OperatorPosix()
        for module in (gp,pf,tf):self.enterContext(patch.object(module,'os',self.fs))
        self.enterContext(patch.object(gp.sys,'platform','linux'))
        self.enterContext(patch.object(tf,'_flock',side_effect=self.fs.flock))
        self.socket=self.enterContext(patch('socket.socket.connect',side_effect=AssertionError('no network')))
        self.dns=self.enterContext(patch('socket.getaddrinfo',side_effect=AssertionError('no DNS')))
    def tearDown(self):
        self.socket.assert_not_called();self.dns.assert_not_called();self.assertFalse(self.fs.fds)
    def provision(self):return gp.provision_google_operator_storage(enabled=True)
    def input(self,value):self.fs.nodes['/operator-input/desktop-client.json'].data=json.dumps(value).encode()
    def content(self):return {p:n.data for p,n in self.fs.nodes.items() if stat.S_ISREG(n.mode)}

    def test_fixed_profile_bootstrap_modes_public_reader_and_empty_registry(self):
        receipt=self.provision();self.assertEqual(asdict(receipt),{'key_ready':True,'client_ready':True,'registry_ready':True})
        for path,mode in (('/operator-private',0o750),('/operator-key',0o750),('/source-read',0o750),
                          ('/operator-private/tokens',0o700),('/source-read/access',0o750),
                          ('/operator-key/token-key',0o440),('/operator-private/desktop-client.json',0o440),('/source-read/specs.json',0o440)):
            node=self.fs.nodes[path];self.assertEqual((node.uid,node.gid,stat.S_IMODE(node.mode)),(0,10001,mode))
        self.assertEqual(len(pf.read_protected_linux_file('/operator-key/token-key',max_bytes=32)),32)
        self.assertEqual(decode_read_spec_document(self.fs.nodes['/source-read/specs.json'].data),ReadSpecDocument(1,()))
        self.assertEqual(self.fs.random_calls,[32])
        self.assertEqual(self.fs.nodes['/operator-private/desktop-client.json'].data,self.fs.nodes['/operator-input/desktop-client.json'].data)
        first_write=next(i for i,x in enumerate(self.fs.log) if x[0]=='data_write')
        for root in ('/operator-private','/operator-key','/source-read'):
            self.assertLess(self.fs.log.index(('fchown',root,-1,10001)),first_write)
        self.assertLess(self.fs.log.index(('fchmod','/operator-key/token-key',0o440)),
                        self.fs.log.index(('data_write','/operator-key/token-key')))

    def test_default_off_strict_bool_and_wrong_identity_zero_io(self):
        for value in (False,None,0,1,'true'):
            with self.assertRaises(gp.OperatorProvisionError):gp.provision_google_operator_storage(enabled=value)
        self.assertFalse(self.fs.log)
        for uid,gid in ((10001,10001),(0,0)):
            self.fs.uid,self.fs.gid=uid,gid
            with self.assertRaises(gp.OperatorProvisionError):self.provision()
        self.assertFalse(self.fs.log);self.fs.uid,self.fs.gid=0,10001
        with patch.object(gp.sys,'platform','win32'),self.assertRaises(gp.OperatorProvisionError):self.provision()

    def test_repeat_reuses_bytes_and_omitted_input_without_new_key_or_repairs(self):
        self.provision();before=self.content();self.fs.log=[];self.fs.random_calls=[]
        del self.fs.nodes['/operator-input/desktop-client.json'];before.pop('/operator-input/desktop-client.json')
        self.provision();self.assertEqual(self.content(),before);self.assertFalse(self.fs.random_calls)
        self.assertFalse(any(x[0] in {'fchmod','fchown','mkdir'} for x in self.fs.log))

    def test_existing_registry_foreign_inactive_bytes_and_token_data_untouched(self):
        self.provision();spec=fixture()
        raw=encode_read_spec_document(ReadSpecDocument(7,(spec,)))
        self.fs.nodes['/source-read/specs.json'].data=raw
        self.fs.nodes['/operator-private/tokens/google-token.json']=Node(300,stat.S_IFREG|0o600,data=b'public-existing-encrypted-state')
        before=self.content();self.provision();self.assertEqual(self.content(),before)

    def test_generated_dummy_key_works_with_real_aesgcm_actual_token_lease(self):
        self.provision();store=tf.GoogleTokenFile('/operator-private/tokens','/operator-key/token-key',identity(),enabled=True)
        record=tf.GoogleTokenRecord(1,identity(),SecretValue(b'public-refresh'))
        with store.locked() as lease:
            lease.replace(expected_record_version=None,next_record=record)
            self.assertEqual(lease.load().refresh_token.reveal(),b'public-refresh')
        self.assertNotIn(b'public-refresh',self.fs.nodes['/operator-private/tokens/google-token.json'].data)

    def test_existing_wrong_root_nonempty_never_repaired(self):
        self.fs.nodes['/operator-key/unrelated']=Node(301,stat.S_IFREG|0o440,data=b'public-existing')
        before=replace(self.fs.nodes['/operator-key'])
        with self.assertRaises(gp.OperatorProvisionError):self.provision()
        self.assertEqual(self.fs.nodes['/operator-key'],before)
        self.assertFalse(any(x[0]=='fchown' and x[1]=='/operator-key' for x in self.fs.log))

    def test_missing_mount_root_no_root_filesystem_fallback(self):
        del self.fs.nodes['/operator-key']
        with self.assertRaises(gp.OperatorProvisionError):self.provision()
        self.assertNotIn('/operator-key',self.fs.nodes)

    def test_directory_symlink_acl_worldwrite_owner_and_existing_child_fail(self):
        for attr,value in (('mode',stat.S_IFLNK|0o755),('mode',stat.S_IFDIR|0o777),('uid',9),('acl',True)):
            old=replace(self.fs.nodes['/operator-private']);setattr(self.fs.nodes['/operator-private'],attr,value)
            with self.assertRaises(gp.OperatorProvisionError):self.provision()
            self.fs.nodes['/operator-private']=old
        self.fs.nodes['/operator-private/tokens']=Node(302,stat.S_IFDIR|0o750)
        with self.assertRaises(gp.OperatorProvisionError):self.provision()
        self.assertEqual(stat.S_IMODE(self.fs.nodes['/operator-private/tokens'].mode),0o750)

    def test_existing_key_size_mode_link_acl_reject_without_overwrite(self):
        self.provision();path='/operator-key/token-key';good=replace(self.fs.nodes[path])
        for attr,value in (('data',b'k'*31),('data',b'k'*33),('mode',stat.S_IFREG|0o640),('links',2),('acl',True),('mode',stat.S_IFLNK|0o440)):
            self.fs.nodes[path]=replace(good);setattr(self.fs.nodes[path],attr,value);before=replace(self.fs.nodes[path])
            with self.assertRaises(gp.OperatorProvisionError):self.provision()
            self.assertEqual(self.fs.nodes[path],before)

    def test_invalid_client_web_endpoint_redirect_extras_before_key_generation(self):
        variants=[{'web':client()['installed']}]
        for key,value in (('token_uri','https://public.example.invalid/token'),('auth_uri','https://public.example.invalid/auth'),
                          ('auth_provider_x509_cert_url','https://public.example.invalid/certs'),('redirect_uris',['https://public.example.invalid/callback']),
                          ('redirect_uris',['http://127.0.0.1:8765/callback']),('client_secret','bad\nsecret'),('extra','public')):
            x=client();x['installed'][key]=value;variants.append(x)
        for value in variants:
            self.input(value)
            with self.assertRaises(gp.OperatorProvisionError):self.provision()
            self.assertNotIn('/operator-key/token-key',self.fs.nodes)
        self.assertFalse(self.fs.random_calls)

    def test_downloaded_localhost_metadata_not_callback_selector_and_optional_metadata(self):
        x=client();del x['installed']['project_id'];del x['installed']['auth_provider_x509_cert_url'];self.input(x)
        self.provision();self.assertEqual(json.loads(self.fs.nodes['/operator-private/desktop-client.json'].data),x)
        self.assertEqual(x['installed']['redirect_uris'],['http://localhost'])

    def test_client_closed_duplicate_float_nonfinite_bad_utf8_and_size(self):
        for raw in (b'{"installed":{},"installed":{}}',b'{"installed":NaN}',b'{"installed":1.5}',b'\xff',b'x'*65537):
            self.fs.nodes['/operator-input/desktop-client.json'].data=raw
            with self.assertRaises(gp.OperatorProvisionError):self.provision()
            self.assertNotIn('/operator-key/token-key',self.fs.nodes)

    def test_incompatible_existing_client_not_overwritten_and_equivalent_whitespace_reused(self):
        self.provision();old=self.fs.nodes['/operator-private/desktop-client.json'].data
        self.fs.nodes['/operator-input/desktop-client.json'].data=json.dumps(client(),indent=2).encode()
        self.provision();self.assertEqual(self.fs.nodes['/operator-private/desktop-client.json'].data,old)
        changed=client();changed['installed']['client_secret']='other-public-secret';self.input(changed)
        with self.assertRaises(gp.OperatorProvisionError):self.provision()
        self.assertEqual(self.fs.nodes['/operator-private/desktop-client.json'].data,old)

    def test_malformed_existing_registry_blocks_new_key_no_repair(self):
        node=self.fs.nodes['/source-read'];node.gid=10001;node.mode=stat.S_IFDIR|0o750
        self.fs.nodes['/source-read/specs.json']=Node(303,stat.S_IFREG|0o440,data=b'public-invalid-registry')
        with self.assertRaises(gp.OperatorProvisionError):self.provision()
        self.assertNotIn('/operator-key/token-key',self.fs.nodes)
        self.assertEqual(self.fs.nodes['/source-read/specs.json'].data,b'public-invalid-registry')

    def test_zero_key_write_stays_ambiguous_no_repair_or_overwrite_on_rerun(self):
        self.fs.short_write=0
        with self.assertRaises(gp.OperatorProvisionError):self.provision()
        self.assertEqual(self.fs.nodes['/operator-key/token-key'].data,b'')
        self.fs.short_write=None
        with self.assertRaises(gp.OperatorProvisionError):self.provision()
        self.assertEqual(self.fs.nodes['/operator-key/token-key'].data,b'')

    def test_secret_error_redaction_and_no_config_paths_or_values_in_receipt(self):
        self.fs.fault='write'
        try:self.provision()
        except gp.OperatorProvisionError as error:
            self.assertIsNone(error.__context__);self.assertIsNone(error.__cause__)
            self.assertEqual(str(error),'google_operator.bootstrap_failed')
            rendered=''.join(traceback.TracebackException.from_exception(error,capture_locals=True).format())
        self.assertNotIn('PRIVATE_FILE_ERROR',rendered);self.assertNotIn('public-desktop-fixture',rendered)
        with self.assertRaises(TypeError):gp.provision_google_operator_storage(enabled=True,key_path='/public/elsewhere')

    def test_missing_key_with_surviving_token_state_is_not_new_key_provisioning(self):
        self.provision();del self.fs.nodes['/operator-key/token-key']
        self.fs.nodes['/operator-private/tokens/google-token.json']=Node(501,stat.S_IFREG|0o600,data=b'public-old-encrypted-record')
        self.fs.random_calls=[]
        with self.assertRaises(gp.OperatorProvisionError):self.provision()
        self.assertNotIn('/operator-key/token-key',self.fs.nodes);self.assertFalse(self.fs.random_calls)

    def test_missing_registry_with_surviving_access_state_never_resets_generation(self):
        self.provision();del self.fs.nodes['/source-read/specs.json']
        self.fs.nodes['/source-read/access/public-immutable.json']=Node(502,stat.S_IFREG|0o440,data=b'public-old-version')
        with self.assertRaises(gp.OperatorProvisionError):self.provision()
        self.assertNotIn('/source-read/specs.json',self.fs.nodes)
        self.assertEqual(self.fs.nodes['/source-read/access/public-immutable.json'].data,b'public-old-version')

    def test_late_valid_client_substitution_is_not_reported_ready(self):
        original=gp.read_protected_linux_file;reads=0
        def changed(path,*,max_bytes):
            nonlocal reads
            if path=='/operator-private/desktop-client.json':
                reads+=1
                if reads==2:
                    value=client();value['installed']['client_secret']='public-substituted-client'
                    self.fs.nodes[path].data=json.dumps(value).encode()
            return original(path,max_bytes=max_bytes)
        with patch.object(gp,'read_protected_linux_file',side_effect=changed),self.assertRaises(gp.OperatorProvisionError):self.provision()

    def test_raw_32769_client_including_whitespace_denied_before_key_or_copy(self):
        raw=json.dumps(client()).encode();raw+=b' '*(32769-len(raw)-1)+b'\n'
        self.assertEqual(len(raw),32769)
        self.fs.nodes['/operator-input/desktop-client.json'].data=raw
        with self.assertRaises(gp.OperatorProvisionError):self.provision()
        self.assertNotIn('/operator-key/token-key',self.fs.nodes)
        self.assertNotIn('/operator-private/desktop-client.json',self.fs.nodes)
        self.assertFalse(self.fs.random_calls)

    def test_exact_32768_raw_legacy_auth_localhost_copy_fits_operator_cap(self):
        raw=json.dumps(client()).encode();raw+=b' '*(32768-len(raw)-1)+b'\n'
        self.assertEqual(len(raw),32768)
        self.fs.nodes['/operator-input/desktop-client.json'].data=raw
        self.provision()
        copied=pf.read_protected_linux_file('/operator-private/desktop-client.json',max_bytes=32768)
        self.assertEqual(copied,raw)
        installed=json.loads(copied)['installed']
        self.assertEqual(installed['auth_uri'],'https://accounts.google.com/o/oauth2/auth')
        self.assertEqual(installed['redirect_uris'],['http://localhost'])

    def test_ipv6_download_metadata_rejected_before_key_or_copy(self):
        for redirects in (['http://[::1]'],['http://localhost','http://[::1]']):
            value=client();value['installed']['redirect_uris']=redirects;self.input(value)
            with self.assertRaises(gp.OperatorProvisionError):self.provision()
            self.assertNotIn('/operator-key/token-key',self.fs.nodes)
            self.assertNotIn('/operator-private/desktop-client.json',self.fs.nodes)
        self.assertFalse(self.fs.random_calls)

    def test_native_shaped_ro_0777_input_is_untrusted_transport_copy_stays_strict(self):
        node=self.fs.nodes['/operator-input/desktop-client.json'];node.mode=stat.S_IFREG|0o777;node.gid=0
        self.provision()
        copied=self.fs.nodes['/operator-private/desktop-client.json']
        self.assertEqual((copied.uid,copied.gid,stat.S_IMODE(copied.mode),copied.acl),(0,10001,0o440,False))
        self.assertEqual(stat.S_IMODE(node.mode),0o777)
        self.assertTrue(any(x[0]=='lseek' for x in self.fs.log))

    def test_projected_file_ownership_acl_not_authority_but_parent_remains_strict(self):
        node=self.fs.nodes['/operator-input/desktop-client.json'];node.uid=99;node.gid=98;node.acl=True;node.mode=stat.S_IFREG|0o777
        self.provision()
        self.assertEqual(self.fs.nodes['/operator-private/desktop-client.json'].uid,0)
        self.fs.nodes['/operator-input'].mode=stat.S_IFDIR|0o777
        with self.assertRaises(gp.OperatorProvisionError):self.provision()

    def test_writable_or_missing_ro_fd_flag_rejects_before_key_and_client(self):
        for result in (SimpleNamespace(f_flag=0),SimpleNamespace()):
            with patch.object(self.fs,'fstatvfs',return_value=result),self.assertRaises(gp.OperatorProvisionError):self.provision()
            self.assertNotIn('/operator-key/token-key',self.fs.nodes)
            self.assertNotIn('/operator-private/desktop-client.json',self.fs.nodes)
        self.assertFalse(self.fs.random_calls)

    def test_ro_flag_lost_after_read_rejects_before_key_and_client(self):
        original=self.fs.fstatvfs
        for loss_call in (2,3):
            calls=0
            def changed(fd):
                nonlocal calls
                calls+=1
                return original(fd) if calls<loss_call else SimpleNamespace(f_flag=0)
            with patch.object(self.fs,'fstatvfs',side_effect=changed),self.assertRaises(gp.OperatorProvisionError):self.provision()
            self.assertFalse(self.fs.random_calls);self.assertNotIn('/operator-private/desktop-client.json',self.fs.nodes)

    def test_input_fd_metadata_drift_rejects_before_key(self):
        self.fs.read_change=True
        with self.assertRaises(gp.OperatorProvisionError):self.provision()
        self.assertFalse(self.fs.random_calls)

    def test_input_path_substitution_after_read_rejects_before_key(self):
        original=self.fs.stat;calls=0
        def changed(name,*,dir_fd,follow_symlinks):
            nonlocal calls
            if self.fs.path(name,dir_fd)=='/operator-input/desktop-client.json':
                calls+=1
                if calls==2:self.fs.nodes['/operator-input/desktop-client.json']=replace(self.fs.nodes['/operator-input/desktop-client.json'],ino=990)
            return original(name,dir_fd=dir_fd,follow_symlinks=follow_symlinks)
        with patch.object(self.fs,'stat',side_effect=changed),self.assertRaises(gp.OperatorProvisionError):self.provision()
        self.assertFalse(self.fs.random_calls)

    def test_bounded_input_readback_detects_same_metadata_content_change(self):
        original=self.fs.lseek
        def changed(fd,offset,whence):
            result=original(fd,offset,whence);node=self.fs.nodes['/operator-input/desktop-client.json']
            before=node.data;node.data=node.data.replace(b'public-desktop-fixture',b'public-desktop-replace')
            self.assertEqual(len(before),len(node.data))
            return result
        with patch.object(self.fs,'lseek',side_effect=changed),self.assertRaises(gp.OperatorProvisionError):self.provision()
        self.assertFalse(self.fs.random_calls)

    def test_input_nofollow_regular_single_link_constraints_retained(self):
        path='/operator-input/desktop-client.json';original=replace(self.fs.nodes[path])
        for attr,value in (('links',2),('mode',stat.S_IFIFO|0o777),('mode',stat.S_IFLNK|0o777)):
            self.fs.nodes[path]=replace(original);setattr(self.fs.nodes[path],attr,value)
            with self.assertRaises(gp.OperatorProvisionError):self.provision()
            self.assertFalse(self.fs.random_calls)

    def test_missing_new_platform_capability_fails_before_io(self):
        for name,value in (('fstatvfs',None),('lseek',None),('ST_RDONLY',None),('SEEK_SET',None)):
            with patch.object(self.fs,name,value),self.assertRaises(gp.OperatorProvisionError):self.provision()
            self.assertFalse(self.fs.log)


if __name__=='__main__':unittest.main()

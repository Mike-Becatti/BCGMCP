"""Synthetic FD/metadata proof only; Windows execution is not native Linux proof."""
from contextlib import ExitStack, contextmanager
from copy import copy
import os
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from home_mcp_server.security import protected_files as subject


PATH = '/system/secure/synthetic.bin'


class Files:
    def __init__(self, data=b'synthetic content'):
        self.data = data
        self.nodes = {
            '/': self.node(stat.S_IFDIR | 0o755, 1, gid=0),
            '/system': self.node(stat.S_IFDIR | 0o755, 2, gid=0),
            '/system/secure': self.node(stat.S_IFDIR | 0o750, 3),
            PATH: self.node(stat.S_IFREG | 0o640, 4, size=len(data)),
        }
        self.fds, self.positions = {}, {}
        self.opened, self.closed, self.reads = [], [], []
        self.next_fd = 100
        self.after_read = None
        self.open_fault_at = None
        self.close_fault = False
        self.acl_fault_at = None
        self.acl_calls = 0

    @staticmethod
    def node(mode, inode, *, gid=10001, size=0):
        return SimpleNamespace(st_dev=1, st_ino=inode, st_mode=mode, st_uid=0,
            st_gid=gid, st_nlink=1, st_size=size, st_mtime_ns=10, st_ctime_ns=20, acl=[])

    def open(self, name, flags, *, dir_fd=None):
        path = '/' if dir_fd is None else self.fds[dir_fd][0].rstrip('/') + '/' + name
        self.opened.append((path, flags))
        if len(self.opened) == self.open_fault_at:
            raise OSError('synthetic private path and body must not escape')
        node = self.nodes[path]
        if stat.S_ISLNK(node.st_mode):
            raise OSError('synthetic ELOOP')
        self.next_fd += 1
        self.fds[self.next_fd] = (path, node)
        self.positions[self.next_fd] = 0
        return self.next_fd

    def fstat(self, fd):
        return self.fds[fd][1]

    def listxattr(self, fd):
        self.acl_calls += 1
        if self.acl_calls == self.acl_fault_at:
            raise OSError('synthetic private ACL failure')
        return self.fds[fd][1].acl

    def read(self, fd, maximum):
        self.reads.append(maximum)
        start = self.positions[fd]
        chunk = self.data[start:start+maximum]
        self.positions[fd] += len(chunk)
        if chunk and self.after_read:
            callback, self.after_read = self.after_read, None
            callback()
        return chunk

    def close(self, fd):
        self.closed.append(fd)
        if self.close_fault:
            self.close_fault = False
            raise OSError('synthetic private close failure')

    @contextmanager
    def installed(self):
        with ExitStack() as stack:
            stack.enter_context(patch.object(subject.sys, 'platform', 'linux'))
            for name, value in {'O_RDONLY': 0, 'O_CLOEXEC': 1, 'O_NOFOLLOW': 2,
                                'O_DIRECTORY': 4, 'O_NONBLOCK': 8}.items():
                stack.enter_context(patch.object(subject.os, name, value, create=True))
            for name in ('open', 'fstat', 'listxattr', 'read', 'close'):
                stack.enter_context(patch.object(subject.os, name, getattr(self, name), create=True))
            yield self


class ProtectedFilesTests(unittest.TestCase):
    def assert_closed(self, fs):
        self.assertCountEqual(fs.closed, fs.fds)
        self.assertEqual(len(fs.closed), len(fs.fds))

    def assert_failure(self, fs, code=None, *, maximum=1024):
        with fs.installed():
            with self.assertRaises(subject.ProtectedFileError) as caught:
                subject.read_protected_linux_file(PATH, max_bytes=maximum)
        error = caught.exception
        self.assertTrue(str(error).startswith('protected_file.'))
        if code:
            self.assertEqual(str(error), 'protected_file.'+code)
        self.assertIsNone(error.__cause__)
        self.assertIsNone(error.__context__)
        self.assertNotIn(PATH, repr(error))
        self.assertNotIn('synthetic', str(error))
        self.assert_closed(fs)

    def test_group_readable_and_readonly_profiles_return_exact_bytes(self):
        for directory, file in ((0o750, 0o640), (0o550, 0o440)):
            fs = Files()
            fs.nodes['/system/secure'].st_mode = stat.S_IFDIR | directory
            fs.nodes[PATH].st_mode = stat.S_IFREG | file
            with fs.installed():
                self.assertEqual(subject.read_protected_linux_file(PATH, max_bytes=1024), fs.data)
            self.assertEqual(len(fs.opened), 8)
            self.assertTrue(all(flags & 2 and flags & 1 for _, flags in fs.opened))
            self.assertTrue(all(flags & (8 if path == PATH else 4) for path, flags in fs.opened))
            self.assert_closed(fs)

    def test_invalid_limits_and_paths_fail_before_any_open(self):
        bad_paths = (None, True, '', '/', '//system/secure/file', 'relative/file',
            '/system//file', '/system/./file', '/system/../file', '/system/file/',
            '/system\\file', '/system/file\n', '/system/a\x00', '/system/a b',
            '/system/\ud800', '/system/a\x80', '/system/a\u200b',
            '/'+('a'*4096), '/'+('/'.join(['a']*129)))
        with patch.object(subject.os, 'open') as opener:
            for path in bad_paths:
                with self.subTest(path=repr(path)), self.assertRaises(subject.ProtectedFileError):
                    subject.read_protected_linux_file(path, max_bytes=1024)
            for limit in (None, True, False, 0, -1, 1.0, '1', 1048577):
                with self.subTest(limit=limit), self.assertRaisesRegex(subject.ProtectedFileError, 'invalid_limit'):
                    subject.read_protected_linux_file(PATH, max_bytes=limit)
            opener.assert_not_called()

    def test_platform_and_missing_required_api_fail_before_open(self):
        with patch.object(subject.sys, 'platform', 'win32'), patch.object(subject.os, 'open') as opener:
            with self.assertRaisesRegex(subject.ProtectedFileError, 'platform_unavailable'):
                subject.read_protected_linux_file(PATH, max_bytes=1024)
            opener.assert_not_called()
        fs = Files()
        with fs.installed(), patch.object(subject, 'os', SimpleNamespace(open=fs.open)):
            with self.assertRaisesRegex(subject.ProtectedFileError, 'platform_unavailable'):
                subject.read_protected_linux_file(PATH, max_bytes=1024)
            self.assertEqual(fs.opened, [])

    def test_posix_permission_class_precedence(self):
        node = Files.node(stat.S_IFREG | 0o040, 1)
        self.assertFalse(subject._class_permits(node, 4, uid=0, groups=(10001,)))
        self.assertTrue(subject._class_permits(node, 4, uid=10001, groups=(10001,)))
        node.st_mode = stat.S_IFREG | 0o004
        self.assertFalse(subject._class_permits(node, 4, uid=10001, groups=(10001,)))
        self.assertTrue(subject._class_permits(node, 4, uid=10001, groups=()))

    def test_root_only_layout_cannot_use_root_owner_read_bits(self):
        for path, mode in (('/system/secure', stat.S_IFDIR | 0o700),
                           ('/system/secure', stat.S_IFDIR | 0o500),
                           (PATH, stat.S_IFREG | 0o600), (PATH, stat.S_IFREG | 0o400)):
            fs = Files(); fs.nodes[path].st_mode = mode
            self.assert_failure(fs, 'runtime_unreadable')
            self.assertEqual(fs.reads, [])

    def test_writable_public_special_or_wrong_owner_components_reject(self):
        for path in ('/', '/system', '/system/secure', PATH):
            for field, value in (('st_uid', 10001), ('st_mode',
                    (stat.S_IFREG if path == PATH else stat.S_IFDIR) | 0o777)):
                fs = Files(); setattr(fs.nodes[path], field, value)
                self.assert_failure(fs)
                self.assertEqual(fs.reads, [])
        for path, mode in (('/system', stat.S_IFDIR | 0o1755),
                           ('/system/secure', stat.S_IFDIR | 0o755),
                           (PATH, stat.S_IFREG | 0o644), (PATH, stat.S_IFREG | 0o4640)):
            fs = Files(); fs.nodes[path].st_mode = mode
            self.assert_failure(fs, 'unprotected')

    def test_wrong_group_nontraversable_ancestor_and_hardlink_reject(self):
        for path, field, value in (('/system/secure', 'st_gid', 7), (PATH, 'st_gid', 7),
                ('/system', 'st_mode', stat.S_IFDIR | 0o744), (PATH, 'st_nlink', 2)):
            fs = Files(); setattr(fs.nodes[path], field, value)
            self.assert_failure(fs)
            self.assertEqual(fs.reads, [])

    def test_symlink_nonregular_and_extended_acl_reject(self):
        for path in ('/system', '/system/secure', PATH):
            fs = Files(); fs.nodes[path].st_mode = stat.S_IFLNK | 0o640
            self.assert_failure(fs)
        for kind in (stat.S_IFIFO, stat.S_IFSOCK, stat.S_IFCHR, stat.S_IFDIR):
            fs = Files(); fs.nodes[PATH].st_mode = kind | 0o640
            self.assert_failure(fs, 'unprotected')
        for path in ('/', '/system', '/system/secure', PATH):
            for name in ('system.posix_acl_access', 'system.posix_acl_default'):
                fs = Files(); fs.nodes[path].acl = [name]
                self.assert_failure(fs, 'unprotected')

    def test_pre_read_size_and_during_read_growth_are_bounded(self):
        for size in (0, 1025):
            fs = Files(); fs.nodes[PATH].st_size = size
            self.assert_failure(fs, 'invalid_size')
            self.assertEqual(fs.reads, [])
        fs = Files(b'x'*1025); fs.nodes[PATH].st_size = 1024
        self.assert_failure(fs, 'invalid_size')
        self.assertEqual(fs.reads, [1025])
        fs = Files(b'x'*1048576)
        with fs.installed():
            self.assertEqual(len(subject.read_protected_linux_file(PATH, max_bytes=1048576)), 1048576)
        self.assertEqual(len(fs.reads), 17)
        self.assertTrue(all(0 < size <= 65536 for size in fs.reads))
        self.assert_closed(fs)

    def test_shrink_and_changed_metadata_never_return_prefix(self):
        fs = Files(b'x'); fs.nodes[PATH].st_size = 2
        self.assert_failure(fs, 'changed')
        for field in ('st_dev', 'st_ino', 'st_mtime_ns', 'st_ctime_ns'):
            fs = Files()
            fs.after_read = lambda field=field: setattr(fs.nodes[PATH], field, 999)
            self.assert_failure(fs, 'changed')

    def test_reopened_file_and_ancestor_replacement_detected(self):
        for path in ('/', '/system', '/system/secure', PATH):
            fs = Files()
            def replace_node(path=path):
                replacement = copy(fs.nodes[path]); replacement.st_ino = 999
                fs.nodes[path] = replacement
            fs.after_read = replace_node
            self.assert_failure(fs, 'changed')

    def test_missing_open_faults_and_late_acl_failure_close_all_fds(self):
        for open_at in range(1, 9):
            fs = Files(); fs.open_fault_at = open_at
            self.assert_failure(fs, 'unavailable')
        fs = Files(); fs.acl_fault_at = 5
        self.assert_failure(fs, 'unavailable')

    def test_late_permission_failure_and_close_fault_return_no_data(self):
        fs = Files()
        fs.after_read = lambda: setattr(fs.nodes[PATH], 'st_mode', stat.S_IFREG | 0o644)
        self.assert_failure(fs, 'unprotected')
        fs = Files(); fs.close_fault = True
        self.assert_failure(fs, 'unavailable')

    def test_file_disappearance_has_no_last_good_fallback(self):
        fs = Files()
        with fs.installed():
            self.assertEqual(subject.read_protected_linux_file(PATH, max_bytes=1024), fs.data)
        del fs.nodes[PATH]
        self.assert_failure(fs, 'unavailable')


if __name__ == '__main__':
    unittest.main()

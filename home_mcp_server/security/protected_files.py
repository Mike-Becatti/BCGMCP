"""Bounded Linux file observations; no grants, credentials or mount provenance."""
from __future__ import annotations

import os
from pathlib import PurePosixPath
import stat
import sys
from typing import NamedTuple
import unicodedata


MAX_FILE_BYTES = 1_048_576
MAX_PATH_BYTES = 4096
MAX_PATH_COMPONENTS = 128
RUNTIME_UID = 10001
RUNTIME_GID = 10001


class ProtectedFileError(PermissionError):
    """Stable path-free failure with no retained underlying exception context."""


class _Rejected(Exception):
    pass


class _Stamp(NamedTuple):
    device: int
    inode: int
    mode: int
    uid: int
    gid: int
    links: int
    size: int
    mtime_ns: int
    ctime_ns: int


def _path_parts(path: str) -> tuple[str, ...]:
    if (type(path) is not str or len(path) > MAX_PATH_BYTES
            or not path.startswith('/') or path.startswith('//')
            or path == '/' or '\\' in path
            or any(c.isspace() or unicodedata.category(c) in {'Cc', 'Cf', 'Cs'} for c in path)):
        raise _Rejected('protected_file.invalid_path')
    parsed = PurePosixPath(path)
    if str(parsed) != path or '..' in parsed.parts:
        raise _Rejected('protected_file.invalid_path')
    try:
        size = len(path.encode('utf-8'))
    except UnicodeError:
        raise _Rejected('protected_file.invalid_path') from None
    parts = parsed.parts[1:]
    if size > MAX_PATH_BYTES or len(parts) > MAX_PATH_COMPONENTS:
        raise _Rejected('protected_file.invalid_path')
    return parts


def _class_permits(value, required: int, *, uid: int, groups: tuple[int, ...]) -> bool:
    # POSIX chooses exactly one permission class, never an OR of owner/group.
    shift = 6 if value.st_uid == uid else 3 if value.st_gid in groups else 0
    return ((value.st_mode >> shift) & required) == required


def _checked_stamp(fd: int, *, directory: bool, private: bool) -> _Stamp:
    value = os.fstat(fd)
    mode = value.st_mode
    correct_kind = stat.S_ISDIR(mode) if directory else stat.S_ISREG(mode)
    private_modes = {0o500, 0o700, 0o550, 0o750} if directory else {0o400, 0o600, 0o440, 0o640}
    if (value.st_uid != 0 or not correct_kind or mode & 0o022
            or directory and mode & 0o7000
            or private and (mode & 0o027 or stat.S_IMODE(mode) not in private_modes)
            or private and mode & 0o070 and value.st_gid != RUNTIME_GID
            or not directory and (mode & 0o7111 or value.st_nlink != 1)):
        raise _Rejected('protected_file.unprotected')
    if not _class_permits(value, 1 if directory else 4, uid=RUNTIME_UID, groups=(RUNTIME_GID,)):
        raise _Rejected('protected_file.runtime_unreadable')
    if any(name in {'system.posix_acl_access', 'system.posix_acl_default'} for name in os.listxattr(fd)):
        raise _Rejected('protected_file.unprotected')
    return _Stamp(value.st_dev, value.st_ino, mode, value.st_uid, value.st_gid,
                  value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


def _open_chain(parts: tuple[str, ...], owned: list[int]) -> tuple[int, tuple[_Stamp, ...]]:
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW
    fd = os.open('/', flags | os.O_DIRECTORY)
    owned.append(fd)
    stamps = [_checked_stamp(fd, directory=True, private=len(parts) == 1)]
    for index, part in enumerate(parts[:-1]):
        fd = os.open(part, flags | os.O_DIRECTORY, dir_fd=fd)
        owned.append(fd)
        stamps.append(_checked_stamp(fd, directory=True, private=index == len(parts)-2))
    fd = os.open(parts[-1], flags | os.O_NONBLOCK, dir_fd=fd)
    owned.append(fd)
    stamps.append(_checked_stamp(fd, directory=False, private=True))
    return fd, tuple(stamps)


def read_protected_linux_file(path: str, *, max_bytes: int) -> bytes:
    """Freshly read one trusted server-selected file under the fixed Linux profile.

    This proves neither authorization nor a trusted producer/read-only mount.
    Unsupported platforms fail before opening a file. No fallback or retry.
    """
    owned: list[int] = []
    result = None
    error = None
    try:
        if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_FILE_BYTES:
            raise _Rejected('protected_file.invalid_limit')
        parts = _path_parts(path)
        if sys.platform != 'linux' or any(not hasattr(os, name) for name in (
                'O_NOFOLLOW', 'O_DIRECTORY', 'O_CLOEXEC', 'O_NONBLOCK', 'listxattr')):
            raise _Rejected('protected_file.platform_unavailable')
        leaf, stamps = _open_chain(parts, owned)
        size = stamps[-1].size
        if not 0 < size <= max_bytes:
            raise _Rejected('protected_file.invalid_size')
        chunks, count = [], 0
        while True:
            chunk = os.read(leaf, min(65536, max_bytes + 1 - count))
            if not chunk:
                break
            count += len(chunk)
            if count > max_bytes:
                raise _Rejected('protected_file.invalid_size')
            chunks.append(chunk)
        if count != size or _checked_stamp(leaf, directory=False, private=True) != stamps[-1]:
            raise _Rejected('protected_file.changed')
        _, reopened = _open_chain(parts, owned)
        if reopened != stamps:
            raise _Rejected('protected_file.changed')
        result = b''.join(chunks)
    except _Rejected as rejected:
        error = str(rejected)
    except Exception:
        # Never copy raw filesystem/parser messages, paths or contents.
        error = 'protected_file.unavailable'
    finally:
        for fd in reversed(owned):
            try:
                os.close(fd)
            except Exception:
                # Attempt every other close. Never retry close after EINTR: the
                # descriptor may already have been released and reused on Linux.
                error = 'protected_file.unavailable'
    if error is not None:
        # Outside all except blocks: __context__ and __cause__ stay empty.
        raise ProtectedFileError(error)
    return result

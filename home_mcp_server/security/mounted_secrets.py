"""Explicit mounted secret versions; no user grants, discovery or activation."""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import PurePosixPath
import re
from threading import RLock
import unicodedata
from uuid import UUID

from .contracts import SecretReference, SecretValue
from .protected_files import read_protected_linux_file
from .proposals import canonical_task_digest


PROVIDER = 'mounted-versioned'
MAX_DOCUMENT_BYTES = 131072
MAX_SECRET_BYTES = 65536
MAX_PINNED_REFERENCES = 1024
MAX_VERSION = (1 << 63) - 1


class MountedSecretError(PermissionError):
    """Generic failure; no reference, path, value or underlying exception."""


def _reference_payload(reference: SecretReference) -> dict:
    if (type(reference) is not SecretReference or type(reference.provider) is not str
            or reference.provider != PROVIDER or type(reference.opaque_id) is not str
            or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,127}', reference.opaque_id) is None
            or type(reference.version) is not int or not 1 <= reference.version <= MAX_VERSION
            or (reference.owner_principal_id is None) == (reference.service_account_id is None)):
        raise ValueError
    custodian = reference.owner_principal_id if reference.owner_principal_id is not None else reference.service_account_id
    if type(custodian) is not UUID or not custodian.int:
        raise ValueError
    return {'provider': reference.provider, 'opaque_id': reference.opaque_id, 'version': reference.version,
        'owner_principal_id': str(reference.owner_principal_id) if reference.owner_principal_id is not None else None,
        'service_account_id': str(reference.service_account_id) if reference.service_account_id is not None else None}


def _filename(payload: dict) -> str:
    return canonical_task_digest({'schema_version': 1, 'purpose': 'mounted-secret-reference-v1',
                                  'reference': payload}) + '.json'


def mounted_secret_filename(reference: SecretReference) -> str:
    """Pure full-reference filename for trusted operators; metadata, not a grant."""
    failed = False
    result = None
    try:
        result = _filename(_reference_payload(reference))
    except Exception:
        failed = True
    if failed:
        raise MountedSecretError('mounted_secret.unavailable')
    return result


def _root(root: str) -> str:
    if (type(root) is not str or not 1 <= len(root) <= 4026 or root == '/'
            or not root.startswith('/') or root.startswith('//') or '\\' in root
            or any(c.isspace() or unicodedata.category(c) in {'Cc', 'Cf', 'Cs'} for c in root)):
        raise ValueError
    path = PurePosixPath(root)
    if (str(path) != root or '..' in path.parts or len(path.parts[1:]) > 127
            or len(root.encode('utf-8')) > 4026):
        raise ValueError
    return root


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _no_float(value):
    raise ValueError


def _fields(value, names):
    if type(value) is not dict or set(value) != set(names):
        raise ValueError
    return value


def _wire_reference(value) -> dict:
    value = _fields(value, ('provider', 'opaque_id', 'version', 'owner_principal_id', 'service_account_id'))
    custodians = []
    for key in ('owner_principal_id', 'service_account_id'):
        item = value[key]
        if item is not None:
            if type(item) is not str:
                raise ValueError
            parsed = UUID(item)
            if str(parsed) != item or not parsed.int:
                raise ValueError
            item = parsed
        custodians.append(item)
    return _reference_payload(SecretReference(value['provider'], value['opaque_id'], value['version'], *custodians))


def _decode(raw: bytes, expected: dict) -> tuple[bool, bytes]:
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_DOCUMENT_BYTES:
        raise ValueError
    document = _fields(json.loads(raw.decode('utf-8'), object_pairs_hook=_pairs,
        parse_float=_no_float, parse_constant=_no_float), ('schema_version', 'active', 'reference', 'value_base64'))
    if (type(document['schema_version']) is not int or document['schema_version'] != 1
            or type(document['active']) is not bool or _wire_reference(document['reference']) != expected):
        raise ValueError
    encoded = document['value_base64']
    if type(encoded) is not str or not 1 <= len(encoded) <= 4*((MAX_SECRET_BYTES+2)//3):
        raise ValueError
    value = base64.b64decode(encoded, validate=True)
    if not 1 <= len(value) <= MAX_SECRET_BYTES or base64.b64encode(value).decode('ascii') != encoded:
        raise ValueError
    return document['active'], value


class MountedVersionedSecretStore:
    """Fresh protected reads with bounded process-local immutable-version pins."""

    def __init__(self, root: str, *, enabled: bool = False):
        failed = False
        try:
            if type(enabled) is not bool:
                raise ValueError
            root = _root(root)
        except Exception:
            failed = True
        if failed:
            raise MountedSecretError('mounted_secret.unavailable')
        self._root, self._enabled = root, enabled
        self._lock = RLock()
        self._pins: dict[str, bytes] = {}

    def __repr__(self):
        return 'MountedVersionedSecretStore(<protected>)'

    def resolve(self, reference: SecretReference) -> SecretValue:
        failed = False
        result = None
        try:
            if self._enabled is not True:
                raise ValueError
            expected = _reference_payload(reference)
            filename = _filename(expected)
            with self._lock:
                # Never evict immutable-version pins to admit a new reference.
                if filename not in self._pins and len(self._pins) >= MAX_PINNED_REFERENCES:
                    raise ValueError
                raw = read_protected_linux_file(self._root+'/'+filename, max_bytes=MAX_DOCUMENT_BYTES)
                active, value = _decode(raw, expected)
                digest = hashlib.sha256(raw).digest()  # Internal only; never a diagnostic.
                pinned = self._pins.get(filename)
                if pinned is not None and pinned != digest:
                    raise ValueError
                self._pins[filename] = digest  # Pin inactive versions too.
                if active is not True:
                    raise ValueError
                result = SecretValue(value)
        except Exception:
            failed = True
        if failed:
            # Deliberately outside the handler; no raw cause/context is retained.
            raise MountedSecretError('mounted_secret.unavailable')
        return result

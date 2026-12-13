"""Pure source-read wire shapes. No caller identity, resource authority or I/O."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date
import json
import math
import re
from types import MappingProxyType
from typing import Callable, Literal
from uuid import UUID


MAX_INNER_BYTES = 1_048_576
MAX_FRAME_BYTES = 8_388_608  # Includes the one terminating LF.
MAX_SAFE_ID = (1 << 53) - 1
MAX_BODY_DEPTH = 64


class SourceReadRpcSchemaError(ValueError):
    """Stable schema code, without underlying body/parameter error context."""


@dataclass(frozen=True, slots=True)
class SourceReadMethodContract:
    operation: str
    resource_type: str
    ceiling: Literal['freebusy', 'summary', 'details'] | None


SOURCE_READ_METHODS = MappingProxyType({
    'home/sources/google/view': SourceReadMethodContract('calendar.source.read', 'calendar.source', None),
    'home/sources/google/read_freebusy': SourceReadMethodContract('calendar.read.free_busy', 'calendar.event', 'freebusy'),
    'home/sources/google/read_summary': SourceReadMethodContract('calendar.read.summary', 'calendar.event', 'summary'),
    'home/sources/google/read_details': SourceReadMethodContract('calendar.read.details', 'calendar.event', 'details'),
})


@dataclass(frozen=True, slots=True)
class SourceViewArguments:
    source_id: UUID | None


@dataclass(frozen=True, slots=True)
class SourceWindowArguments:
    source_id: UUID
    chosen_date: date
    kind: Literal['day', 'week']
    ceiling: Literal['freebusy', 'summary', 'details']


def _source_id(value: object) -> UUID:
    if type(value) is not str or len(value) != 36:
        raise ValueError
    parsed = UUID(value)
    if not parsed.int or str(parsed) != value:
        raise ValueError
    return parsed


def parse_source_read_arguments(method: str, arguments: dict) -> SourceViewArguments | SourceWindowArguments:
    """Parse only after Root verifies context and removes its reserved _meta."""
    error = None
    result = None
    try:
        if type(method) is not str or len(method) > 64 or method not in SOURCE_READ_METHODS:
            error = 'source_read.unknown_method'
            raise ValueError
        if type(arguments) is not dict or len(arguments) > 3 or any(type(key) is not str for key in arguments):
            raise ValueError
        contract = SOURCE_READ_METHODS[method]
        if contract.ceiling is None:
            if set(arguments) - {'source_id'}:
                raise ValueError
            result = SourceViewArguments(_source_id(arguments['source_id']) if 'source_id' in arguments else None)
        else:
            if set(arguments) != {'source_id', 'chosen_date', 'kind'}:
                raise ValueError
            chosen = arguments['chosen_date']
            kind = arguments['kind']
            if (type(chosen) is not str or len(chosen) != 10
                    or re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', chosen) is None
                    or type(kind) is not str or len(kind) not in (3, 4) or kind not in {'day', 'week'}):
                raise ValueError
            result = SourceWindowArguments(_source_id(arguments['source_id']), date.fromisoformat(chosen),
                                           kind, contract.ceiling)
    except Exception:
        error = error or 'source_read.invalid_arguments'
    if error is not None:
        raise SourceReadRpcSchemaError(error)
    return result


def _encoded_id(request_id: object) -> bytes:
    if type(request_id) is int:
        if not -MAX_SAFE_ID <= request_id <= MAX_SAFE_ID:
            raise ValueError
    elif type(request_id) is str:
        if not 1 <= len(request_id) <= 128 or len(request_id.encode('utf-8')) > 512:
            raise ValueError
    else:
        raise ValueError
    return json.dumps(request_id, ensure_ascii=False, allow_nan=False).encode('utf-8')


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _no_constant(value):
    raise ValueError


def _finite_float(value):
    result = float(value)
    if not math.isfinite(result):
        raise ValueError
    return result


def _check_depth(body: bytes) -> None:
    # Bound decoder work independently of the process's recursion limit. ASCII
    # JSON delimiters cannot be UTF-8 continuation bytes; ignore quoted content.
    depth = 0
    quoted = escaped = False
    for value in body:
        if quoted:
            if escaped:
                escaped = False
            elif value == 92:
                escaped = True
            elif value == 34:
                quoted = False
        elif value == 34:
            quoted = True
        elif value in (123, 91):
            depth += 1
            if depth > MAX_BODY_DEPTH:
                raise ValueError
        elif value in (125, 93):
            depth -= 1
            if depth < 0:
                raise ValueError
    if depth != 0 or quoted:
        raise ValueError


def _validate_body(body: bytes) -> None:
    if type(body) is not bytes or not 0 < len(body) <= MAX_INNER_BYTES or b'\n' in body or b'\r' in body:
        raise ValueError
    _check_depth(body)
    value = json.loads(body.decode('utf-8'), object_pairs_hook=_pairs,
                       parse_constant=_no_constant, parse_float=_finite_float)
    if type(value) is not dict:
        raise ValueError
    pending = [value]
    while pending:
        item = pending.pop()
        if type(item) is str:
            item.encode('utf-8')  # Reject escaped lone surrogates too.
        elif type(item) is dict:
            pending.extend(item.keys())
            pending.extend(item.values())
        elif type(item) is list:
            pending.extend(item)


class _FrameLimit(Exception):
    pass


def _frame(encoded_id: bytes, member: bytes, body: bytes) -> bytes:
    result = b'{"jsonrpc":"2.0","id":'+encoded_id+b',"'+member+b'":'+body+b'}\n'
    if len(result) > MAX_FRAME_BYTES:
        raise _FrameLimit
    return result


def make_source_rpc_encoder(request_id: object) -> Callable[[bytes], bytes]:
    """Validate id before provider work; format before the final publication gate."""
    failed = False
    encoded_id = None
    try:
        encoded_id = _encoded_id(request_id)
    except Exception:
        failed = True
    if failed:
        raise SourceReadRpcSchemaError('source_read.invalid_id')

    def encode(body: bytes) -> bytes:
        error = None
        result = None
        try:
            _validate_body(body)
            result = _frame(encoded_id, b'result', body)
        except _FrameLimit:
            error = 'source_read.frame_limit'
        except Exception:
            error = 'source_read.invalid_body'
        if error is not None:
            raise SourceReadRpcSchemaError(error)
        return result

    return encode


def encode_source_rpc_standard_error(request_id: object, code: int) -> bytes:
    """Only invalid-params or unknown-method framing; no diagnostic arguments."""
    failed = False
    result = None
    try:
        if type(code) is not int or code not in {-32602, -32601}:
            raise ValueError
        message = 'Invalid params.' if code == -32602 else 'Method not found.'
        body = json.dumps({'code': code, 'message': message}, separators=(',', ':')).encode('utf-8')
        result = _frame(_encoded_id(request_id), b'error', body)
    except Exception:
        failed = True
    if failed:
        raise SourceReadRpcSchemaError('source_read.invalid_error')
    return result


def encode_source_rpc_error(request_id: object, kind: str) -> bytes:
    """Closed -32000 source error, selected by trusted Root code, never a grant."""
    failed = False
    result = None
    try:
        if type(kind) is not str or kind not in {'invalid_request', 'forbidden', 'unavailable', 'timeout'}:
            raise ValueError
        body = json.dumps({'code': -32000, 'message': 'Source read failed.',
            'data': {'source_read_error': kind}}, separators=(',', ':')).encode('utf-8')
        result = _frame(_encoded_id(request_id), b'error', body)
    except Exception:
        failed = True
    if failed:
        raise SourceReadRpcSchemaError('source_read.invalid_error')
    return result

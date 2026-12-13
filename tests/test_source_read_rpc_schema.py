"""Pure public wire fixtures; no runtime/security/provider or context imports."""
from contextlib import redirect_stdout
from dataclasses import FrozenInstanceError
from datetime import date, datetime
import io
import json
import unittest
from unittest.mock import patch
from uuid import UUID

from home_mcp_server import source_read_rpc_schema as subject


SOURCE = 'aabbccdd-0000-4000-8000-000000000001'
VIEW = 'home/sources/google/view'
WINDOWS = {
    'home/sources/google/read_freebusy': 'freebusy',
    'home/sources/google/read_summary': 'summary',
    'home/sources/google/read_details': 'details',
}


def arguments(**changes):
    return {'source_id': SOURCE, 'chosen_date': '2024-02-29', 'kind': 'day'} | changes


class SourceArgumentTests(unittest.TestCase):
    def test_view_absence_is_all_but_explicit_null_or_empty_denies(self):
        self.assertEqual(subject.parse_source_read_arguments(VIEW, {}), subject.SourceViewArguments(None))
        self.assertEqual(subject.parse_source_read_arguments(VIEW, {'source_id': SOURCE}).source_id, UUID(SOURCE))
        for invalid in (None, '', True, 1, UUID(SOURCE), '00000000-0000-0000-0000-000000000000'):
            with self.subTest(kind=type(invalid)), self.assertRaises(subject.SourceReadRpcSchemaError):
                subject.parse_source_read_arguments(VIEW, {'source_id': invalid})

    def test_method_sets_ceiling_and_returns_frozen_real_date_uuid_values(self):
        for method, ceiling in WINDOWS.items():
            for kind in ('day', 'week'):
                parsed = subject.parse_source_read_arguments(method, arguments(kind=kind))
                self.assertIs(type(parsed), subject.SourceWindowArguments)
                self.assertIs(type(parsed.chosen_date), date)
                self.assertEqual((parsed.source_id, parsed.chosen_date, parsed.kind, parsed.ceiling),
                                 (UUID(SOURCE), date(2024,2,29), kind, ceiling))
                with self.assertRaises(FrozenInstanceError): parsed.ceiling = 'details'

    def test_source_uuid_must_be_canonical_nonzero_string(self):
        for value in (SOURCE.upper(), UUID(SOURCE).hex, '{'+SOURCE+'}', 'urn:uuid:'+SOURCE,
                      ' '+SOURCE, SOURCE+' ', '00000000-0000-0000-0000-000000000000',
                      False, 42, None, UUID(SOURCE), 'not-an-id'):
            with self.subTest(value=value), self.assertRaises(subject.SourceReadRpcSchemaError):
                subject.parse_source_read_arguments(next(iter(WINDOWS)), arguments(source_id=value))

    def test_dates_require_exact_iso_real_civil_date(self):
        for value in ('2023-02-29', '2024-02-30', '0000-01-01', '2024-13-01', '20240229',
                      '2024-W09-4', '2024-2-29', '2024-02-29T00:00:00', '2024-02-29\n',
                      '２０２４-02-29', True, date(2024,2,29), datetime(2024,2,29), None):
            with self.subTest(value=value), self.assertRaises(subject.SourceReadRpcSchemaError):
                subject.parse_source_read_arguments(next(iter(WINDOWS)), arguments(chosen_date=value))
        for value in ('0001-01-01', '9999-12-31'):
            self.assertEqual(subject.parse_source_read_arguments(next(iter(WINDOWS)), arguments(chosen_date=value)).chosen_date.isoformat(), value)

    def test_kind_method_and_container_types_are_closed(self):
        class Dictionary(dict): pass
        for kind in ('DAY', 'month', '', None, True, 1):
            with self.assertRaises(subject.SourceReadRpcSchemaError):
                subject.parse_source_read_arguments(next(iter(WINDOWS)), arguments(kind=kind))
        for method in ('home/tasks/list', VIEW+'/', VIEW.upper(), None, True, []):
            with self.assertRaisesRegex(subject.SourceReadRpcSchemaError, '^source_read.unknown_method$'):
                subject.parse_source_read_arguments(method, {})
        for value in (None, [], True, Dictionary(), {1:'not a key'}):
            with self.assertRaises(subject.SourceReadRpcSchemaError): subject.parse_source_read_arguments(VIEW, value)

    def test_required_and_unknown_keys_including_meta_and_authority_deny(self):
        method = next(iter(WINDOWS))
        for missing in arguments():
            value = arguments(); del value[missing]
            with self.assertRaises(subject.SourceReadRpcSchemaError): subject.parse_source_read_arguments(method, value)
        for key in ('_meta', 'com.becatti.bcgmcp/request-context', 'context', 'request_context',
                    'owner', 'owner_principal_id', 'role', 'sourceRole', 'ref', 'url', 'window',
                    'projection', 'ceiling', 'timezone', 'chosen_date'):
            with self.subTest(key=key), self.assertRaises(subject.SourceReadRpcSchemaError):
                subject.parse_source_read_arguments(VIEW, {key: None})
            if key not in arguments():
                with self.assertRaises(subject.SourceReadRpcSchemaError):
                    subject.parse_source_read_arguments(method, arguments() | {key: None})

    def test_table_is_exact_immutable_metadata_not_handlers(self):
        self.assertEqual(set(subject.SOURCE_READ_METHODS), {VIEW, *WINDOWS})
        source = subject.SOURCE_READ_METHODS[VIEW]
        self.assertEqual((source.operation, source.resource_type, source.ceiling), ('calendar.source.read','calendar.source',None))
        with self.assertRaises(TypeError): subject.SOURCE_READ_METHODS['extra'] = source
        with self.assertRaises(FrozenInstanceError): source.operation = 'control'


class SourceFrameTests(unittest.TestCase):
    def denied(self, call, code):
        with self.assertRaises(subject.SourceReadRpcSchemaError) as caught: call()
        self.assertEqual(caught.exception.args, (code,))
        self.assertIsNone(caught.exception.__cause__)
        self.assertIsNone(caught.exception.__context__)

    def test_request_id_is_validated_before_a_payload_exists(self):
        for value in (None, True, False, 1.0, float('nan'), float('inf'), [], {}, '', 'a'*129,
                      '\ud800', subject.MAX_SAFE_ID+1, -subject.MAX_SAFE_ID-1):
            self.denied(lambda:subject.make_source_rpc_encoder(value), 'source_read.invalid_id')
        for value in (0, 1, -1, subject.MAX_SAFE_ID, -subject.MAX_SAFE_ID, 'safe', '🙂'*128):
            self.assertEqual(json.loads(subject.make_source_rpc_encoder(value)(b'{}'))['id'], value)

    def test_exact_single_structured_result_and_inner_bytes_preserved(self):
        inner = ' {"title":"Café 🙂","note":"line\\nnext","finite":1.25} '.encode('utf-8')
        encoded = subject.make_source_rpc_encoder(7)(inner)
        self.assertIs(type(encoded), bytes)
        self.assertIn(b'"result":'+inner+b'}\n', encoded)
        value = json.loads(encoded)
        self.assertEqual(set(value), {'jsonrpc','id','result'})
        self.assertEqual(value['result'], json.loads(inner))
        self.assertEqual(value['jsonrpc'], '2.0')
        self.assertNotIn('content', value)
        self.assertEqual(encoded.count(b'\n'), 1)
        self.assertNotIn(b'\r', encoded)

    def test_id_escaping_cannot_inject_a_second_field_or_frame(self):
        identifier = '\"},\"error\":{}\\\n\r\x00🙂'
        frame = subject.make_source_rpc_encoder(identifier)(b'{"safe":true}')
        self.assertEqual(json.loads(frame)['id'], identifier)
        self.assertEqual(set(json.loads(frame)), {'jsonrpc','id','result'})
        self.assertEqual(frame.count(b'\n'), 1)
        self.assertNotIn(b'\r', frame)

    def test_inner_object_shape_utf8_duplicate_and_nonfinite_failures(self):
        invalids = (None, bytearray(b'{}'), '{}', b'', b'null', b'[]', b'1', b'"text"', b'{', b'{}{}',
            b'\xff', b'{"a":1,"a":2}', b'{"nested":{"x":1,"x":2}}',
            b'{"x":NaN}', b'{"x":Infinity}', b'{"x":-Infinity}', b'{"x":1e9999}',
            b'{"x":"\\ud800"}', b'{"\\ud800":1}', b'{\n"x":1}', b'{}\r', b'{}\n',
            b'\xef\xbb\xbf{}', b'{"x":'+b'['*2000+b']'*2000+b'}')
        encoder = subject.make_source_rpc_encoder(1)
        for value in invalids:
            with self.subTest(length=len(value) if hasattr(value,'__len__') else None):
                self.denied(lambda:encoder(value), 'source_read.invalid_body')

    def test_body_and_output_limits_are_bytes_and_include_terminal_lf(self):
        overhead = len(b'{"x":""}')
        body = b'{"x":"'+b'x'*(subject.MAX_INNER_BYTES-overhead)+b'"}'
        self.assertEqual(len(body), subject.MAX_INNER_BYTES)
        encoder = subject.make_source_rpc_encoder('id')
        frame = encoder(body)
        self.assertLessEqual(len(frame), subject.MAX_FRAME_BYTES)
        self.denied(lambda:encoder(body+b' '), 'source_read.invalid_body')
        unicode_body = json.dumps({'x':'🙂'*(subject.MAX_INNER_BYTES//4)}, ensure_ascii=False).encode('utf-8')
        self.assertLess(len(unicode_body.decode('utf-8')), subject.MAX_INNER_BYTES)
        self.denied(lambda:encoder(unicode_body), 'source_read.invalid_body')
        small = encoder(b'{}')
        with patch.object(subject, 'MAX_FRAME_BYTES', len(small)):
            self.assertEqual(encoder(b'{}'), small)
        with patch.object(subject, 'MAX_FRAME_BYTES', len(small)-1):
            self.denied(lambda:encoder(b'{}'), 'source_read.frame_limit')

    def test_explicit_depth_limit_and_quoted_delimiters(self):
        encoder = subject.make_source_rpc_encoder(1)
        allowed = b'{"x":'+b'['*63+b'0'+b']'*63+b'}'
        self.assertEqual(json.loads(encoder(allowed))['result'], json.loads(allowed))
        too_deep = b'{"x":'+b'['*64+b'0'+b']'*64+b'}'
        self.denied(lambda:encoder(too_deep), 'source_read.invalid_body')
        value = {'x':'\\\"'+'['*1000+'}'*1000}
        self.assertEqual(json.loads(encoder(json.dumps(value).encode()))['result'], value)

    def test_error_frames_have_fixed_code_messages_and_exact_safe_data(self):
        for code, message in ((-32602,'Invalid params.'), (-32601,'Method not found.')):
            frame = subject.encode_source_rpc_standard_error('id', code)
            self.assertEqual(json.loads(frame), {'jsonrpc':'2.0','id':'id','error':{'code':code,'message':message}})
            self.assertEqual(frame.count(b'\n'), 1)
        for kind in ('invalid_request','forbidden','unavailable','timeout'):
            frame = subject.encode_source_rpc_error(1, kind)
            error = json.loads(frame)['error']
            self.assertEqual(set(error), {'code','message','data'})
            self.assertEqual(error, {'code':-32000,'message':'Source read failed.','data':{'source_read_error':kind}})
            self.assertNotIn('result', json.loads(frame))

    def test_error_helpers_reject_arbitrary_diagnostics_or_invalid_ids(self):
        for code in (True, '-32602', -32000, -32600, 0, None):
            self.denied(lambda:subject.encode_source_rpc_standard_error(1, code), 'source_read.invalid_error')
        for kind in ('raw-private-diagnostic', 'FORBIDDEN', '', None, True, {}):
            self.denied(lambda:subject.encode_source_rpc_error(1, kind), 'source_read.invalid_error')
        for value in (None, True, {}, ''):
            self.denied(lambda:subject.encode_source_rpc_error(value, 'unavailable'), 'source_read.invalid_error')

    def test_operations_are_pure_and_do_not_write_or_print(self):
        output = io.StringIO()
        with patch('builtins.open', side_effect=AssertionError('no file IO')), \
             patch('socket.socket', side_effect=AssertionError('no network')), redirect_stdout(output):
            parsed = subject.parse_source_read_arguments(VIEW, {})
            encoder = subject.make_source_rpc_encoder(3)
            self.assertEqual(json.loads(encoder(b'{}'))['result'], {})
            subject.encode_source_rpc_error(3, 'unavailable')
            self.assertIsNone(parsed.source_id)
        self.assertEqual(output.getvalue(), '')


if __name__ == '__main__':
    unittest.main()

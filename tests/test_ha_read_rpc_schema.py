"""Pure unregistered HA wire contract; no product identity, provider or config."""
from dataclasses import FrozenInstanceError
import json
import unittest
from uuid import UUID
from home_mcp_server.ha_read_rpc_schema import (
    HA_SOURCE_READ_METHODS, HaSourceViewArguments, HaStateArguments,
    parse_ha_source_read_arguments, SourceReadRpcSchemaError,
    make_source_rpc_encoder, encode_source_rpc_error, encode_source_rpc_standard_error,
)
from home_mcp_server.source_read_rpc_schema import SOURCE_READ_METHODS

VIEW='home/sources/home_assistant/view'
READ='home/sources/home_assistant/read_state'
SOURCE=str(UUID(int=1));BINDING=str(UUID(int=2))

class HaRpcSchemaTests(unittest.TestCase):
    def test_separate_immutable_two_method_metadata_google_stays_four(self):
        self.assertEqual(set(HA_SOURCE_READ_METHODS),{VIEW,READ})
        self.assertEqual(len(SOURCE_READ_METHODS),4)
        self.assertTrue(all(name.startswith('home/sources/google/') for name in SOURCE_READ_METHODS))
        self.assertEqual(HA_SOURCE_READ_METHODS[READ].tool_name,'home_ha_entity_read_state')
        with self.assertRaises(TypeError):HA_SOURCE_READ_METHODS['other']=None

    def test_optional_absent_view_and_required_exact_pair(self):
        self.assertEqual(parse_ha_source_read_arguments(VIEW,{}),HaSourceViewArguments(None))
        value=parse_ha_source_read_arguments(VIEW,{'source_id':SOURCE})
        self.assertEqual(value.source_id,UUID(SOURCE))
        state=parse_ha_source_read_arguments(READ,{'source_id':SOURCE,'binding_id':BINDING})
        self.assertEqual(state,HaStateArguments(UUID(SOURCE),UUID(BINDING)))
        with self.assertRaises(FrozenInstanceError):state.source_id=UUID(int=4)
        with self.assertRaises(SourceReadRpcSchemaError):HaStateArguments(SOURCE,UUID(BINDING))

    def test_closed_fields_types_and_canonical_nonzero_uuid(self):
        for value in (None,'',True,0,UUID(SOURCE),SOURCE.upper().replace('0001','ABCD'),str(UUID(int=0)),SOURCE.replace('-','')):
            with self.subTest(value=value),self.assertRaises(SourceReadRpcSchemaError):
                parse_ha_source_read_arguments(VIEW,{'source_id':value})
        for extra in ('_meta','context','owner','ref','url','entity_id','projection','control','read_context'):
            with self.subTest(extra=extra),self.assertRaises(SourceReadRpcSchemaError):
                parse_ha_source_read_arguments(READ,{'source_id':SOURCE,'binding_id':BINDING,extra:'forbidden'})
        for args in ({},{'source_id':SOURCE},{'binding_id':BINDING},[],{'source_id':SOURCE,'binding_id':None}):
            with self.subTest(args=args),self.assertRaises(SourceReadRpcSchemaError):parse_ha_source_read_arguments(READ,args)
        with self.assertRaises(SourceReadRpcSchemaError):parse_ha_source_read_arguments('home/sources/google/view',{})

    def test_public_generic_frame_and_safe_errors_reused(self):
        frame=make_source_rpc_encoder('Café🙂')(b'{"devices":[],"page":{"state":"complete"}}')
        self.assertEqual(frame.count(b'\n'),1);self.assertEqual(json.loads(frame)['id'],'Café🙂')
        self.assertEqual(json.loads(encode_source_rpc_error(1,'forbidden'))['error']['data'],{'source_read_error':'forbidden'})
        self.assertEqual(json.loads(encode_source_rpc_standard_error(1,-32602))['error']['code'],-32602)

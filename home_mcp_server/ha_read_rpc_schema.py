"""Pure dormant HA wire metadata. No identity, permission, registration or I/O."""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from uuid import UUID

from .source_read_rpc_schema import (
    SourceReadRpcSchemaError, make_source_rpc_encoder,
    encode_source_rpc_error, encode_source_rpc_standard_error,
)


@dataclass(frozen=True, slots=True)
class HaReadMethodContract:
    tool_name: str
    operation: str
    resource_type: str


HA_SOURCE_READ_METHODS = MappingProxyType({
    'home/sources/home_assistant/view': HaReadMethodContract(
        'home_ha_instance_view', 'instance.read', 'home_assistant.instance'),
    'home/sources/home_assistant/read_state': HaReadMethodContract(
        'home_ha_entity_read_state', 'entity.read_state', 'home_assistant.entity'),
})


@dataclass(frozen=True, slots=True)
class HaSourceViewArguments:
    source_id: UUID | None

    def __post_init__(self):
        if self.source_id is not None and (type(self.source_id) is not UUID or not self.source_id.int):
            raise SourceReadRpcSchemaError('source_read.invalid_arguments')


@dataclass(frozen=True, slots=True)
class HaStateArguments:
    source_id: UUID
    binding_id: UUID

    def __post_init__(self):
        if any(type(value) is not UUID or not value.int for value in (self.source_id,self.binding_id)):
            raise SourceReadRpcSchemaError('source_read.invalid_arguments')


def parse_ha_source_read_arguments(method: str, arguments: dict) -> HaSourceViewArguments | HaStateArguments:
    """Root must verify/remove reserved _meta BEFORE calling this pure parser."""
    result = None
    error = None
    try:
        if type(method) is not str or len(method) > 64 or method not in HA_SOURCE_READ_METHODS:
            error = 'source_read.unknown_method'
            raise ValueError
        if type(arguments) is not dict or len(arguments) > 2 or any(type(key) is not str for key in arguments):
            raise ValueError
        def handle(value):
            if type(value) is not str or len(value) != 36:
                raise ValueError
            parsed = UUID(value)
            if not parsed.int or str(parsed) != value:
                raise ValueError
            return parsed
        if method == 'home/sources/home_assistant/view':
            if set(arguments) - {'source_id'}:
                raise ValueError
            result = HaSourceViewArguments(handle(arguments['source_id']) if 'source_id' in arguments else None)
        else:
            if set(arguments) != {'source_id', 'binding_id'}:
                raise ValueError
            result = HaStateArguments(handle(arguments['source_id']), handle(arguments['binding_id']))
    except Exception:
        error = error or 'source_read.invalid_arguments'
    if error is not None:
        raise SourceReadRpcSchemaError(error)
    return result

"""Trusted optional Google RPC composition; no startup source/secret reads."""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable

from .security import Action, RequestContext, ToolSecurityDescriptor
from .security.resource_resolution import reject_single_target_resolution
from .security.mounted_secrets import MountedVersionedSecretStore
from .source_read_registry import ProtectedReadSpecRegistry
from .source_read_broker import GoogleReadBroker, GoogleReadTools
from .source_read_rpc_schema import SOURCE_READ_METHODS, SourceViewArguments, SourceWindowArguments
from .source_read_schemas import Projection
from .integrations.calendar.time_windows import WindowKind

SOURCE_RPC_TOOL_NAMES = MappingProxyType({
    'home/sources/google/view': 'home_google_source_view',
    'home/sources/google/read_freebusy': 'home_google_read_freebusy',
    'home/sources/google/read_summary': 'home_google_read_summary',
    'home/sources/google/read_details': 'home_google_read_details',
})


@dataclass(frozen=True)
class RpcReadBinding:
    method: str
    descriptor: ToolSecurityDescriptor
    handler: Callable

    def __post_init__(self):
        contract = SOURCE_READ_METHODS.get(self.method)
        d = self.descriptor
        if (contract is None or type(d) is not ToolSecurityDescriptor or d.tool_name != SOURCE_RPC_TOOL_NAMES[self.method]
                or d.operation != contract.operation or d.resource_type != contract.resource_type
                or d.action is not Action.VIEW or d.connector_audience != 'calendar'
                or d.target_resolver is not reject_single_target_resolution
                or d.requires_prepared_mutation is not False or not callable(self.handler)):
            raise ValueError('Invalid source RPC binding.')


class SourceReadRuntime:
    """Constructed only at the trusted canonical factory callsite, never from a UI bundle."""
    def __init__(self, spec_file: str, secret_root: str):
        self._registry = ProtectedReadSpecRegistry(spec_file)
        self._secrets = MountedVersionedSecretStore(secret_root, enabled=True)
        self._broker = None
        bindings = {}
        for method, contract in SOURCE_READ_METHODS.items():
            tool_name = SOURCE_RPC_TOOL_NAMES[method]
            descriptor = ToolSecurityDescriptor(
                descriptor_id='home-mcp.'+tool_name, descriptor_version=1, tool_name=tool_name,
                action=Action.VIEW, operation=contract.operation, resource_type=contract.resource_type,
                connector_audience='calendar', target_resolver=reject_single_target_resolution,
                annotations={'readOnlyHint': True, 'destructiveHint': False})
            bindings[method] = RpcReadBinding(method, descriptor,
                self.view if contract.ceiling is None else self.window)
        self.bindings = MappingProxyType(bindings)

    def connect(self, security):
        if self._broker is not None:
            raise ValueError('Source RPC dependencies already bound.')
        for name, binding in self.bindings.items():
            if security.kernel.registry.require(binding.descriptor.tool_name) is not binding.descriptor:
                raise ValueError('Source RPC registry identity mismatch.')
        self._broker = GoogleReadBroker(security, self._registry, self._secrets, GoogleReadTools(
            'home_google_source_view', 'home_google_read_details',
            'home_google_read_summary', 'home_google_read_freebusy'), enabled=True)

    def view(self, context: RequestContext, arguments: SourceViewArguments, encoder):
        if self._broker is None or type(arguments) is not SourceViewArguments:
            raise ValueError('Source RPC unavailable.')
        return self._broker.view_sources(context, arguments.source_id, encode_response=encoder)

    def window(self, context: RequestContext, arguments: SourceWindowArguments, encoder):
        if self._broker is None or type(arguments) is not SourceWindowArguments:
            raise ValueError('Source RPC unavailable.')
        return self._broker.read_calendar(context, arguments.source_id,
            chosen_date=arguments.chosen_date, kind=WindowKind(arguments.kind),
            maximum_projection=Projection(arguments.ceiling), encode_response=encoder)

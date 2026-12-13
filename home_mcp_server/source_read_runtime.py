"""Trusted optional source RPC composition; no startup source/secret reads."""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Callable
import inspect
import sys

from .security import Action, RequestContext, ToolSecurityDescriptor
from .security.resource_resolution import reject_single_target_resolution
from .security.mounted_secrets import MountedVersionedSecretStore
from .source_read_registry import ProtectedReadSpecRegistry
from .source_read_rpc_schema import SOURCE_READ_METHODS, SourceViewArguments, SourceWindowArguments
from .ha_read_rpc_schema import HA_SOURCE_READ_METHODS, HaSourceViewArguments, HaStateArguments

SOURCE_RPC_TOOL_NAMES = MappingProxyType({
    'home/sources/google/view': 'home_google_source_view',
    'home/sources/google/read_freebusy': 'home_google_read_freebusy',
    'home/sources/google/read_summary': 'home_google_read_summary',
    'home/sources/google/read_details': 'home_google_read_details',
})


@dataclass(frozen=True)
class RpcReadContract:
    tool_name: str
    operation: str
    resource_type: str
    audience: str


SOURCE_RPC_CONTRACTS = MappingProxyType({
    **{method: RpcReadContract(SOURCE_RPC_TOOL_NAMES[method], contract.operation,
        contract.resource_type, 'calendar') for method, contract in SOURCE_READ_METHODS.items()},
    **{method: RpcReadContract(contract.tool_name, contract.operation, contract.resource_type,
        'home_assistant') for method, contract in HA_SOURCE_READ_METHODS.items()},
})
SOURCE_RPC_GROUPS = (frozenset(SOURCE_READ_METHODS), frozenset(HA_SOURCE_READ_METHODS))


def selected_source_methods(google_enabled: bool, ha_enabled: bool) -> frozenset[str]:
    if type(google_enabled) is not bool or type(ha_enabled) is not bool:
        raise ValueError('Invalid source selection.')
    return (SOURCE_RPC_GROUPS[0] if google_enabled else frozenset()) | (
        SOURCE_RPC_GROUPS[1] if ha_enabled else frozenset())


@dataclass(frozen=True)
class RpcReadBinding:
    method: str
    descriptor: ToolSecurityDescriptor
    handler: Callable

    def __post_init__(self):
        contract = SOURCE_RPC_CONTRACTS.get(self.method) if type(self.method) is str else None
        d = self.descriptor
        if (contract is None or type(d) is not ToolSecurityDescriptor or d.tool_name != contract.tool_name
                or d.operation != contract.operation or d.resource_type != contract.resource_type
                or d.action is not Action.VIEW or d.connector_audience != contract.audience
                or d.target_resolver is not reject_single_target_resolution
                or d.requires_prepared_mutation is not False or not callable(self.handler)
                or inspect.iscoroutinefunction(self.handler) or inspect.isasyncgenfunction(self.handler)):
            raise ValueError('Invalid source RPC binding.')


class SourceReadRuntime:
    """Constructed only at the trusted canonical factory callsite, never from a UI bundle."""
    def __init__(self, spec_file: str, secret_root: str, *, google_enabled=True, ha_enabled=False):
        selected = selected_source_methods(google_enabled, ha_enabled)
        if ha_enabled and sys.version_info[:2] < (3, 11):
            raise ValueError('HA source reads require Python 3.11 or later.')
        self._registry = ProtectedReadSpecRegistry(spec_file)
        self._secrets = MountedVersionedSecretStore(secret_root, enabled=True)
        self._broker = None
        self._ha_broker = None
        self._connected = False
        bindings = {}
        for method, contract in SOURCE_RPC_CONTRACTS.items():
            if method not in selected:
                continue
            tool_name = contract.tool_name
            descriptor = ToolSecurityDescriptor(
                descriptor_id='home-mcp.'+tool_name, descriptor_version=1, tool_name=tool_name,
                action=Action.VIEW, operation=contract.operation, resource_type=contract.resource_type,
                connector_audience=contract.audience, target_resolver=reject_single_target_resolution,
                annotations={'readOnlyHint': True, 'destructiveHint': False})
            if contract.audience == 'calendar':
                handler = self.view if SOURCE_READ_METHODS[method].ceiling is None else self.window
            else:
                handler = self.device_view if method.endswith('/view') else self.device_state
            bindings[method] = RpcReadBinding(method, descriptor, handler)
        self.bindings = MappingProxyType(bindings)

    def connect(self, security):
        if self._connected:
            raise ValueError('Source RPC dependencies already bound.')
        for name, binding in self.bindings.items():
            if security.kernel.registry.require(binding.descriptor.tool_name) is not binding.descriptor:
                raise ValueError('Source RPC registry identity mismatch.')
        if SOURCE_RPC_GROUPS[0].issubset(self.bindings):
            from .source_read_broker import GoogleReadBroker, GoogleReadTools
            self._broker = GoogleReadBroker(security, self._registry, self._secrets, GoogleReadTools(
                'home_google_source_view', 'home_google_read_details',
                'home_google_read_summary', 'home_google_read_freebusy'), enabled=True)
        if SOURCE_RPC_GROUPS[1].issubset(self.bindings):
            from .ha_read_broker import HomeAssistantReadBroker, HaReadTools
            self._ha_broker = HomeAssistantReadBroker(security, self._registry, self._secrets,
                HaReadTools(), enabled=True)
        self._connected = True

    def view(self, context: RequestContext, arguments: SourceViewArguments, encoder):
        if self._broker is None or type(arguments) is not SourceViewArguments:
            raise ValueError('Source RPC unavailable.')
        return self._broker.view_sources(context, arguments.source_id, encode_response=encoder)

    def window(self, context: RequestContext, arguments: SourceWindowArguments, encoder):
        if self._broker is None or type(arguments) is not SourceWindowArguments:
            raise ValueError('Source RPC unavailable.')
        from .source_read_schemas import Projection
        from .integrations.calendar.time_windows import WindowKind
        return self._broker.read_calendar(context, arguments.source_id,
            chosen_date=arguments.chosen_date, kind=WindowKind(arguments.kind),
            maximum_projection=Projection(arguments.ceiling), encode_response=encoder)

    def device_view(self, context: RequestContext, arguments: HaSourceViewArguments, encoder):
        if self._ha_broker is None or type(arguments) is not HaSourceViewArguments:
            raise ValueError('Source RPC unavailable.')
        return self._ha_broker.view_devices(context, arguments.source_id, encode_response=encoder)

    def device_state(self, context: RequestContext, arguments: HaStateArguments, encoder):
        if self._ha_broker is None or type(arguments) is not HaStateArguments:
            raise ValueError('Source RPC unavailable.')
        return self._ha_broker.read_device(context, arguments.source_id, arguments.binding_id,
            encode_response=encoder)

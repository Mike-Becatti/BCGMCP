"""Fail-closed shared runtime for authenticated family MCP dispatch."""
from __future__ import annotations

import copy
from dataclasses import dataclass, field, replace
from datetime import datetime
import importlib
import inspect
import os
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Any, Callable, Mapping, Protocol

if TYPE_CHECKING:
    from .icloud_broker import ICloudBroker

from .security import (
    Action,
    AuthorizedToolCall,
    DescriptorRegistry,
    RequestContext,
    ResourceRef,
    StartupProfile,
    ToolAuthorizationResult,
    ToolSecurityDescriptor,
)
from .todoist import TODOIST_TOOLS, TodoistClient, TodoistSettings, call_todoist_tool
from .trello import TRELLO_TOOLS, TrelloReadClient, TrelloSettings, call_trello_tool
from .task_rpc import TaskBrokerLike
from .task_schemas import family_task_tools


REQUEST_CONTEXT_META_KEY = "com.becatti.bcgmcp/request-context"
PROPOSAL_META_KEY = "com.becatti.bcgmcp/proposal"
DISPATCHER_AUDIENCE = "home-mcp-dispatcher"


class ContextVerifierLike(Protocol):
    def verify(
        self,
        envelope: str,
        *,
        expected_profile: StartupProfile,
        audience: str,
        now: datetime,
    ) -> RequestContext: ...


class SecurityKernelLike(Protocol):
    registry: DescriptorRegistry

    def authorize_tool(
        self,
        context: RequestContext | None,
        tool_name: str,
        arguments: Mapping[str, Any],
        now: datetime,
    ) -> ToolAuthorizationResult: ...

    def list_authorized_resources(
        self,
        context: RequestContext | None,
        tool_name: str,
        resources: tuple[ResourceRef, ...],
        now: datetime,
    ) -> tuple[ResourceRef, ...]: ...


class SecurityAuditLike(Protocol):
    """Security-owned adapter that persists redacted canonical audit events."""

    def record_authorization(
        self,
        context: RequestContext,
        tool_name: str,
        result: ToolAuthorizationResult,
        *,
        now: datetime,
    ) -> None: ...

    def record_outcome(
        self,
        call: AuthorizedToolCall,
        result: Mapping[str, Any] | None,
        outcome: str,
        *,
        now: datetime,
    ) -> None: ...


class ProposalCoordinatorLike(Protocol):
    """Security-owned durable proposal claim and outcome state machine."""

    def claim(
        self,
        evidence: str,
        call: AuthorizedToolCall,
        *,
        now: datetime,
    ) -> object: ...

    def mark_executing(self, lease: object, *, now: datetime) -> None: ...

    def record_result(
        self,
        lease: object,
        result: Mapping[str, Any],
        *,
        now: datetime,
    ) -> str: ...

    def mark_ambiguous_after_dispatch(self, lease: object, *, now: datetime) -> None: ...

    def mark_failed_before_effect(self, lease: object, *, now: datetime) -> None: ...


@dataclass(frozen=True)
class FamilySecurityDependencies:
    verifier: ContextVerifierLike
    kernel: SecurityKernelLike
    audit: SecurityAuditLike
    proposals: ProposalCoordinatorLike


ToolHandler = Callable[[AuthorizedToolCall], dict[str, Any]]


@dataclass(frozen=True)
class ToolBinding:
    tool: Mapping[str, Any]
    descriptor: Any
    handler: ToolHandler
    inventory_key: str | None = None
    model_visible: bool = True

    def __post_init__(self) -> None:
        name = self.tool.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError("A tool binding requires a named MCP tool.")
        if getattr(self.descriptor, "tool_name", None) != name:
            raise ValueError(f"Tool descriptor mismatch for {name}.")
        operation = getattr(self.descriptor, "operation", None)
        if not isinstance(operation, str) or not operation.strip():
            raise ValueError(f"Tool descriptor operation is missing for {name}.")
        if self.inventory_key is not None and not self.inventory_key.strip():
            raise ValueError(f"Inventory key is invalid for {name}.")


@dataclass(frozen=True)
class ServerRuntime:
    profile: StartupProfile
    bindings: Mapping[str, ToolBinding]
    registry: DescriptorRegistry
    security: FamilySecurityDependencies
    task_broker: TaskBrokerLike | None = None
    rpc_bindings: Mapping[str, Any] = field(default_factory=dict)
    icloud_broker: ICloudBroker | None = None

    def __post_init__(self) -> None:
        if self.profile is not StartupProfile.FAMILY:
            raise ValueError("The secured shared runtime is family-only.")
        copied = dict(self.bindings)
        rpc = dict(self.rpc_bindings)
        if rpc:
            from .source_read_runtime import RpcReadBinding, SOURCE_RPC_GROUPS
            if any(type(b) is not RpcReadBinding or name != b.method for name, b in rpc.items()):
                raise ValueError("Invalid source RPC bindings.")
            if frozenset(rpc) not in {SOURCE_RPC_GROUPS[0], SOURCE_RPC_GROUPS[1],
                    SOURCE_RPC_GROUPS[0] | SOURCE_RPC_GROUPS[1]}:
                raise ValueError("Every source RPC requires a real binding.")
        rpc_names = {b.descriptor.tool_name for b in rpc.values()}
        if len(rpc_names) != len(rpc) or set(copied) & (set(rpc) | rpc_names):
            raise ValueError("RPC and tool bindings must not overlap.")
        if any(name != binding.tool["name"] for name, binding in copied.items()):
            raise ValueError("Runtime binding names are inconsistent.")
        if any(name.lower().startswith("ynab_") for name in copied):
            raise ValueError("The family runtime cannot register YNAB tools.")
        descriptors = self.registry.list()
        if {descriptor.tool_name for descriptor in descriptors} != set(copied) | rpc_names:
            raise ValueError("Every family tool requires exactly one registered descriptor.")
        for descriptor in descriptors:
            audience = str(getattr(descriptor, "connector_audience", "")).lower()
            operation = getattr(descriptor, "operation", None)
            if (
                not isinstance(operation, str)
                or not operation.strip()
                or audience == "ynab"
                or audience.endswith(".ynab")
                or audience.endswith(":ynab")
            ):
                raise ValueError("The family descriptor registry is invalid.")
        if self.security.kernel.registry is not self.registry:
            raise ValueError("The security kernel must use the server-owned descriptor registry.")
        object.__setattr__(self, "bindings", MappingProxyType(copied))
        for name, binding in {**copied, **rpc}.items():
            if self.registry.require(binding.descriptor.tool_name) is not binding.descriptor:
                raise ValueError("Binding descriptor identity mismatch.")
        object.__setattr__(self, "rpc_bindings", MappingProxyType(rpc))

    def catalog(self) -> list[dict[str, Any]]:
        return [copy.deepcopy(dict(self.bindings[name].tool)) for name in sorted(self.bindings)
                if self.bindings[name].model_visible]


def load_family_runtime(factory_path: str | None, database_value: str | None, *, icloud_resolver=None) -> ServerRuntime:
    """Load production family dependencies without any development fallback."""
    factory = _load_factory(factory_path)
    mode = os.environ.get('HOME_MCP_GOOGLE_READS', 'off')
    if mode not in {'off', 'read-only'}:
        raise ValueError('HOME_MCP_GOOGLE_READS must be off or read-only.')
    ha_mode = os.environ.get('HOME_MCP_HA_READS', 'off')
    if ha_mode not in {'off', 'read-only'}:
        raise ValueError('HOME_MCP_HA_READS must be off or read-only.')
    source = None
    if mode == 'read-only' or ha_mode == 'read-only':
        from .security.factories import create_mcp_security_runtime
        if factory is not create_mcp_security_runtime:
            raise ValueError('Source reads require the canonical security factory.')
        from .source_read_runtime import SourceReadRuntime, selected_source_methods
        spec_file = os.environ.get('HOME_MCP_SOURCE_READ_SPEC_FILE')
        secret_root = os.environ.get('HOME_MCP_MOUNTED_SECRET_ROOT')
        if not spec_file or not secret_root:
            raise ValueError('Source reads require fixed protected source and credential paths.')
        try:
            source = SourceReadRuntime(spec_file, secret_root, google_enabled=mode == 'read-only',
                ha_enabled=ha_mode == 'read-only')
            if frozenset(source.bindings) != selected_source_methods(mode == 'read-only', ha_mode == 'read-only'):
                raise ValueError('Source selection mismatch.')
        except (PermissionError, ValueError, TypeError):
            raise ValueError('Source read configuration is invalid.') from None
    database_path = _security_database(database_value)
    bindings = _family_bindings()
    if icloud_resolver is not None:
        from .icloud_broker import ICloudBroker, owner_bindings
        from .security.factories import create_mcp_security_runtime
        if factory is not create_mcp_security_runtime or not callable(icloud_resolver):
            raise ValueError("Calendar management requires the canonical runtime.")
        bindings.update(owner_bindings())
    rpc_bindings = source.bindings if source is not None else {}
    registry = DescriptorRegistry(binding.descriptor for binding in (*bindings.values(), *rpc_bindings.values()))
    dependencies = factory(
        expected_profile=StartupProfile.FAMILY,
        registry=registry,
        database_path=database_path,
    )
    if not isinstance(dependencies, FamilySecurityDependencies):
        raise ValueError("HOME_MCP_SECURITY_FACTORY returned an invalid dependency bundle.")
    if source is not None:
        source.connect(dependencies)
    runtime = ServerRuntime(StartupProfile.FAMILY, bindings, registry, dependencies, rpc_bindings=rpc_bindings)
    return replace(runtime, task_broker=_create_task_broker(runtime),
                   icloud_broker=ICloudBroker(runtime, icloud_resolver) if icloud_resolver is not None else None)


def _create_task_broker(runtime: ServerRuntime):
    from .integrations.tasks.domain import TaskDomainAdapter
    from .security.proposals import canonical_task_digest
    from .task_broker import FamilyTaskBroker

    factories = {}
    for audience, settings_type, client_type in (
        ("todoist", TodoistSettings, TodoistClient),
        ("trello", TrelloSettings, TrelloReadClient),
    ):
        settings = settings_type.optional_from_env()
        if settings is None:
            continue
        client = client_type(settings)

        def adapter_factory(context, preflight, *, provider=audience, selected=client, config=settings):
            registry = runtime.security.kernel.connector_directories
            candidates = [
                registry.for_collection(provider, collection)
                for collection in preflight.collection_ids
                if provider != "todoist" or collection == config.project_id
            ]
            candidates = [directory for directory in candidates if directory is not None]
            if len(candidates) != 1:
                raise ValueError("Task collection is missing or ambiguous.")
            return TaskDomainAdapter(
                todoist=selected if provider == "todoist" else None,
                trello=selected if provider == "trello" else None,
                directory=candidates[0], canonical_digest=canonical_task_digest, context=context,
            )

        factories[audience] = adapter_factory
    return FamilyTaskBroker(runtime, factories)


def _load_factory(value: str | None) -> Callable[..., FamilySecurityDependencies]:
    if value is None or not value.strip():
        raise ValueError("HOME_MCP_SECURITY_FACTORY is required for the family profile.")
    module_name, separator, attribute = value.strip().partition(":")
    if not separator or not module_name or not attribute:
        raise ValueError("HOME_MCP_SECURITY_FACTORY must use module:function syntax.")
    try:
        factory = getattr(importlib.import_module(module_name), attribute)
    except (ImportError, AttributeError) as exc:
        raise ValueError("Unable to load HOME_MCP_SECURITY_FACTORY.") from exc
    if not callable(factory):
        raise ValueError("HOME_MCP_SECURITY_FACTORY must resolve to a callable.")
    return factory


def _security_database(value: str | None) -> Path:
    if value is None or not value.strip():
        raise ValueError("HOME_MCP_SECURITY_DATABASE is required for the family profile.")
    path = Path(value.strip())
    if not path.is_absolute():
        raise ValueError("HOME_MCP_SECURITY_DATABASE must be an absolute path.")
    return path


def _family_bindings() -> dict[str, ToolBinding]:
    """Construct only configured non-financial connectors after the profile gate."""
    bindings: dict[str, ToolBinding] = {}
    trello_settings = TrelloSettings.optional_from_env()
    if trello_settings is not None:
        client = TrelloReadClient(trello_settings)
        actions = {
            "trello_get_home_board_snapshot": (Action.VIEW, "trello.board.snapshot", "trello.board"),
            "trello_list_home_cards": (Action.VIEW, "trello.card.list", "trello.card"),
            "trello_create_home_card": (Action.CREATE, "trello.card.create", "trello.card"),
            "trello_update_home_card": (Action.UPDATE, "trello.card.update", "trello.card"),
            "trello_move_home_card": (Action.UPDATE, "trello.card.move", "trello.card"),
            "trello_complete_home_card": (Action.COMPLETE, "trello.card.complete", "trello.card"),
            "trello_reopen_home_card": (Action.UPDATE, "trello.card.reopen", "trello.card"),
            "trello_assign_home_card": (Action.UPDATE, "trello.card.assign", "trello.card"),
            "trello_reclassify_home_card": (Action.UPDATE, "trello.card.reclassify", "trello.card"),
            "trello_create_home_checklist": (Action.CREATE, "trello.checklist.create", "trello.card"),
            "trello_add_home_checklist_item": (Action.CREATE, "trello.checklist.item.create", "trello.card"),
            "trello_set_home_check_item": (Action.UPDATE, "trello.checklist.item.set_state", "trello.card"),
            "trello_update_home_check_item": (Action.UPDATE, "trello.checklist.item.update", "trello.card"),
            "trello_complete_home_check_item": (Action.COMPLETE, "trello.checklist.item.complete", "trello.card"),
            "trello_reopen_home_check_item": (Action.UPDATE, "trello.checklist.item.reopen", "trello.card"),
        }
        tools = [
            tool for tool in family_task_tools("trello")
            if client.write_enabled or tool["annotations"]["readOnlyHint"]
        ]
        for tool in tools:
            name = tool["name"]
            action, operation, resource_type = actions[name]

            def resolve_trello(
                context: RequestContext,
                arguments: Mapping[str, Any],
                resource_id: str = trello_settings.board_short_link,
                target_type: str = resource_type,
                prepared_only: bool = action is not Action.VIEW,
            ) -> ResourceRef:
                del arguments
                if prepared_only:
                    return ResourceRef(context.household_id, target_type, f"collection:{resource_id}",
                                       owner_principal_id=context.principal_id, collection_id=resource_id)
                return ResourceRef(context.household_id, target_type, resource_id)

            descriptor = _descriptor(tool, action, operation, resource_type, "trello", resolve_trello)
            bindings[name] = ToolBinding(
                copy.deepcopy(tool),
                descriptor,
                lambda call, selected=client: call_trello_tool(
                    selected, call.descriptor.tool_name, dict(call.arguments)
                ),
                "cards" if name == "trello_list_home_cards" else None,
            )

    todoist_settings = TodoistSettings.optional_from_env()
    if todoist_settings is not None:
        client = TodoistClient(todoist_settings)
        actions = {
            "todoist_get_daily_routines_snapshot": (Action.VIEW, "todoist.project.snapshot", "todoist.project"),
            "todoist_list_daily_routines": (Action.VIEW, "todoist.task.list", "todoist.task"),
            "todoist_create_daily_routine": (Action.CREATE, "todoist.task.create", "todoist.task"),
            "todoist_update_daily_routine": (Action.UPDATE, "todoist.task.update", "todoist.task"),
            "todoist_complete_daily_routine": (Action.COMPLETE, "todoist.task.complete", "todoist.task"),
            "todoist_reopen_daily_routine": (Action.UPDATE, "todoist.task.reopen", "todoist.task"),
        }
        tools = [
            tool for tool in family_task_tools("todoist")
            if client.write_enabled or tool["annotations"]["readOnlyHint"]
        ]
        for tool in tools:
            name = tool["name"]
            action, operation, resource_type = actions[name]

            def resolve_todoist(
                context: RequestContext,
                arguments: Mapping[str, Any],
                resource_id: str = todoist_settings.project_id,
                target_type: str = resource_type,
                collection_view: bool = name == "todoist_list_daily_routines",
                prepared_only: bool = action is not Action.VIEW,
            ) -> ResourceRef:
                del arguments
                if prepared_only:
                    return ResourceRef(context.household_id, target_type, f"collection:{resource_id}",
                                       owner_principal_id=context.principal_id, collection_id=resource_id)
                if collection_view:
                    return ResourceRef(
                        context.household_id,
                        target_type,
                        f"collection:{resource_id}",
                        owner_principal_id=context.principal_id,
                        collection_id=resource_id,
                    )
                return ResourceRef(context.household_id, target_type, resource_id)

            descriptor = _descriptor(tool, action, operation, resource_type, "todoist", resolve_todoist)
            bindings[name] = ToolBinding(
                copy.deepcopy(tool),
                descriptor,
                lambda call, selected=client: call_todoist_tool(
                    selected, call.descriptor.tool_name, dict(call.arguments)
                ),
                "tasks" if name == "todoist_list_daily_routines" else None,
            )
    for audience, settings in (("trello", trello_settings), ("todoist", todoist_settings)):
        if settings is None:
            continue
        tool = {
            "name": f"home_{audience}_task_options", "title": "Task options",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            "annotations": {"readOnlyHint": True},
        }

        collection = settings.project_id if audience == "todoist" else settings.board_short_link

        def options_target(context, arguments, *, target_collection=collection, provider=audience):
            return ResourceRef(context.household_id, f"{provider}.option", f"collection:{target_collection}",
                               owner_principal_id=context.principal_id, collection_id=target_collection)

        def internal_only(*args, **kwargs):
            raise ValueError("Task options require the private broker RPC.")

        descriptor = _descriptor(tool, Action.VIEW, f"{audience}.options.view",
                                 f"{audience}.option", audience, options_target)
        bindings[tool["name"]] = ToolBinding(tool, descriptor, internal_only, model_visible=False)
    return bindings


def _descriptor(
    tool: Mapping[str, Any],
    action: Action,
    operation: str,
    resource_type: str,
    audience: str,
    resolver: Callable[[RequestContext, Mapping[str, Any]], ResourceRef],
) -> ToolSecurityDescriptor:
    parameters = inspect.signature(ToolSecurityDescriptor).parameters
    if "operation" not in parameters:
        raise ValueError(
            "Canonical security operation support is unavailable; family startup denied."
        )
    name = str(tool["name"])
    return ToolSecurityDescriptor(
        descriptor_id=f"home-mcp.{name}",
        descriptor_version=1,
        tool_name=name,
        action=action,
        operation=operation,
        resource_type=resource_type,
        connector_audience=audience,
        target_resolver=resolver,
        annotations=copy.deepcopy(tool.get("annotations", {})),
        requires_prepared_mutation=action is not Action.VIEW,
    )


def validate_arguments(schema: Mapping[str, Any], value: Any) -> dict[str, Any]:
    """Validate the closed JSON-schema subset used by the current MCP tools."""
    _validate_schema(schema, value, "arguments")
    return dict(value)


def _validate_schema(schema: Mapping[str, Any], value: Any, path: str) -> None:
    if "anyOf" in schema:
        variants = schema["anyOf"]
        if not isinstance(variants, list) or not variants:
            raise ValueError("Tool schema alternatives are invalid.")
        for variant in variants:
            if not isinstance(variant, Mapping):
                raise ValueError("Tool schema alternative is invalid.")
            try:
                _validate_schema(variant, value, path)
                break
            except ValueError:
                continue
        else:
            raise ValueError(f"{path} has an invalid type.")
    expected = schema.get("type")
    if isinstance(expected, list):
        for variant in expected:
            try:
                _validate_schema({**schema, "type": variant}, value, path)
                return
            except ValueError:
                continue
        raise ValueError(f"{path} has an invalid type.")
    if expected == "object":
        if not isinstance(value, dict):
            raise ValueError(f"{path} must be an object.")
        properties = schema.get("properties", {})
        if not isinstance(properties, Mapping):
            raise ValueError("Tool schema properties are invalid.")
        required = schema.get("required", [])
        if not isinstance(required, list) or any(not isinstance(key, str) for key in required):
            raise ValueError("Tool schema required fields are invalid.")
        missing = [key for key in required if key not in value]
        if missing:
            raise ValueError(f"Missing required argument(s): {', '.join(sorted(missing))}")
        if schema.get("additionalProperties") is False:
            extras = sorted(set(value) - set(properties))
            if extras:
                raise ValueError(f"Unexpected argument(s): {', '.join(extras)}")
        for key, item in value.items():
            child = properties.get(key)
            if child is not None:
                if not isinstance(child, Mapping):
                    raise ValueError("Tool schema property is invalid.")
                _validate_schema(child, item, f"{path}.{key}")
        return
    if expected == "null":
        if value is not None:
            raise ValueError(f"{path} must be null.")
    elif expected == "string":
        if not isinstance(value, str):
            raise ValueError(f"{path} must be a string.")
    elif expected == "boolean":
        if not isinstance(value, bool):
            raise ValueError(f"{path} must be a boolean.")
    elif expected == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{path} must be an integer.")
        minimum = schema.get("minimum")
        maximum = schema.get("maximum")
        if minimum is not None and value < minimum or maximum is not None and value > maximum:
            raise ValueError(f"{path} is outside the allowed range.")
    elif expected == "array":
        if not isinstance(value, list):
            raise ValueError(f"{path} must be an array.")
        item_schema = schema.get("items", {})
        if not isinstance(item_schema, Mapping):
            raise ValueError("Tool schema array items are invalid.")
        for index, item in enumerate(value):
            _validate_schema(item_schema, item, f"{path}[{index}]")
    elif expected is not None:
        raise ValueError(f"Unsupported tool schema type: {expected}")
    enum = schema.get("enum")
    if enum is not None and value not in enum:
        raise ValueError(f"{path} is not an allowed value.")

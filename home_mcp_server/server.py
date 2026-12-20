from __future__ import annotations

import json
import copy
import os
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Mapping, TextIO

from .runtime import (
    DISPATCHER_AUDIENCE,
    PROPOSAL_META_KEY,
    REQUEST_CONTEXT_META_KEY,
    ServerRuntime,
    ToolBinding,
    load_family_runtime,
    validate_arguments,
)
from .security import Action, AuthorizedToolCall, RequestContext, ResourceRef, StartupProfile
from .security.person_labels import PersonLabelDirectory
from .tool_errors import RpcError, ToolError
from .icloud_broker import LIST as ICLOUD_LIST, OPERATIONS as ICLOUD_OPERATIONS, SHARED as ICLOUD_SHARED
from .task_rpc import TASK_RPC_SCHEMAS, validate_rpc_identifiers
from .source_read_rpc_schema import (SOURCE_READ_METHODS, SourceReadRpcSchemaError,
    make_source_rpc_encoder, parse_source_read_arguments, encode_source_rpc_error,
    encode_source_rpc_standard_error)
from .ha_read_rpc_schema import HA_SOURCE_READ_METHODS, parse_ha_source_read_arguments

SOURCE_RPC_PREFIXES = ('home/sources/google/', 'home/sources/home_assistant/')
SOURCE_LEGACY_NAMES = frozenset(SOURCE_READ_METHODS) | frozenset(HA_SOURCE_READ_METHODS) | {
    'home_google_source_view', 'home_google_read_freebusy', 'home_google_read_summary',
    'home_google_read_details', 'home_ha_instance_view', 'home_ha_entity_read_state'}

if TYPE_CHECKING:
    from .integrations.ynab.client import YnabReadClient
    from .official_ynab import OfficialYnab
from .trello import (
    TRELLO_TOOLS,
    TrelloReadClient,
    TrelloSettings,
    call_trello_tool,
)
from .todoist import (
    TODOIST_TOOLS,
    TodoistClient,
    TodoistSettings,
    call_todoist_tool,
    classify_todoist_task_person_labels,
)


SERVER_NAME = "home-mcp-server"
SERVER_VERSION = "0.3.0"
DEFAULT_PROTOCOL_VERSION = "2025-06-18"
PLAN_ID_PATTERN = re.compile(r"^(?:last-used|default|[A-Za-z0-9-]+)$")
MONTH_PATTERN = re.compile(r"^(?:current|\d{4}-\d{2}-01)$")


TOOLS: list[dict[str, Any]] = [
    {
        "name": "ynab_list_plans",
        "title": "List YNAB plans",
        "description": (
            "List the allowed My Budget plan through the direct YNAB read client. "
            "This tool cannot create or modify a plan."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "ynab_list_categories",
        "title": "List YNAB categories",
        "description": (
            "List category groups and categories for My Budget through the direct "
            "YNAB read client. This tool cannot change categories."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "plan_id": {
                    "type": "string",
                    "description": "A plan ID, 'last-used', or 'default'.",
                    "default": "last-used",
                }
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "ynab_get_month_summary",
        "title": "Get a YNAB month summary",
        "description": (
            "Read one month for a plan and return its totals and category Available "
            "balances. Amounts retain their signed YNAB milliunit values."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "plan_id": {
                    "type": "string",
                    "description": "A plan ID, 'last-used', or 'default'.",
                    "default": "last-used",
                },
                "month": {
                    "type": "string",
                    "description": "'current' or the first of a month in YYYY-MM-01 form.",
                },
            },
            "required": ["month"],
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
]


@dataclass(frozen=True)
class HomeClients:
    ynab: "YnabReadClient | None" = None
    trello: TrelloReadClient | None = None
    todoist: TodoistClient | None = None


def call_tool(client: YnabReadClient, name: str, arguments: Any) -> dict[str, Any]:
    if not isinstance(arguments, dict):
        return _tool_error("Tool arguments must be a JSON object.")

    try:
        if name == "ynab_list_plans":
            _only_keys(arguments, set())
            result = _plans(client.list_plans())
        elif name == "ynab_list_categories":
            _only_keys(arguments, {"plan_id"})
            result = _categories(client.list_categories(_optional_string(arguments, "plan_id", "last-used")))
        elif name == "ynab_get_month_summary":
            _only_keys(arguments, {"plan_id", "month"})
            plan_id = _optional_string(arguments, "plan_id", "last-used")
            month = _required_string(arguments, "month")
            result = _month_summary(client.get_month(plan_id, month))
        else:
            return _tool_error(f"Unknown tool: {name}")
    except (ValueError, ToolError) as exc:
        return _tool_error(str(exc))

    return {
        "content": [{"type": "text", "text": json.dumps(result, indent=2, ensure_ascii=False)}],
        "structuredContent": result,
        "isError": False,
    }


@dataclass(frozen=True)
class _EncodedSourceReply:
    frame: bytes


class _SourceOutputPreparationError(OSError):
    """A failed sink cannot safely publish even a protocol error."""


def serve(
    input_stream: TextIO,
    output_stream: TextIO,
    client: HomeClients | OfficialYnab | ServerRuntime,
) -> None:
    for line in input_stream:
        if not line.strip():
            continue
        request_id: Any = None
        source_write = source_flush = None
        try:
            message = json.loads(line)
            if not isinstance(message, dict):
                raise ValueError("JSON-RPC message must be an object.")
            request_id = message.get("id")
            if (isinstance(message.get('method'), str) and message['method'].startswith(SOURCE_RPC_PREFIXES)
                    and 'id' in message):
                try:
                    make_source_rpc_encoder(request_id)
                except SourceReadRpcSchemaError:
                    request_id = None
                    raise RpcError(-32600, 'Invalid JSON-RPC request.') from None
                sink = getattr(output_stream, 'buffer', None)
                source_write, source_flush = getattr(sink, 'write', None), getattr(sink, 'flush', None)
                if not callable(source_write) or not callable(source_flush):
                    raise RpcError(-32603, 'Binary source output is unavailable.')
                try:
                    output_stream.flush()
                except Exception:
                    raise _SourceOutputPreparationError('Source output preparation failed.') from None
            response = _dispatch(message, client)
        except _SourceOutputPreparationError:
            raise
        except json.JSONDecodeError:
            response = _jsonrpc_error(None, -32700, "Parse error")
        except RpcError as exc:
            response = _jsonrpc_error(request_id, exc.code, exc.message)
        except ValueError as exc:
            response = _jsonrpc_error(request_id, -32600, str(exc))
        except ToolError as exc:
            response = _jsonrpc_error(request_id, -32603, "Internal error")
        except Exception:
            response = _jsonrpc_error(request_id, -32603, "Internal error")

        if response is not None:
            if type(response) is _EncodedSourceReply:
                written = source_write(response.frame)
                if written != len(response.frame):
                    raise OSError('Incomplete source response write.')
                source_flush()
                continue
            output_stream.write(json.dumps(response, separators=(",", ":")) + "\n")
            output_stream.flush()


def _dispatch(
    message: dict[str, Any],
    client: HomeClients | OfficialYnab | ServerRuntime,
) -> dict[str, Any] | _EncodedSourceReply | None:
    if message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
        raise ValueError("Invalid JSON-RPC request.")

    method = message["method"]
    request_id = message.get("id")
    params = message.get("params", {})

    if "id" not in message:
        return None
    if method.startswith(SOURCE_RPC_PREFIXES):
        try:
            encoder = make_source_rpc_encoder(request_id)
        except SourceReadRpcSchemaError:
            return _jsonrpc_error(None, -32600, 'Invalid JSON-RPC request.')
        if not isinstance(client, ServerRuntime) or method not in client.rpc_bindings:
            return _EncodedSourceReply(encode_source_rpc_standard_error(request_id, -32601))
        return _secure_source_rpc(client, method, params, request_id, encoder)
    if method == "initialize":
        requested = params.get("protocolVersion") if isinstance(params, dict) else None
        return _jsonrpc_result(
            request_id,
            {
                "protocolVersion": requested or DEFAULT_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                "instructions": (
                    "BCG home tools with locally configured access. YNAB remains personal-only; "
                    "do not register financial tools for shared family use without approved "
                    "per-user authorization. Trello and Todoist are locked to configured BCG stores."
                ),
            },
        )
    if method == "ping":
        return _jsonrpc_result(request_id, {})
    if method in TASK_RPC_SCHEMAS:
        if not isinstance(client, ServerRuntime):
            return _jsonrpc_error(request_id, -32601, "Method not found")
        return _jsonrpc_result(request_id, _secure_task_rpc(client, method, params))
    if method == "tools/list":
        if isinstance(client, ServerRuntime):
            return _jsonrpc_result(request_id, {"tools": _secure_tools_list(client, params)})
        if not isinstance(client, HomeClients):
            return _jsonrpc_result(request_id, {"tools": client.list_tools()})
        tools = copy.deepcopy(TOOLS) if client.ynab is not None else []
        if tools:
            from .integrations.ynab.scope import locked_plan_id
        for tool in tools:
            field = tool["inputSchema"]["properties"].get("plan_id")
            if field is not None:
                field.update({"enum": [locked_plan_id()], "default": locked_plan_id(),
                              "description": "Locked to My Budget. Omit this argument to use the locked plan."})
        if client.trello is not None:
            trello_tools = [
                tool
                for tool in TRELLO_TOOLS
                if client.trello.write_enabled or tool["annotations"]["readOnlyHint"]
            ]
            tools.extend(copy.deepcopy(trello_tools))
        if client.todoist is not None:
            todoist_tools = [
                tool
                for tool in TODOIST_TOOLS
                if client.todoist.write_enabled or tool["annotations"]["readOnlyHint"]
            ]
            tools.extend(copy.deepcopy(todoist_tools))
        return _jsonrpc_result(request_id, {"tools": tools})
    if method == "tools/call":
        if isinstance(params, dict) and isinstance(params.get('name'), str) and params['name'] in SOURCE_LEGACY_NAMES:
            return _jsonrpc_result(request_id, _tool_error('Access denied.'))
        if isinstance(client, ServerRuntime):
            return _jsonrpc_result(request_id, _secure_tool_call(client, params))
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            return _jsonrpc_error(request_id, -32602, "tools/call requires a tool name.")
        if not isinstance(client, HomeClients):
            try:
                result = client.call_tool(params["name"], params.get("arguments", {}))
            except (ValueError, ToolError) as exc:
                result = _tool_error(str(exc))
            return _jsonrpc_result(request_id, result)
        name = params["name"]
        if name.startswith("trello_"):
            if client.trello is None:
                result = _tool_error("Trello is not configured for this Home MCP process.")
            else:
                result = call_trello_tool(client.trello, name, params.get("arguments", {}))
        elif name.startswith("todoist_"):
            if client.todoist is None:
                result = _tool_error("Todoist is not configured for this Home MCP process.")
            else:
                result = call_todoist_tool(client.todoist, name, params.get("arguments", {}))
        else:
            if client.ynab is None:
                result = _tool_error("YNAB is unavailable in the family profile.")
            else:
                result = call_tool(client.ynab, name, params.get("arguments", {}))
        return _jsonrpc_result(request_id, result)
    return _jsonrpc_error(request_id, -32601, f"Method not found: {method}")


def _secure_source_rpc(runtime, method, params, request_id, encoder):
    # Dedicated ingress: caller claims never become an internal RequestContext.
    if type(params) is not dict:
        return _EncodedSourceReply(encode_source_rpc_standard_error(request_id, -32602))
    try:
        metadata = params.get('_meta')
        if type(metadata) is not dict or set(metadata) != {REQUEST_CONTEXT_META_KEY}:
            raise ValueError
        context = _verified_context(runtime, params, datetime.now(timezone.utc))
    except (RpcError, ValueError):
        return _EncodedSourceReply(encode_source_rpc_error(request_id, 'invalid_request'))
    try:
        parser = parse_ha_source_read_arguments if method in HA_SOURCE_READ_METHODS else parse_source_read_arguments
        parsed = parser(method, {k: v for k, v in params.items() if k != '_meta'})
    except SourceReadRpcSchemaError:
        return _EncodedSourceReply(encode_source_rpc_standard_error(request_id, -32602))
    try:
        frame = runtime.rpc_bindings[method].handler(context, parsed, encoder)
        if type(frame) is not bytes:
            raise TypeError
        return _EncodedSourceReply(frame)
    except TimeoutError:
        kind = 'timeout'
    except Exception as error:
        from .source_read_registry import SourceRegistryError
        from .security.mounted_secrets import MountedSecretError
        from .source_read_bindings import ReadSpecError
        from .security.source_access import SourceAccessError
        if method in HA_SOURCE_READ_METHODS:
            from .ha_read_broker import HaReadError
            from .integrations.home_assistant.models import HAError
            provider_errors = (HaReadError, HAError)
        else:
            from .source_read_broker import SourceReadError
            from .integrations.calendar.models import CalendarError
            provider_errors = (SourceReadError, CalendarError)
        kind = ('unavailable' if isinstance(error, (SourceRegistryError, MountedSecretError,
                    ReadSpecError, SourceAccessError) + provider_errors)
                else 'forbidden' if isinstance(error, PermissionError) else 'unavailable')
    return _EncodedSourceReply(encode_source_rpc_error(request_id, kind))


def _secure_task_rpc(runtime: ServerRuntime, method: str, params: Any) -> dict[str, Any]:
    if not isinstance(params, dict):
        raise RpcError(-32602, "Invalid task request parameters.")
    now = datetime.now(timezone.utc)
    context = _verified_context(runtime, params, now)
    payload = {key: value for key, value in params.items() if key != "_meta"}
    try:
        validated = validate_arguments(TASK_RPC_SCHEMAS[method], payload)
        validate_rpc_identifiers(validated)
    except ValueError as exc:
        raise RpcError(-32602, str(exc)) from exc
    if method == "home/proposals/create" and validated.get("tool_name") in ICLOUD_OPERATIONS:
        if runtime.icloud_broker is None or validated["tool_name"] == ICLOUD_LIST:
            raise RpcError(-32602, "Calendar request unavailable.")
        try:
            return runtime.icloud_broker.propose(context, validated)
        except Exception:
            raise RpcError(-32602, "Calendar change unavailable. Refresh your calendar.") from None
    if runtime.task_broker is None:
        raise RpcError(-32603, "Task broker is unavailable.")
    try:
        result = runtime.task_broker.invoke(method, context, validated, now=now)
        if not isinstance(result, dict):
            raise TypeError("Task broker returned an invalid response.")
        return result
    except RpcError:
        raise
    except Exception as exc:
        raise RpcError(-32603, "Task request failed.") from exc


def _secure_tools_list(runtime: ServerRuntime, params: Any) -> list[dict[str, Any]]:
    if not isinstance(params, dict) or set(params) - {"_meta"}:
        raise RpcError(-32602, "Invalid tools/list parameters.")
    now = datetime.now(timezone.utc)
    context = _verified_context(runtime, params, now)
    tools: list[dict[str, Any]] = []
    for name in sorted(runtime.bindings):
        binding = runtime.bindings[name]
        if not binding.model_visible:
            continue
        _require_binding_descriptor(binding)
        if name == ICLOUD_SHARED:
            try:
                if runtime.icloud_broker and runtime.icloud_broker.shared_sources(context):
                    tools.append(copy.deepcopy(dict(binding.tool)))
            except Exception:
                pass
            continue
        if name in ICLOUD_OPERATIONS and runtime.icloud_broker is None:
            continue
        if (name == ICLOUD_LIST or getattr(binding.descriptor, "requires_prepared_mutation", False)
            or runtime.task_broker is not None and name in {"todoist_list_daily_routines", "trello_list_home_cards"}):
            try:
                runtime.security.proposals.authorize_preflight(context, name, {}, now=now)
            except Exception:
                continue
            tools.append(copy.deepcopy(dict(binding.tool)))
            continue
        result = runtime.security.kernel.authorize_tool(context, name, {}, now)
        try:
            runtime.security.audit.record_authorization(context, name, result, now=now)
        except Exception as exc:
            raise RpcError(-32603, "Internal error") from exc
        if result.decision.allowed:
            tools.append(copy.deepcopy(dict(binding.tool)))
    return tools


def _secure_tool_call(runtime: ServerRuntime, params: Any) -> dict[str, Any]:
    if not isinstance(params, dict) or not isinstance(params.get("name"), str):
        raise RpcError(-32602, "tools/call requires a tool name.")
    if set(params) - {"name", "arguments", "_meta"}:
        raise RpcError(-32602, "Invalid tools/call parameters.")
    if params['name'] in SOURCE_LEGACY_NAMES:
        return _tool_error('Access denied.')
    now = datetime.now(timezone.utc)
    context = _verified_context(runtime, params, now)
    name = params["name"]
    if name in runtime.rpc_bindings or name in {b.descriptor.tool_name for b in runtime.rpc_bindings.values()}:
        return _tool_error("Access denied.")
    raw_arguments = params.get("arguments", {})
    if not isinstance(raw_arguments, dict):
        raise RpcError(-32602, "Tool arguments must be a JSON object.")
    binding = runtime.bindings.get(name)
    if binding is None:
        result = runtime.security.kernel.authorize_tool(context, name, raw_arguments, now)
        try:
            runtime.security.audit.record_authorization(context, name, result, now=now)
        except Exception as exc:
            raise RpcError(-32603, "Internal error") from exc
        return _tool_error("Access denied.")
    if not binding.model_visible:
        return _tool_error("Access denied.")
    _require_binding_descriptor(binding)
    schema = binding.tool.get("inputSchema")
    if not isinstance(schema, dict):
        raise RpcError(-32603, "Internal error")
    try:
        arguments = validate_arguments(schema, raw_arguments)
    except ValueError as exc:
        raise RpcError(-32602, str(exc)) from exc

    if name == ICLOUD_SHARED or name in ICLOUD_OPERATIONS:
        if runtime.icloud_broker is None:
            return _tool_error("Calendar unavailable.")
        try:
            if name == ICLOUD_SHARED:
                return runtime.icloud_broker.shared_events(context, arguments)
            if name == ICLOUD_LIST:
                return runtime.icloud_broker.list_events(context, arguments)
            evidence = _meta_string(params, PROPOSAL_META_KEY, required=False)
            if not evidence:
                return _tool_error("This change needs confirmation in Home.")
            return runtime.icloud_broker.execute(context, name, arguments, evidence)
        except Exception:
            return _tool_error("Calendar change or read unverified. Refresh before trying again.")
    if binding.descriptor.action is not Action.VIEW and binding.descriptor.connector_audience in {"todoist", "trello"}:
        if runtime.task_broker is None:
            return _tool_error("Task broker is unavailable; operation was not dispatched.")
        evidence = _meta_string(params, PROPOSAL_META_KEY, required=False)
        return runtime.task_broker.execute(context, name, arguments, evidence, now=now)
    if name in {"todoist_list_daily_routines", "trello_list_home_cards"} and runtime.task_broker is not None:
        return runtime.task_broker.read_as_tool(context, name, arguments, now=now)

    authorization = runtime.security.kernel.authorize_tool(context, name, arguments, now)
    try:
        runtime.security.audit.record_authorization(context, name, authorization, now=now)
    except Exception as exc:
        raise RpcError(-32603, "Internal error") from exc
    call = authorization.authorized_call
    if not authorization.decision.allowed or call is None:
        return _tool_error("Access denied.")
    if not _authorized_call_matches(call, binding, context):
        return _tool_error("Access denied.")

    lease: object | None = None
    executing = False
    if call.descriptor.action is not Action.VIEW:
        evidence = _meta_string(params, PROPOSAL_META_KEY, required=False)
        if evidence is None:
            return _tool_error("Confirmation is required for this operation.")
        try:
            lease = runtime.security.proposals.claim(evidence, call, now=now)
        except Exception:
            return _tool_error("Confirmation is invalid or expired.")
        try:
            runtime.security.proposals.mark_executing(lease, now=now)
            executing = True
        except Exception:
            try:
                runtime.security.proposals.mark_failed_before_effect(lease, now=now)
            except Exception:
                pass
            _safe_outcome_audit(runtime, call, None, "failed_before_effect", now)
            return _tool_error("Tool execution failed before connector dispatch.")

    try:
        result = binding.handler(call)
        if not isinstance(result, dict):
            raise ToolError("Connector returned an invalid tool result.")
        if binding.inventory_key is not None and result.get("isError") is not True:
            result = _filter_inventory_result(runtime, binding, call, result, now)
    except Exception:
        if executing and lease is not None:
            try:
                runtime.security.proposals.mark_ambiguous_after_dispatch(lease, now=now)
            except Exception:
                pass
            _safe_outcome_audit(runtime, call, None, "ambiguous_after_dispatch", now)
            return _tool_error("Operation outcome is unknown; do not retry automatically.")
        _safe_outcome_audit(runtime, call, None, "failed_before_effect", now)
        return _tool_error("Tool execution failed.")

    outcome = "succeeded" if result.get("isError") is not True else "failed_before_effect"
    if executing and lease is not None:
        try:
            outcome = runtime.security.proposals.record_result(lease, result, now=now)
        except Exception:
            try:
                runtime.security.proposals.mark_ambiguous_after_dispatch(lease, now=now)
            except Exception:
                pass
            _safe_outcome_audit(runtime, call, result, "ambiguous_after_dispatch", now)
            return _tool_error("Operation outcome is unknown; do not retry automatically.")
    if not _safe_outcome_audit(runtime, call, result, outcome, now):
        if executing:
            return _tool_error("Operation outcome was recorded, but audit failed; do not retry.")
        return _tool_error("Tool outcome audit failed.")
    return result


def _verified_context(
    runtime: ServerRuntime,
    params: Mapping[str, Any],
    now: datetime,
) -> RequestContext:
    envelope = _meta_string(params, REQUEST_CONTEXT_META_KEY, required=True)
    assert envelope is not None
    try:
        context = runtime.security.verifier.verify(
            envelope,
            expected_profile=StartupProfile.FAMILY,
            audience=DISPATCHER_AUDIENCE,
            now=now,
        )
    except Exception as exc:
        raise RpcError(-32602, "Canonical request context is missing or invalid.") from exc
    if not isinstance(context, RequestContext) or context.startup_profile is not runtime.profile:
        raise RpcError(-32602, "Canonical request context is missing or invalid.")
    return context


def _meta_string(
    params: Mapping[str, Any],
    key: str,
    *,
    required: bool,
) -> str | None:
    metadata = params.get("_meta")
    if not isinstance(metadata, Mapping):
        if required:
            raise RpcError(-32602, "Canonical request context is missing or invalid.")
        return None
    value = metadata.get(key)
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value.strip():
        message = (
            "Canonical request context is missing or invalid."
            if key == REQUEST_CONTEXT_META_KEY
            else "Confirmation is invalid or expired."
        )
        raise RpcError(-32602, message)
    return value.strip()


def _require_binding_descriptor(binding: ToolBinding) -> None:
    descriptor = binding.descriptor
    operation = getattr(descriptor, "operation", None)
    if (
        getattr(descriptor, "tool_name", None) != binding.tool.get("name")
        or not isinstance(operation, str)
        or not operation.strip()
    ):
        raise RpcError(-32603, "Internal error")


def _authorized_call_matches(
    call: AuthorizedToolCall,
    binding: ToolBinding,
    context: RequestContext,
) -> bool:
    return (
        call.context == context
        and call.descriptor is binding.descriptor
        and call.descriptor.tool_name == binding.tool.get("name")
        and getattr(call.descriptor, "operation", None)
        == getattr(binding.descriptor, "operation", None)
        and call.decision.operation == getattr(binding.descriptor, "operation", None)
        and call.decision.risk_class == getattr(binding.descriptor, "risk_class", None)
    )


def _filter_inventory_result(
    runtime: ServerRuntime,
    binding: ToolBinding,
    call: AuthorizedToolCall,
    result: Mapping[str, Any],
    now: datetime,
) -> dict[str, Any]:
    if call.descriptor.tool_name == "todoist_list_daily_routines":
        return _filter_todoist_inventory_result(runtime, call, result, now)
    key = binding.inventory_key
    assert key is not None
    structured = result.get("structuredContent")
    if not isinstance(structured, Mapping):
        raise ToolError("Inventory connector result is missing structured content.")
    items = structured.get(key)
    if not isinstance(items, list):
        raise ToolError("Inventory connector result is invalid.")
    resources: list[Any] = []
    item_ids: list[str] = []
    for item in items:
        resource_id = item.get("id") if isinstance(item, Mapping) else None
        if not isinstance(resource_id, str) or not resource_id.strip() or resource_id in item_ids:
            raise ToolError("Inventory connector returned an invalid stable resource ID.")
        item_ids.append(resource_id)
        resources.append(
            call.resource.__class__(
                call.context.household_id,
                call.descriptor.resource_type,
                resource_id,
            )
        )
    allowed = runtime.security.kernel.list_authorized_resources(
        call.context,
        call.descriptor.tool_name,
        tuple(resources),
        now,
    )
    allowed_ids = {resource.resource_id for resource in allowed}
    if any(resource not in resources for resource in allowed):
        raise ToolError("Inventory authorization returned an unknown resource.")
    filtered_structured = copy.deepcopy(dict(structured))
    filtered_structured[key] = [
        copy.deepcopy(item)
        for item in items
        if isinstance(item, Mapping) and item.get("id") in allowed_ids
    ]
    filtered = copy.deepcopy(dict(result))
    filtered["structuredContent"] = filtered_structured
    filtered["content"] = [
        {
            "type": "text",
            "text": json.dumps(filtered_structured, indent=2, ensure_ascii=False),
        }
    ]
    return filtered


def _filter_todoist_inventory_result(
    runtime: ServerRuntime,
    call: AuthorizedToolCall,
    result: Mapping[str, Any],
    now: datetime,
) -> dict[str, Any]:
    directory = getattr(runtime.security.kernel, "person_labels", None)
    project = call.resource.collection_id
    if (
        not isinstance(directory, PersonLabelDirectory)
        or not project
        or call.resource.resource_type != "todoist.task"
        or call.resource.resource_id != f"collection:{project}"
        or call.resource.owner_principal_id != call.context.principal_id
    ):
        raise ToolError("Todoist collection authorization is invalid.")
    structured = result.get("structuredContent")
    tasks = structured.get("tasks") if isinstance(structured, Mapping) else None
    if not isinstance(tasks, list):
        raise ToolError("Todoist inventory is invalid.")
    candidates: list[tuple[ResourceRef, Mapping[str, Any]]] = []
    seen: set[str] = set()
    for task in tasks:
        task_id = task.get("id") if isinstance(task, Mapping) else None
        if (
            not isinstance(task_id, str)
            or not task_id.strip()
            or task_id in seen
            or task_id.startswith("collection:")
            or task.get("project_id") != project
        ):
            raise ToolError("Todoist inventory identity is invalid.")
        seen.add(task_id)
        narrowing_label = call.arguments.get("label")
        if narrowing_label is not None and (
            not isinstance(task.get("labels"), list)
            or narrowing_label.strip() not in task["labels"]
        ):
            continue
        facts = classify_todoist_task_person_labels(task, directory.known_labels)
        if facts is None:
            continue
        owner = directory.owner_for_person_labels(facts)
        if owner is None:
            continue
        candidates.append((ResourceRef(
            call.context.household_id, "todoist.task", task_id,
            owner_principal_id=owner, collection_id=project,
        ), task))
    resources = tuple(resource for resource, _ in candidates)
    allowed = runtime.security.kernel.list_authorized_resources(
        call.context, call.descriptor.tool_name, resources, now
    )
    if any(resource not in resources for resource in allowed):
        raise ToolError("Todoist authorization returned an unknown resource.")
    permitted = set(allowed)
    payload = {"tasks": [copy.deepcopy(dict(task)) for resource, task in candidates if resource in permitted]}
    # Build every projection from the authorized tasks. Raw connector metadata,
    # counts, text, and project/collaborator data must never escape this boundary.
    return {
        "structuredContent": payload,
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
        "isError": False,
    }


def _safe_outcome_audit(
    runtime: ServerRuntime,
    call: AuthorizedToolCall,
    result: Mapping[str, Any] | None,
    outcome: str,
    now: datetime,
) -> bool:
    try:
        runtime.security.audit.record_outcome(call, result, outcome, now=now)
    except Exception:
        return False
    return True


def _plans(payload: dict[str, Any]) -> dict[str, Any]:
    data = _data_object(payload)
    plans = data.get("plans")
    if not isinstance(plans, list):
        raise ToolError("YNAB API response is missing data.plans.")
    return {"plans": plans, "default_plan": data.get("default_plan")}


def _categories(payload: dict[str, Any]) -> dict[str, Any]:
    data = _data_object(payload)
    groups = data.get("category_groups")
    if not isinstance(groups, list):
        raise ToolError("YNAB API response is missing data.category_groups.")
    return {"category_groups": groups, "server_knowledge": data.get("server_knowledge")}


def _month_summary(payload: dict[str, Any]) -> dict[str, Any]:
    data = _data_object(payload)
    month = data.get("month")
    if not isinstance(month, dict):
        raise ToolError("YNAB API response is missing data.month.")
    categories = month.get("categories", [])
    if not isinstance(categories, list):
        raise ToolError("YNAB API response has invalid data.month.categories.")

    summarized_categories = []
    for category in categories:
        if not isinstance(category, dict):
            continue
        available = category.get("balance")
        summarized_categories.append(
            {
                "id": category.get("id"),
                "category_group_name": category.get("category_group_name"),
                "name": category.get("name"),
                "budgeted_milliunits": category.get("budgeted"),
                "activity_milliunits": category.get("activity"),
                "available_milliunits": available,
                "available_units": _format_milliunits(available),
                "hidden": category.get("hidden", False),
                "deleted": category.get("deleted", False),
            }
        )

    return {
        "month": month.get("month"),
        "note": month.get("note"),
        "income_milliunits": month.get("income"),
        "budgeted_milliunits": month.get("budgeted"),
        "activity_milliunits": month.get("activity"),
        "to_be_budgeted_milliunits": month.get("to_be_budgeted"),
        "age_of_money": month.get("age_of_money"),
        "categories": summarized_categories,
        "server_knowledge": data.get("server_knowledge"),
    }


def _data_object(payload: dict[str, Any]) -> dict[str, Any]:
    data = payload.get("data")
    if not isinstance(data, dict):
        raise ToolError("YNAB API response is missing a data object.")
    return data


def _format_milliunits(value: Any) -> str | None:
    if not isinstance(value, int) or isinstance(value, bool):
        return None
    sign = "-" if value < 0 else ""
    absolute = abs(value)
    return f"{sign}{absolute // 1000}.{absolute % 1000:03d}"


def _plan_id(value: str) -> str:
    if not PLAN_ID_PATTERN.fullmatch(value):
        raise ValueError("plan_id must be 'last-used', 'default', or an ID containing letters, numbers, and hyphens.")
    return value


def _month(value: str) -> str:
    if not MONTH_PATTERN.fullmatch(value):
        raise ValueError("month must be 'current' or YYYY-MM-01.")
    return value


def _required_string(arguments: dict[str, Any], key: str) -> str:
    value = arguments.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{key} is required and must be a non-empty string.")
    return value.strip()


def _optional_string(arguments: dict[str, Any], key: str, default: str) -> str:
    if key not in arguments:
        return default
    return _required_string(arguments, key)


def _only_keys(arguments: dict[str, Any], allowed: set[str]) -> None:
    extras = sorted(set(arguments) - allowed)
    if extras:
        raise ValueError(f"Unexpected argument(s): {', '.join(extras)}")


def _tool_error(message: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": message}], "isError": True}


def _jsonrpc_result(request_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _jsonrpc_error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": code, "message": message},
    }


def startup_profile_from_env() -> StartupProfile:
    value = os.getenv("HOME_MCP_PROFILE")
    if value is None or not value.strip():
        raise ValueError("HOME_MCP_PROFILE is required and must be owner or family.")
    try:
        return StartupProfile(value.strip())
    except ValueError as exc:
        raise ValueError("HOME_MCP_PROFILE must be owner or family.") from exc


def create_clients(profile: StartupProfile | None = None) -> HomeClients:
    selected_profile = profile or startup_profile_from_env()
    ynab = None
    if selected_profile is StartupProfile.OWNER:
        backend = os.getenv("HOME_MCP_YNAB_BACKEND", "direct")
        if backend == "official":
            raise ValueError("Official MCP backend is disabled while the My Budget-only lock is enforced.")
        elif backend in {"direct", "local-api"}:
            from .integrations.ynab.client import Settings, YnabReadClient
            ynab = YnabReadClient(Settings.from_env())
        else:
            raise ValueError("HOME_MCP_YNAB_BACKEND must be direct (local-api is a compatibility alias).")
    return HomeClients(
        ynab=ynab,
        trello=TrelloReadClient(value) if (value := TrelloSettings.optional_from_env()) is not None else None,
        todoist=TodoistClient(value) if (value := TodoistSettings.optional_from_env()) is not None else None,
    )


def main() -> None:
    try:
        profile = startup_profile_from_env()
        client: HomeClients | ServerRuntime
        if profile is StartupProfile.FAMILY:
            client = load_family_runtime(
                os.getenv("HOME_MCP_SECURITY_FACTORY"),
                os.getenv("HOME_MCP_SECURITY_DATABASE"),
            )
        else:
            client = create_clients(profile)
    except (ValueError, TypeError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    try:
        serve(sys.stdin, sys.stdout, client)
    finally:
        if not isinstance(client, (HomeClients, ServerRuntime)):
            client.close()


if __name__ == "__main__":
    main()

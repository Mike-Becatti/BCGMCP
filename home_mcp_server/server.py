from __future__ import annotations

import json
import copy
import os
import re
import sys
from dataclasses import dataclass
from typing import Any, TextIO
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

from .official_ynab import BridgeError, OfficialYnab
from .local_gateway import local_api_key
from .plan_scope import locked_plan_id, resolve_plan_id, plan_summary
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
            "List plans through the local ynab-local-api read proxy. "
            "This tool cannot create or modify a plan."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "ynab_list_categories",
        "title": "List YNAB categories",
        "description": (
            "List category groups and categories for one plan through the local "
            "ynab-local-api read proxy. This tool cannot change categories."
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
class Settings:
    upstream_url: str = "http://127.0.0.1:8765"
    local_api_key: str | None = None
    timeout_seconds: float = 10.0

    @classmethod
    def from_env(cls) -> "Settings":
        settings = cls(
            upstream_url=os.getenv("YNAB_LOCAL_API_URL", "http://127.0.0.1:8765").rstrip("/"),
            local_api_key=local_api_key(),
            timeout_seconds=float(os.getenv("YNAB_LOCAL_API_TIMEOUT_SECONDS", "10")),
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        parsed = urlparse(self.upstream_url)
        if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("YNAB_LOCAL_API_URL must be an http loopback URL.")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("YNAB_LOCAL_API_URL must not contain credentials, a query, or a fragment.")
        if self.timeout_seconds <= 0:
            raise ValueError("YNAB_LOCAL_API_TIMEOUT_SECONDS must be greater than zero.")


class UpstreamError(Exception):
    pass


@dataclass(frozen=True)
class HomeClients:
    ynab: "YnabReadClient"
    trello: TrelloReadClient | None = None
    todoist: TodoistClient | None = None


class YnabReadClient:
    """A fixed-route client for the loopback ynab-local-api GET proxy."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def list_plans(self) -> dict[str, Any]:
        payload = self._get(f"/ynab/plans/{locked_plan_id()}")
        plan = plan_summary(_data_object(payload).get("plan"))
        return {"data": {"plans": [plan], "default_plan": plan}}

    def list_categories(self, plan_id: str) -> dict[str, Any]:
        return self._get(f"/ynab/plans/{resolve_plan_id(plan_id)}/categories")

    def get_month(self, plan_id: str, month: str) -> dict[str, Any]:
        return self._get(f"/ynab/plans/{resolve_plan_id(plan_id)}/months/{_month(month)}")

    def _get(self, path: str) -> dict[str, Any]:
        headers = {"Accept": "application/json"}
        if self._settings.local_api_key:
            headers["X-API-Key"] = self._settings.local_api_key
        request = Request(f"{self._settings.upstream_url}{path}", headers=headers, method="GET")
        try:
            with urlopen(request, timeout=self._settings.timeout_seconds) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            raise UpstreamError(f"ynab-local-api returned HTTP {exc.code}: {detail}") from exc
        except URLError as exc:
            raise UpstreamError(f"ynab-local-api is unavailable: {exc.reason}") from exc
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise UpstreamError("ynab-local-api returned an invalid JSON response.") from exc
        if not isinstance(payload, dict):
            raise UpstreamError("ynab-local-api returned a non-object JSON response.")
        return payload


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
    except (ValueError, UpstreamError) as exc:
        return _tool_error(str(exc))

    return {
        "content": [{"type": "text", "text": json.dumps(result, indent=2, ensure_ascii=False)}],
        "structuredContent": result,
        "isError": False,
    }


def serve(
    input_stream: TextIO,
    output_stream: TextIO,
    client: HomeClients | OfficialYnab,
) -> None:
    for line in input_stream:
        if not line.strip():
            continue
        request_id: Any = None
        try:
            message = json.loads(line)
            if not isinstance(message, dict):
                raise ValueError("JSON-RPC message must be an object.")
            request_id = message.get("id")
            response = _dispatch(message, client)
        except json.JSONDecodeError:
            response = _jsonrpc_error(None, -32700, "Parse error")
        except ValueError as exc:
            response = _jsonrpc_error(request_id, -32600, str(exc))
        except BridgeError as exc:
            response = _jsonrpc_error(request_id, -32603, str(exc))

        if response is not None:
            output_stream.write(json.dumps(response, separators=(",", ":")) + "\n")
            output_stream.flush()


def _dispatch(message: dict[str, Any], client: HomeClients | OfficialYnab) -> dict[str, Any] | None:
    if message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
        raise ValueError("Invalid JSON-RPC request.")

    method = message["method"]
    request_id = message.get("id")
    params = message.get("params", {})

    if "id" not in message:
        return None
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
    if method == "tools/list":
        if isinstance(client, OfficialYnab):
            return _jsonrpc_result(request_id, {"tools": client.list_tools()})
        tools = copy.deepcopy(TOOLS)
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
        if not isinstance(params, dict) or not isinstance(params.get("name"), str):
            return _jsonrpc_error(request_id, -32602, "tools/call requires a tool name.")
        if isinstance(client, OfficialYnab):
            try:
                result = client.call_tool(params["name"], params.get("arguments", {}))
            except (ValueError, BridgeError) as exc:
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
            result = call_tool(client.ynab, name, params.get("arguments", {}))
        return _jsonrpc_result(request_id, result)
    return _jsonrpc_error(request_id, -32601, f"Method not found: {method}")


def _plans(payload: dict[str, Any]) -> dict[str, Any]:
    data = _data_object(payload)
    plans = data.get("plans")
    if not isinstance(plans, list):
        raise UpstreamError("ynab-local-api response is missing data.plans.")
    return {"plans": plans, "default_plan": data.get("default_plan")}


def _categories(payload: dict[str, Any]) -> dict[str, Any]:
    data = _data_object(payload)
    groups = data.get("category_groups")
    if not isinstance(groups, list):
        raise UpstreamError("ynab-local-api response is missing data.category_groups.")
    return {"category_groups": groups, "server_knowledge": data.get("server_knowledge")}


def _month_summary(payload: dict[str, Any]) -> dict[str, Any]:
    data = _data_object(payload)
    month = data.get("month")
    if not isinstance(month, dict):
        raise UpstreamError("ynab-local-api response is missing data.month.")
    categories = month.get("categories", [])
    if not isinstance(categories, list):
        raise UpstreamError("ynab-local-api response has invalid data.month.categories.")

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
        raise UpstreamError("ynab-local-api response is missing a data object.")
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


def main() -> None:
    try:
        backend = os.getenv("HOME_MCP_YNAB_BACKEND", "local-api")
        if backend == "official":
            raise ValueError("Official MCP backend is disabled while the My Budget-only lock is enforced.")
        elif backend == "local-api":
            client = HomeClients(
                ynab=YnabReadClient(Settings.from_env()),
                trello=(
                    TrelloReadClient(trello_settings)
                    if (trello_settings := TrelloSettings.optional_from_env()) is not None
                    else None
                ),
                todoist=(
                    TodoistClient(todoist_settings)
                    if (todoist_settings := TodoistSettings.optional_from_env()) is not None
                    else None
                ),
            )
        else:
            raise ValueError("HOME_MCP_YNAB_BACKEND must be official or local-api.")
    except (ValueError, TypeError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    try:
        serve(sys.stdin, sys.stdout, client)
    finally:
        if isinstance(client, OfficialYnab):
            client.close()


if __name__ == "__main__":
    main()

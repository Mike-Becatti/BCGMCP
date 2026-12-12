"""Family dispatcher subprocess with real security and synthetic connector peers."""
from __future__ import annotations

import copy
import json
import os
from typing import Any, Mapping

from home_mcp_server import runtime, server
from home_mcp_server.runtime import ToolBinding
from home_mcp_server.security import Action, RequestContext, ResourceRef
from home_mcp_server.todoist import TODOIST_TOOLS
from home_mcp_server.trello import TRELLO_TOOLS


def _tool(tools: list[dict[str, Any]], name: str) -> dict[str, Any]:
    return copy.deepcopy(next(tool for tool in tools if tool["name"] == name))


def _result(key: str, items: list[dict[str, Any]]) -> dict[str, Any]:
    structured = {key: items}
    return {
        "content": [{"type": "text", "text": json.dumps(structured)}],
        "structuredContent": structured,
        "isError": False,
    }


def _bindings() -> dict[str, ToolBinding]:
    selected: dict[str, tuple[dict[str, Any], Action, str, str, str, str | None]] = {
        "trello_list_home_cards": (
            _tool(TRELLO_TOOLS, "trello_list_home_cards"),
            Action.VIEW,
            "trello.card.list",
            "trello.card",
            os.environ["SYNTHETIC_TRELLO_BOARD_ID"],
            "cards",
        ),
        "todoist_list_daily_routines": (
            _tool(TODOIST_TOOLS, "todoist_list_daily_routines"),
            Action.VIEW,
            "todoist.task.list",
            "todoist.task",
            os.environ["SYNTHETIC_TODOIST_PROJECT_ID"],
            "tasks",
        ),
        "todoist_create_daily_routine": (
            _tool(TODOIST_TOOLS, "todoist_create_daily_routine"),
            Action.CREATE,
            "todoist.task.create",
            "todoist.project",
            os.environ["SYNTHETIC_TODOIST_PROJECT_ID"],
            None,
        ),
    }
    bindings: dict[str, ToolBinding] = {}
    for name, (tool, action, operation, resource_type, resource_id, inventory_key) in selected.items():
        def resolve(
            context: RequestContext,
            arguments: Mapping[str, Any],
            *,
            selected_type: str = resource_type,
            selected_id: str = resource_id,
            collection_view: bool = name == "todoist_list_daily_routines",
        ) -> ResourceRef:
            del arguments
            if collection_view:
                return ResourceRef(
                    context.household_id, selected_type, f"collection:{selected_id}",
                    owner_principal_id=context.principal_id, collection_id=selected_id,
                )
            return ResourceRef(context.household_id, selected_type, selected_id)

        descriptor = runtime._descriptor(
            tool,
            action,
            operation,
            resource_type,
            "trello" if name.startswith("trello_") else "todoist",
            resolve,
        )
        if name == "trello_list_home_cards":
            handler = lambda call: _result("cards", [
                {"id": "trello-allowed", "name": "Shared card"},
                {"id": "trello-private", "name": "Private card"},
            ])
        elif name == "todoist_list_daily_routines":
            handler = lambda call: _result("tasks", [
                {"id": "todoist-allowed", "content": "Shared task", "labels": ["Peer"],
                 "project_id": os.environ["SYNTHETIC_TODOIST_PROJECT_ID"]},
                {"id": "todoist-private", "content": "Private task", "labels": ["Unbound"],
                 "project_id": os.environ["SYNTHETIC_TODOIST_PROJECT_ID"]},
            ])
        else:
            handler = lambda call: _result("tasks", [
                {"id": "created-task", "content": str(call.arguments["content"])}
            ])
        bindings[name] = ToolBinding(tool, descriptor, handler, inventory_key)
    return bindings


runtime._family_bindings = _bindings


if __name__ == "__main__":
    server.main()

"""Family catalog presentation using Domain's authoritative intent schemas."""
from __future__ import annotations

import copy
from typing import Any

from .todoist import TODOIST_TOOLS
from .trello import TRELLO_TOOLS


_ACTION_TITLES = {
    "todoist_create_daily_routine": "New routine",
    "todoist_update_daily_routine": "Edit",
    "todoist_complete_daily_routine": "Complete",
    "todoist_reopen_daily_routine": "Reopen",
    "trello_create_home_card": "New card",
    "trello_update_home_card": "Edit",
    "trello_move_home_card": "Move",
    "trello_complete_home_card": "Complete",
    "trello_reopen_home_card": "Reopen",
    "trello_assign_home_card": "Assign",
    "trello_reclassify_home_card": "Change sharing",
    "trello_create_home_checklist": "Add checklist",
    "trello_add_home_checklist_item": "Add checklist item",
    "trello_set_home_check_item": "Set item status",
    "trello_update_home_check_item": "Edit item",
    "trello_complete_home_check_item": "Complete item",
    "trello_reopen_home_check_item": "Reopen item",
}


def family_task_tools(provider: str) -> list[dict[str, Any]]:
    from .integrations.tasks.domain import get_intent_schema

    if provider not in {"todoist", "trello"}:
        raise ValueError("Unknown task provider.")
    tools = copy.deepcopy(TODOIST_TOOLS if provider == "todoist" else TRELLO_TOOLS)
    if provider == "trello":
        additions = (
            "trello_update_home_card", "trello_complete_home_card", "trello_reopen_home_card",
            "trello_assign_home_card", "trello_reclassify_home_card", "trello_update_home_check_item",
            "trello_complete_home_check_item", "trello_reopen_home_check_item",
        )
        existing = {tool["name"] for tool in tools}
        tools.extend({
            "name": name,
            "description": "Prepare this family task change for explicit confirmation.",
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
        } for name in additions if name not in existing)
    for tool in tools:
        if not tool["annotations"]["readOnlyHint"]:
            tool["title"] = _ACTION_TITLES[tool["name"]]
            tool["inputSchema"] = get_intent_schema(tool["name"])
        elif tool["name"] in {"trello_list_home_cards", "todoist_list_daily_routines"}:
            tool["inputSchema"]["properties"].update({
                "cursor": {"type": "string"}, "label": {"type": "string"},
            })
    return tools

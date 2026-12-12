"""Family catalog presentation using Domain's authoritative intent schemas."""
from __future__ import annotations

import copy
from typing import Any

from .todoist import TODOIST_TOOLS
from .trello import TRELLO_TOOLS


def family_task_tools(provider: str) -> list[dict[str, Any]]:
    from .integrations.tasks.domain import get_intent_schema

    if provider not in {"todoist", "trello"}:
        raise ValueError("Unknown task provider.")
    tools = copy.deepcopy(TODOIST_TOOLS if provider == "todoist" else TRELLO_TOOLS)
    if provider == "trello":
        additions = {
            "trello_update_home_card": "Edit card",
            "trello_complete_home_card": "Complete card",
            "trello_reopen_home_card": "Reopen card",
            "trello_assign_home_card": "Assign card",
            "trello_reclassify_home_card": "Change card sharing",
            "trello_update_home_check_item": "Edit checklist item",
            "trello_complete_home_check_item": "Complete checklist item",
            "trello_reopen_home_check_item": "Reopen checklist item",
        }
        existing = {tool["name"] for tool in tools}
        tools.extend({
            "name": name, "title": title,
            "description": "Prepare this family task change for explicit confirmation.",
            "annotations": {"readOnlyHint": False, "destructiveHint": False},
        } for name, title in additions.items() if name not in existing)
    for tool in tools:
        if not tool["annotations"]["readOnlyHint"]:
            tool["inputSchema"] = get_intent_schema(tool["name"])
        elif tool["name"] in {"trello_list_home_cards", "todoist_list_daily_routines"}:
            tool["inputSchema"]["properties"].update({
                "cursor": {"type": "string"}, "label": {"type": "string"},
            })
    return tools

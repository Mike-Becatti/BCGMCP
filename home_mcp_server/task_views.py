"""Allowlisted task display projection; called only after canonical authorization."""
from __future__ import annotations

from datetime import date, datetime
from typing import Any, Mapping

from .security import RequestContext, ResourceRef


def task_view(
    context: RequestContext,
    resource: ResourceRef,
    projection: Mapping[str, Any],
    *,
    provider: str,
    revision: str,
    allowed_operations: list[str],
) -> dict[str, Any]:
    if provider not in {"todoist", "trello"} or projection.get("id") != resource.resource_id:
        raise ValueError("Task projection identity is invalid.")
    title, description = projection.get("title"), projection.get("description", "")
    if not isinstance(title, str) or not isinstance(description, str):
        raise ValueError("Task projection text is invalid.")
    checklists = []
    for checklist in projection.get("checklists", ()):
        if not isinstance(checklist, Mapping) or not isinstance(checklist.get("id"), str) or not isinstance(checklist.get("title"), str):
            raise ValueError("Checklist projection is invalid.")
        items = []
        for item in checklist.get("items", ()):
            if (not isinstance(item, Mapping) or not isinstance(item.get("id"), str)
                or not isinstance(item.get("title"), str) or type(item.get("complete")) is not bool):
                raise ValueError("Checklist item projection is invalid.")
            items.append({"id": item["id"], "title": item["title"], "complete": item["complete"]})
        checklists.append({"id": checklist["id"], "title": checklist["title"], "items": items})
    due = projection.get("due")
    due_view = None
    if due is not None:
        raw_date = due.get("date") if isinstance(due, Mapping) else None
        raw_datetime = due.get("datetime") if isinstance(due, Mapping) else due
        if raw_date is not None:
            date.fromisoformat(raw_date)
        if raw_datetime is not None:
            if not isinstance(raw_datetime, str):
                raise ValueError("Task due datetime is invalid.")
            parsed = datetime.fromisoformat(raw_datetime.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                raise ValueError("Task due datetime requires an explicit timezone.")
        display = due.get("string", raw_datetime or raw_date or "") if isinstance(due, Mapping) else raw_datetime
        if not isinstance(display, str):
            raise ValueError("Task due display is invalid.")
        due_view = {
            "date": raw_date, "datetime": raw_datetime, "display": display,
            "recurring": isinstance(due, Mapping) and due.get("is_recurring") is True,
        }
    return {
        "id": resource.resource_id, "provider": provider,
        "kind": "task" if provider == "todoist" else "card",
        "revision": revision, "title": title, "description": description,
        "complete": projection.get("completed") is True, "due": due_view,
        "visibility": resource.sharing_scope.value,
        "owned_by_me": resource.owner_principal_id == context.principal_id,
        "assignees": [], "column": None, "checklists": checklists,
        "allowed_operations": allowed_operations,
    }

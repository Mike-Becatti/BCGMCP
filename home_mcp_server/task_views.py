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
    today: Mapping[str, Any] | None = None,
    can_complete_today: bool = False,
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
    view = {
        "id": resource.resource_id, "provider": provider,
        "kind": "task" if provider == "todoist" else "card",
        "revision": revision, "title": title, "description": description,
        "complete": projection.get("completed") is True, "due": due_view,
        "visibility": resource.sharing_scope.value,
        "owned_by_me": resource.owner_principal_id == context.principal_id,
        "assignees": [], "column": None, "checklists": checklists,
        "allowed_operations": allowed_operations,
    }
    if provider == "todoist":
        view["today"] = _today_view(today) if today is not None else None
        view["can_complete_today"] = (
            can_complete_today is True and view["today"] is not None
            and view["today"]["state"] == "not_completed"
            and "todoist_complete_daily_routine" in allowed_operations
        )
    return view


def _today_view(value: Mapping[str, Any]) -> dict[str, Any]:
    """Only day evidence metadata crosses the public display boundary."""
    fields = {"date", "timezone", "state", "as_of", "completed_at", "reason"}
    if not isinstance(value, Mapping) or set(value) != fields:
        raise ValueError("Routine day projection is invalid.")
    date.fromisoformat(value["date"])
    if not isinstance(value["timezone"], str) or not value["timezone"]:
        raise ValueError("Routine day timezone is invalid.")
    if value["state"] not in {"completed", "not_completed", "unknown"}:
        raise ValueError("Routine day state is invalid.")
    reasons = {None, "budget_exhausted", "history_unavailable", "incomplete_history",
               "invalid_history", "reversal", "resource_changed"}
    if value["reason"] not in reasons:
        raise ValueError("Routine day reason is invalid.")
    for field in ("as_of", "completed_at"):
        timestamp = value[field]
        if timestamp is None and field == "completed_at":
            continue
        if not isinstance(timestamp, str):
            raise ValueError("Routine day timestamp is invalid.")
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset().total_seconds() != 0:
            raise ValueError("Routine day timestamp must be UTC.")
    if ((value["state"] == "completed") != (value["completed_at"] is not None)
        or (value["state"] == "unknown") != (value["reason"] is not None)):
        raise ValueError("Routine day evidence is inconsistent.")
    return {key: value[key] for key in fields}

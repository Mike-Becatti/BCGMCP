from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import math
from typing import Any, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener


TODOIST_API_URL = "https://api.todoist.com/api/v1"
TODOIST_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
TODOIST_TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9_-]{20,256}$")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


# Credentials must never follow an upstream redirect to another endpoint.
urlopen = build_opener(_NoRedirect()).open


def classify_todoist_task_person_labels(
    task: Mapping[str, Any], known_labels: frozenset[str]
) -> tuple[str, ...] | None:
    """Return one canonical person fact, never an ownership or permission grant.

    There is no trusted category allowlist for this milestone. Any unknown label
    must hide the task, because it could name another person. The canonical
    directory resolves the fact to an owner; the kernel authorizes that resource.
    """
    from .security.person_labels import normalize_person_label

    if not isinstance(task, Mapping) or not isinstance(task.get("labels"), list):
        return None
    try:
        normalized = [normalize_person_label(label) for label in task["labels"]]
    except (TypeError, ValueError):
        return None
    if len(normalized) != 1 or normalized[0] not in known_labels:
        return None
    return tuple(normalized)


TODOIST_TOOLS: list[dict[str, Any]] = [
    {
        "name": "todoist_get_daily_routines_snapshot",
        "title": "Inspect BCG Daily Routines",
        "description": (
            "Read the configured BCG Daily Routines project and its collaborators. "
            "The project is fixed by owner configuration."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "todoist_list_daily_routines",
        "title": "List BCG daily routines",
        "description": (
            "List active tasks in the configured BCG Daily Routines project, "
            "optionally limited to one person or category label."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "label": {"type": "string", "description": "Optional Todoist label name."}
            },
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "todoist_create_daily_routine",
        "title": "Create a BCG daily routine",
        "description": (
            "Create a task in the configured BCG Daily Routines project. Use labels "
            "for people or categories and due_string for recurring schedules such as "
            "'every day at 8am'."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string"},
                "description": {"type": "string", "default": ""},
                "labels": {"type": "array", "items": {"type": "string"}, "default": []},
                "due_string": {"type": "string"},
                "priority": {"type": "integer", "minimum": 1, "maximum": 4, "default": 1},
            },
            "required": ["content", "due_string"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
        },
    },
    {
        "name": "todoist_update_daily_routine",
        "title": "Update a BCG daily routine",
        "description": (
            "Update content, description, labels, schedule, or priority for a task "
            "that belongs to the configured BCG Daily Routines project."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string"},
                "content": {"type": "string"},
                "description": {"type": "string"},
                "labels": {"type": "array", "items": {"type": "string"}},
                "due_string": {"type": "string"},
                "priority": {"type": "integer", "minimum": 1, "maximum": 4},
            },
            "required": ["task_id"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
        },
    },
    {
        "name": "todoist_complete_daily_routine",
        "title": "Complete a BCG daily routine",
        "description": (
            "Complete a task in the configured BCG Daily Routines project. For a "
            "recurring task, Todoist advances it to its next occurrence."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {"task_id": {"type": "string"}},
            "required": ["task_id"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
        },
    },
    {
        "name": "todoist_reopen_daily_routine",
        "title": "Reopen a BCG daily routine",
        "description": "Reopen a completed task from the configured BCG Daily Routines project.",
        "inputSchema": {
            "type": "object",
            "properties": {"task_id": {"type": "string"}},
            "required": ["task_id"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
        },
    },
]


class TodoistError(Exception):
    pass


def _activity_utc(value: datetime) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise TodoistError("todoist.invalid_activity_time")
    return value.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class TodoistActivityEventFacts:
    task_id: str
    project_id: str
    event_type: str
    occurred_at_utc: datetime
    event_id: int | None = None

    def __post_init__(self):
        _todoist_id(self.task_id, "task_id")
        _todoist_id(self.project_id, "project_id")
        if self.event_type not in ("completed", "uncompleted") or (
                self.event_id is not None and (type(self.event_id) is not int or self.event_id < 0)):
            raise TodoistError("todoist.invalid_activity_event")
        object.__setattr__(self, "occurred_at_utc", _activity_utc(self.occurred_at_utc))


@dataclass(frozen=True, slots=True)
class TodoistActivityPageFacts:
    events: tuple[TodoistActivityEventFacts, ...]
    next_cursor: str | None

    def __post_init__(self):
        if any(not isinstance(event, TodoistActivityEventFacts) for event in self.events):
            raise TodoistError("todoist.invalid_activity_page")
        _activity_cursor(self.next_cursor)
        object.__setattr__(self, "events", tuple(self.events))


def _activity_cursor(value):
    if value is not None and (not isinstance(value, str) or len(value) > 4096
            or re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", value) is None):
        raise TodoistError("todoist.invalid_activity_cursor")


@dataclass(frozen=True)
class TodoistSettings:
    token: str = field(repr=False)
    project_id: str
    project_name: str = "BCG Daily Routines"
    timeout_seconds: float = 10.0
    access: str = "read-only"

    @classmethod
    def optional_from_env(cls) -> TodoistSettings | None:
        token = os.getenv("HOME_MCP_TODOIST_TOKEN")
        project_id = os.getenv("HOME_MCP_TODOIST_PROJECT_ID")
        if token is None and project_id is None:
            return None
        if not token or not project_id:
            raise ValueError(
                "HOME_MCP_TODOIST_TOKEN and HOME_MCP_TODOIST_PROJECT_ID must both be set."
            )
        settings = cls(
            token=token,
            project_id=project_id,
            project_name=os.getenv("HOME_MCP_TODOIST_PROJECT_NAME", "BCG Daily Routines"),
            timeout_seconds=float(os.getenv("HOME_MCP_TODOIST_TIMEOUT_SECONDS", "10")),
            access=os.getenv("HOME_MCP_TODOIST_ACCESS", "read-only"),
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        if not TODOIST_TOKEN_PATTERN.fullmatch(self.token):
            raise ValueError("HOME_MCP_TODOIST_TOKEN has an invalid format.")
        if not TODOIST_ID_PATTERN.fullmatch(self.project_id) or self.project_id.startswith("tmp-"):
            raise ValueError("HOME_MCP_TODOIST_PROJECT_ID has an invalid Todoist ID format.")
        if not self.project_name.strip() or len(self.project_name) > 255:
            raise ValueError("HOME_MCP_TODOIST_PROJECT_NAME must be between 1 and 255 characters.")
        if self.timeout_seconds <= 0 or self.timeout_seconds > 60:
            raise ValueError("HOME_MCP_TODOIST_TIMEOUT_SECONDS must be between 0 and 60.")
        if self.access not in {"read-only", "read-write"}:
            raise ValueError("HOME_MCP_TODOIST_ACCESS must be read-only or read-write.")


class TodoistClient:
    """Fixed-project Todoist client with allowlisted, non-delete writes."""

    def __init__(self, settings: TodoistSettings) -> None:
        settings.validate()
        self._settings = settings

    @property
    def write_enabled(self) -> bool:
        return self._settings.access == "read-write"

    @property
    def project_id(self) -> str:
        return self._settings.project_id

    def read_task_activity_page(self, task_id: str, *, start_utc: datetime, end_utc: datetime,
                               cursor: str | None = None, limit: int = 200,
                               timeout_seconds: float = 2.0) -> TodoistActivityPageFacts:
        """Exactly one GET, after caller's current-project/task authorization.

        No implicit project/task reads. Timeout bounds socket operations, not the
        total wall time of a slow response. Provider bodies never leave this parser.
        """
        _todoist_id(task_id, "task_id")
        start, end = _activity_utc(start_utc), _activity_utc(end_utc)
        _activity_cursor(cursor)
        if (start >= end or (end - start).total_seconds() > 26 * 3600
                or type(limit) is not int or not 1 <= limit <= 200
                or isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float))
                or not math.isfinite(timeout_seconds) or not 0 < timeout_seconds <= 2):
            raise TodoistError("todoist.invalid_activity_query")
        query = [("object_type", "item"), ("object_id", task_id),
            ("parent_project_id", self._settings.project_id),
            ("object_event_types", "item:completed"), ("object_event_types", "item:uncompleted"),
            ("include_parent_object", "false"), ("include_child_objects", "false"),
            ("annotate_notes", "false"), ("annotate_parents", "false"),
            ("date_from", start.isoformat()), ("date_to", end.isoformat()), ("limit", str(limit))]
        if cursor is not None:
            query.append(("cursor", cursor))
        bounded = TodoistClient(replace(self._settings, access="read-only", timeout_seconds=timeout_seconds))
        try:
            page = bounded._request("GET", "/activities", query=query)
        except Exception:
            raise TodoistError("todoist.activity_unavailable") from None
        try:
            if (not isinstance(page, dict) or not isinstance(page.get("results"), list)
                    or "next_cursor" not in page or len(page["results"]) > limit):
                raise TodoistError("todoist.invalid_activity_page")
            events = []
            for value in page["results"]:
                if (not isinstance(value, dict) or value.get("object_type") != "item"
                        or value.get("object_id") != task_id
                        or value.get("parent_project_id") != self._settings.project_id
                        or not isinstance(value.get("event_date"), str)):
                    raise TodoistError("todoist.invalid_activity_scope")
                occurred = _activity_utc(datetime.fromisoformat(value["event_date"].replace("Z", "+00:00")))
                if not start <= occurred < end:
                    raise TodoistError("todoist.invalid_activity_window")
                events.append(TodoistActivityEventFacts(task_id, self._settings.project_id,
                    value.get("event_type"), occurred, value.get("id")))
            return TodoistActivityPageFacts(tuple(events), page["next_cursor"])
        except Exception:
            raise TodoistError("todoist.invalid_activity_response") from None

    def read_task_facts(self, task_id: str) -> dict[str, Any]:
        return self._assert_task_in_project(task_id)

    def read_project_facts(self) -> dict[str, Any]:
        return self._project()

    def read_label_facts(self, label_id: str) -> dict[str, Any]:
        _todoist_id(label_id, "label_id")
        self._project()
        value = self._request("GET", f"/labels/{label_id}")
        if not isinstance(value, dict) or value.get("id") != label_id or not isinstance(value.get("name"), str) or not value["name"].strip():
            raise TodoistError("todoist.invalid_label_identity")
        return value

    def project_snapshot(self) -> dict[str, Any]:
        project = self._project()
        collaborators = self._paginate(f"/projects/{self._settings.project_id}/collaborators")
        return {"project": project, "collaborators": collaborators}

    def list_tasks(self, label: str | None = None) -> dict[str, Any]:
        if label is not None and (
            not isinstance(label, str) or not label.strip() or len(label) > 100
        ):
            raise TodoistError("todoist.invalid_label")
        project = self._project()
        query = {"project_id": self._settings.project_id}
        if label is not None:
            query["label"] = label
        tasks = self._paginate("/tasks", query)
        task_ids: set[str] = set()
        for task in tasks:
            self._task_object(task, "task")
            if task["id"] in task_ids:
                raise TodoistError("todoist.invalid_task_identity")
            task_ids.add(task["id"])
            if task.get("project_id") != self._settings.project_id:
                raise TodoistError("todoist.scope_mismatch reason=task_project")
            if label is not None:
                labels = task.get("labels")
                if not isinstance(labels, list) or any(not isinstance(item, str) for item in labels):
                    raise TodoistError("todoist.invalid_task_labels")
        if label is not None:
            # Upstream query filtering is advisory; enforce the exact label locally.
            # This narrows results only and does not authorize a person's visibility.
            tasks = [task for task in tasks if label in task["labels"]]
        return {"project": project, "tasks": tasks}

    def create_task(
        self,
        content: str,
        description: str,
        labels: list[str],
        due_string: str,
        priority: int,
    ) -> dict[str, Any]:
        self._require_write()
        self._project()
        task = self._task_object(
            self._request(
                "POST",
                "/tasks",
                payload={
                    "content": content,
                    "description": description,
                    "project_id": self._settings.project_id,
                    "labels": labels,
                    "due_string": due_string,
                    "priority": priority,
                },
            ),
            "created task",
        )
        if task.get("project_id") != self._settings.project_id:
            raise TodoistError("todoist.scope_mismatch reason=created_task_project")
        return {"task": task}

    def update_task(self, task_id: str, changes: dict[str, Any]) -> dict[str, Any]:
        self._require_write()
        self._assert_task_in_project(task_id)
        task = self._request("POST", f"/tasks/{task_id}", payload=changes)
        return {"task": self._task_object(task, "updated task")}

    def complete_task(self, task_id: str) -> dict[str, Any]:
        self._require_write()
        task = self._assert_task_in_project(task_id)
        self._request("POST", f"/tasks/{task_id}/close")
        return {"task_id": task_id, "content": task.get("content"), "completed": True}

    def reopen_task(self, task_id: str) -> dict[str, Any]:
        self._require_write()
        task = self._assert_task_in_project(task_id)
        self._request("POST", f"/tasks/{task_id}/reopen")
        return {"task": task, "completed": False}

    def _project(self) -> dict[str, Any]:
        project = self._request("GET", f"/projects/{self._settings.project_id}")
        if not isinstance(project, dict):
            raise TodoistError("Todoist returned an invalid project.")
        if project.get("id") != self._settings.project_id:
            raise TodoistError("Todoist returned the wrong project identity.")
        if project.get("name") != self._settings.project_name:
            raise TodoistError(
                "Access denied: configured Todoist project is not BCG Daily Routines."
            )
        return project

    def _assert_task_in_project(self, task_id: str) -> dict[str, Any]:
        _todoist_id(task_id, "task_id")
        self._project()
        task = self._request("GET", f"/tasks/{task_id}")
        task = self._task_object(task, "task")
        if task.get("project_id") != self._settings.project_id:
            raise TodoistError(
                "Access denied: task is not in the configured BCG Daily Routines project."
            )
        return task

    def _paginate(self, path: str, query: dict[str, str] | None = None) -> list[dict[str, Any]]:
        values: list[dict[str, Any]] = []
        cursor: str | None = None
        seen_cursors: set[str] = set()
        while True:
            page_query = dict(query or {})
            page_query["limit"] = "200"
            if cursor:
                page_query["cursor"] = cursor
            page = self._request("GET", path, query=page_query)
            if not isinstance(page, dict) or not isinstance(page.get("results"), list):
                raise TodoistError("Todoist returned an invalid paginated response.")
            for value in page["results"]:
                if not isinstance(value, dict):
                    raise TodoistError("Todoist returned an invalid item in a paginated response.")
                values.append(value)
            cursor = page.get("next_cursor")
            if cursor is None:
                return values
            if not isinstance(cursor, str) or not cursor:
                raise TodoistError("Todoist returned an invalid pagination cursor.")
            if cursor in seen_cursors:
                raise TodoistError("todoist.invalid_pagination_cursor")
            seen_cursors.add(cursor)

    def _require_write(self) -> None:
        if not self.write_enabled:
            raise TodoistError("Todoist write access is disabled by HOME_MCP_TODOIST_ACCESS.")

    @staticmethod
    def _task_object(value: Any, description: str) -> dict[str, Any]:
        if (
            not isinstance(value, dict)
            or not isinstance(value.get("id"), str)
            or not TODOIST_ID_PATTERN.fullmatch(value["id"])
            or value["id"].startswith("tmp-")
        ):
            raise TodoistError(f"Todoist returned an invalid {description}.")
        return value

    def _request(
        self,
        method: str,
        path: str,
        query: dict[str, str] | list[tuple[str, str]] | None = None,
        payload: dict[str, Any] | None = None,
    ) -> Any:
        url = f"{TODOIST_API_URL}{path}"
        if query:
            url += "?" + urlencode(query)
        headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {self._settings.token}",
        }
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode("utf-8")
        request = Request(url, data=body, headers=headers, method=method)
        try:
            with urlopen(request, timeout=self._settings.timeout_seconds) as response:
                raw = response.read()
        except HTTPError as exc:
            raise TodoistError(f"todoist.upstream_http_error status={exc.code}") from exc
        except (URLError, OSError) as exc:
            raise TodoistError("todoist.upstream_unavailable") from exc
        if not raw:
            return None
        try:
            return json.loads(raw.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise TodoistError("Todoist returned an invalid JSON response.") from exc


def call_todoist_tool(client: TodoistClient, name: str, arguments: Any) -> dict[str, Any]:
    if not isinstance(arguments, dict):
        return _tool_error("Tool arguments must be a JSON object.")
    try:
        if name == "todoist_get_daily_routines_snapshot":
            _only_keys(arguments, set())
            result = client.project_snapshot()
        elif name == "todoist_list_daily_routines":
            _only_keys(arguments, {"label"})
            label = _optional_text(arguments, "label", maximum=100)
            result = client.list_tasks(label)
        elif name == "todoist_create_daily_routine":
            _only_keys(arguments, {"content", "description", "labels", "due_string", "priority"})
            result = client.create_task(
                _required_text(arguments, "content", 2048),
                _optional_text(arguments, "description", default="", maximum=16384) or "",
                _labels(arguments.get("labels", [])),
                _required_text(arguments, "due_string", 255),
                _priority(arguments.get("priority", 1)),
            )
        elif name == "todoist_update_daily_routine":
            allowed = {"task_id", "content", "description", "labels", "due_string", "priority"}
            _only_keys(arguments, allowed)
            task_id = _todoist_id(_required_text(arguments, "task_id", 64), "task_id")
            changes: dict[str, Any] = {}
            if "content" in arguments:
                changes["content"] = _required_text(arguments, "content", 2048)
            if "description" in arguments:
                changes["description"] = _optional_text(
                    arguments, "description", default="", maximum=16384
                )
            if "labels" in arguments:
                changes["labels"] = _labels(arguments["labels"])
            if "due_string" in arguments:
                changes["due_string"] = _required_text(arguments, "due_string", 255)
            if "priority" in arguments:
                changes["priority"] = _priority(arguments["priority"])
            if not changes:
                raise ValueError("At least one task field must be supplied for an update.")
            result = client.update_task(task_id, changes)
        elif name == "todoist_complete_daily_routine":
            _only_keys(arguments, {"task_id"})
            result = client.complete_task(
                _todoist_id(_required_text(arguments, "task_id", 64), "task_id")
            )
        elif name == "todoist_reopen_daily_routine":
            _only_keys(arguments, {"task_id"})
            result = client.reopen_task(
                _todoist_id(_required_text(arguments, "task_id", 64), "task_id")
            )
        else:
            return _tool_error(f"Unknown tool: {name}")
    except (ValueError, TodoistError) as exc:
        return _tool_error(str(exc))
    return {
        "content": [{"type": "text", "text": json.dumps(result, indent=2, ensure_ascii=False)}],
        "structuredContent": result,
        "isError": False,
    }


def _tool_error(message: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": message}], "isError": True}


def _only_keys(arguments: dict[str, Any], allowed: set[str]) -> None:
    extras = sorted(set(arguments) - allowed)
    if extras:
        raise ValueError(f"Unexpected argument(s): {', '.join(extras)}")


def _required_text(arguments: dict[str, Any], key: str, maximum: int) -> str:
    value = arguments.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{key} is required and must be a non-empty string.")
    value = value.strip()
    if len(value) > maximum:
        raise ValueError(f"{key} must be at most {maximum} characters.")
    return value


def _optional_text(
    arguments: dict[str, Any],
    key: str,
    default: str | None = None,
    maximum: int = 512,
) -> str | None:
    if key not in arguments:
        return default
    value = arguments[key]
    if not isinstance(value, str):
        raise ValueError(f"{key} must be a string.")
    value = value.strip()
    if len(value) > maximum:
        raise ValueError(f"{key} must be at most {maximum} characters.")
    return value or default


def _labels(value: Any) -> list[str]:
    if not isinstance(value, list):
        raise ValueError("labels must be an array of strings.")
    labels: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ValueError("labels must contain only non-empty strings.")
        label = item.strip().removeprefix("@").strip()
        if not label or len(label) > 100:
            raise ValueError("Each label must be between 1 and 100 characters.")
        if label not in labels:
            labels.append(label)
    if len(labels) > 20:
        raise ValueError("No more than 20 labels may be supplied.")
    return labels


def _priority(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value not in {1, 2, 3, 4}:
        raise ValueError("priority must be an integer from 1 through 4.")
    return value


def _todoist_id(value: str, key: str) -> str:
    if value.startswith("tmp-") or not TODOIST_ID_PATTERN.fullmatch(value):
        raise ValueError(f"{key} has an invalid Todoist ID format.")
    return value

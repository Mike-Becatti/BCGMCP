"""Private, model-independent family task RPC transport contracts."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping, Protocol
from uuid import UUID

from .security import RequestContext


def _object(properties: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {
        "type": "object", "properties": properties,
        "required": required, "additionalProperties": False,
    }


TASK_RPC_SCHEMAS: dict[str, dict[str, Any]] = {
    "home/tasks/list": _object({
        "connector": {"type": "string", "enum": ["todoist", "trello"]},
        "cursor": {"type": "string"},
        "label": {"type": "string"},
        "calendar_timezone": {"type": "string"},
    }, ["connector"]),
    "home/tasks/options": _object({
        "tool_name": {"type": "string"},
        "target_id": {"type": "string"},
    }, ["tool_name"]),
    "home/proposals/create": _object({
        "tool_name": {"type": "string"},
        "arguments": {"type": "object"},
        "requested_ttl_seconds": {"type": "integer", "minimum": 1, "maximum": 600},
    }, ["tool_name", "arguments"]),
    "home/proposals/preview": _object({
        "proposal_id": {"type": "string"},
    }, ["proposal_id"]),
    "home/proposals/status": _object({
        "proposal_id": {"type": "string"},
    }, ["proposal_id"]),
}


class TaskBrokerLike(Protocol):
    def invoke(
        self,
        method: str,
        context: RequestContext,
        params: Mapping[str, Any],
        *,
        now: datetime,
    ) -> dict[str, Any]: ...

    def execute(
        self, context: RequestContext, tool_name: str, arguments: Mapping[str, Any],
        evidence: str | None, *, now: datetime,
    ) -> dict[str, Any]: ...

    def read_as_tool(
        self, context: RequestContext, tool_name: str, arguments: Mapping[str, Any],
        *, now: datetime,
    ) -> dict[str, Any]: ...


def validate_rpc_identifiers(params: Mapping[str, Any]) -> None:
    if "calendar_timezone" in params:
        value = params["calendar_timezone"]
        if (not value or len(value) > 128 or not value.isascii()
            or any(not (char.isalnum() or char in "_+-/") for char in value)
            or any(part in {"", ".", ".."} for part in value.split("/"))):
            raise ValueError("Invalid calendar_timezone.")
    for key in ("tool_name", "target_id", "cursor", "label"):
        if key in params:
            value = params[key]
            if not value.strip() or len(value) > 2048 or any(ord(char) < 32 for char in value):
                raise ValueError(f"Invalid {key}.")
    if "proposal_id" in params:
        try:
            proposal_id = UUID(params["proposal_id"])
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("Invalid proposal_id.") from exc
        if str(proposal_id) != params["proposal_id"]:
            raise ValueError("Invalid proposal_id.")

"""Family dispatcher subprocess with real security and synthetic connector peers."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from dataclasses import replace
from typing import Any, Mapping

from home_mcp_server import runtime, server
from home_mcp_server.runtime import ToolBinding
from home_mcp_server.security import Action, RequestContext, ResourceRef
from home_mcp_server.todoist import TODOIST_TOOLS
from home_mcp_server.trello import TRELLO_TOOLS
from home_mcp_server.integrations.tasks.domain import (
    PreparedTaskMutation, TaskMutationOutcome, TaskResourceFacts, TaskTargetFacts,
    TaskTargetPage, TaskOptionFacts, get_intent_schema,
)
from home_mcp_server.security import SharingScope
from home_mcp_server.security.mutation_plans import CreatedResourceReceipt
from home_mcp_server.security.proposals import canonical_task_digest
from home_mcp_server.task_broker import FamilyTaskBroker


def _tool(tools: list[dict[str, Any]], name: str) -> dict[str, Any]:
    tool = copy.deepcopy(next(tool for tool in tools if tool["name"] == name))
    if not tool["annotations"]["readOnlyHint"]:
        tool["inputSchema"] = get_intent_schema(name)
    return tool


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
            "todoist.task",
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
    for provider in ("todoist", "trello"):
        tool = {"name": f"home_{provider}_task_options", "inputSchema": {
            "type": "object", "properties": {}, "additionalProperties": False,
        }}
        def internal_only(context, arguments, *, audience=provider):
            collection = os.environ["SYNTHETIC_TODOIST_PROJECT_ID" if audience == "todoist"
                                    else "SYNTHETIC_TRELLO_BOARD_ID"]
            return ResourceRef(context.household_id, f"{audience}.option", collection)
        descriptor = runtime._descriptor(tool, Action.VIEW, f"{provider}.options.view",
                                         f"{provider}.option", provider, internal_only)
        bindings[tool["name"]] = ToolBinding(tool, descriptor, lambda call: {}, model_visible=False)
    return bindings


runtime._family_bindings = _bindings


class SyntheticPreparedAdapter:
    def __init__(self, context, directory):
        self.context, self.directory = context, directory

    def resolve_target(self, tool_name, arguments):
        self._event("GET")
        primary = TaskResourceFacts("todoist", self.directory.collection_id, "todoist.task", None,
                                    self.context.principal_id, SharingScope.PRIVATE)
        revision = "a" * 64
        if os.getenv("SYNTHETIC_TASK_SCENARIO") == "changed_before_claim":
            path = os.getenv("SYNTHETIC_PROVIDER_EVENTS")
            if path and Path(path).read_text(encoding="utf-8").count("GET") > 1:
                revision = "d" * 64
        return TaskTargetFacts(primary, (primary,), (), None, None, (), {}, revision)

    def prepare_mutation(self, tool_name, arguments, facts):
        payload = {"method": "POST", "path": "/tasks", "body": {
            "content": arguments["content"], "project_id": self.directory.collection_id,
            "labels": ["Peer"],
        }}
        summary = {"schema_version": 1, "summary": "Create synthetic routine",
                   "changes": {"Title": arguments["content"]}}
        digest = canonical_task_digest({"schema_version": 1, "purpose": "synthetic_plan", "payload": payload,
                                       "facts": facts.revision_digest})
        return PreparedTaskMutation(tool_name, "todoist.task.create", facts, arguments, payload, summary, digest)

    def revalidate(self, prepared):
        if os.getenv("SYNTHETIC_TASK_SCENARIO") == "changed_before_dispatch":
            raise ValueError("synthetic changed target facts")
        return self.prepare_mutation(prepared.tool_name, prepared.intent_arguments,
                                     self.resolve_target(prepared.tool_name, prepared.intent_arguments))

    def execute_once(self, prepared, *, before_effect):
        try:
            fresh = self.revalidate(prepared)
            scenario = os.getenv("SYNTHETIC_TASK_SCENARIO")
            if scenario == "known_no_effect":
                return TaskMutationOutcome("failed_before_effect", "created")
            before_effect(fresh)
        except Exception:
            return TaskMutationOutcome("failed_before_effect", "created")
        self._event("WRITE")
        if scenario == "ambiguous_after_dispatch":
            return TaskMutationOutcome("ambiguous_after_dispatch", "created")
        receipt = CreatedResourceReceipt("todoist.task", "created-task", self.directory.collection_id,
                                          None, self.context.principal_id, SharingScope.PRIVATE, "c" * 64)
        return TaskMutationOutcome("succeeded", "created", ("created-task",), {}, (receipt,))

    def _event(self, event):
        path = os.getenv("SYNTHETIC_PROVIDER_EVENTS")
        if path:
            with Path(path).open("a", encoding="utf-8") as output:
                output.write(event + "\n")

    def get_target(self, tool_name, target_id):
        provider = self.directory.connector_audience
        resource = TaskResourceFacts(provider, self.directory.collection_id,
            "todoist.task" if provider == "todoist" else "trello.card", target_id,
            self.context.principal_id, SharingScope.PRIVATE)
        return TaskTargetFacts(resource, (resource,), (), None, None, (), {}, "a" * 64)

    def list_targets(self, *, cursor=None, label=None):
        self._event("GET")
        provider = self.directory.connector_audience
        count = int(os.getenv("SYNTHETIC_VISIBLE_TASK_COUNT", "0"))
        if count:
            offset = int(cursor or "0")
            return TaskTargetPage(tuple(self.get_target("unused", provider + "-visible-" + str(index))
                                       for index in range(offset, min(offset + 100, count))),
                                  str(offset + 100) if offset + 100 < count else None)
        if os.getenv("SYNTHETIC_FIVE_USERS") == "1":
            candidates = []
            for index, (label, owner) in enumerate(self.directory.person_by_label_id.items()):
                facts = self.get_target("unused", provider + "-person-" + str(index))
                primary = replace(facts.primary, owner_principal_id=owner,
                                  sharing=SharingScope.HOUSEHOLD if provider == "trello" else SharingScope.PRIVATE)
                candidates.append(replace(facts, primary=primary, affected=(primary,)))
            return TaskTargetPage(tuple(candidates))
        return TaskTargetPage(tuple(self.get_target("unused", provider + suffix)
                                    for suffix in ("-allowed", "-private")))

    def project_authorized(self, facts):
        return {"id": facts.primary.resource_id,
                "title": "Shared task" if facts.primary.provider == "todoist" else "Shared card",
                "description": "", "completed": False, "due": None,
                "email": "PRIVATE", "board": "PRIVATE", "count": 999}

    def get_option_facts(self, tool_name, target_id=None):
        self._event("GET")
        options = tuple(TaskOptionFacts(identifier, "assignee", self.directory.collection_id,
                            owner, SharingScope.PRIVATE,
                            {"title": "Visible assignee", "email": "PRIVATE"})
                        for identifier, owner in self.directory.person_by_label_id.items())
        return (*options,
            TaskOptionFacts("unboundoption", "assignee", self.directory.collection_id,
                            None, SharingScope.PRIVATE, {"title": "PRIVATE"}),
        )


def _synthetic_broker(selected):
    factories = {}
    for provider, collection in (("todoist", os.environ["SYNTHETIC_TODOIST_PROJECT_ID"]),
                                 ("trello", os.environ["SYNTHETIC_TRELLO_BOARD_ID"])):
        def factory(context, preflight, *, audience=provider, locked=collection):
            directory = selected.security.kernel.connector_directories.for_collection(audience, locked)
            return SyntheticPreparedAdapter(context, directory)
        factories[provider] = factory
    return FamilyTaskBroker(selected, factories)


runtime._create_task_broker = _synthetic_broker


if __name__ == "__main__":
    server.main()

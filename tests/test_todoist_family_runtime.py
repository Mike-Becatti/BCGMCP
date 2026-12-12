from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
from io import StringIO
import json
import os
import unittest
from unittest.mock import patch
from uuid import uuid4

from home_mcp_server.runtime import (
    FamilySecurityDependencies, ServerRuntime, _family_bindings,
)
from home_mcp_server.security import (
    Action, DescriptorRegistry, PolicyEngine, PolicyRule, PolicySecurityKernel,
    PolicySnapshot, RuleEffect, StartupProfile,
)
from home_mcp_server.security.person_labels import PersonLabelDirectory
from home_mcp_server.security.policy import OwnershipScope
from home_mcp_server.server import serve
from tests.security.helpers import make_context
from tests.test_runtime_security import FakeAudit, FakeProposals, FakeVerifier


PROJECT = "project123456"
TOOL = "todoist_list_daily_routines"


class TodoistFamilyRuntimeTests(unittest.TestCase):
    def setUp(self):
        now = datetime.now(timezone.utc)
        self.first = make_context(authenticated_at=now, expires_at=now + timedelta(hours=1))
        self.second = make_context(authenticated_at=now, expires_at=now + timedelta(hours=1))
        self.directory = PersonLabelDirectory((
            ("First", self.first.principal_id),
            ("Second", self.second.principal_id),
            ("Unbound", None),
        ))
        with patch.dict(os.environ, {
            "HOME_MCP_TODOIST_TOKEN": "syntheticTodoistToken1234567890",
            "HOME_MCP_TODOIST_PROJECT_ID": PROJECT,
            "HOME_MCP_TODOIST_ACCESS": "read-only",
        }, clear=True):
            self.bindings = _family_bindings()
        self.registry = DescriptorRegistry(binding.descriptor for binding in self.bindings.values())
        self.tasks = [self.task("taskfirst", ["First"]), self.task("tasksecond", ["Second"])]

    @staticmethod
    def task(task_id, labels, **extra):
        return {"id": task_id, "project_id": PROJECT, "labels": labels,
                "content": task_id, **extra}

    def runtime(self, context, *, collection=True, items=True, ownership=OwnershipScope.SELF):
        rules = []
        if collection:
            rules.append(PolicyRule(
                uuid4(), RuleEffect.ALLOW, Action.VIEW, "todoist.task.list", "todoist.task",
                principal_id=context.principal_id, resource_id=f"collection:{PROJECT}",
                collection_id=PROJECT, ownership_scope=OwnershipScope.SELF,
            ))
        if items:
            rules.append(PolicyRule(
                uuid4(), RuleEffect.ALLOW, Action.VIEW, "todoist.task.list", "todoist.task",
                principal_id=context.principal_id, collection_id=PROJECT,
                ownership_scope=ownership,
            ))
        kernel = PolicySecurityKernel(
            self.registry, PolicyEngine(PolicySnapshot.create(1, rules)),
            person_labels=self.directory,
        )
        return ServerRuntime(StartupProfile.FAMILY, self.bindings, self.registry,
                             FamilySecurityDependencies(FakeVerifier(context), kernel,
                                                        FakeAudit(), FakeProposals()))

    def request(self, runtime, *, method="tools/call", name=TOOL, arguments=None):
        params = {"_meta": {"com.becatti.bcgmcp/request-context": "valid-context"}}
        if method == "tools/call":
            params.update(name=name, arguments=arguments or {})
        output = StringIO()
        serve(StringIO(json.dumps({"jsonrpc": "2.0", "id": 1,
                                  "method": method, "params": params}) + "\n"), output, runtime)
        return json.loads(output.getvalue())

    def invoke(self, runtime, *, arguments=None):
        payload = {"project": {"name": "PRIVATE PROJECT"}, "collaborators": ["PRIVATE PERSON"],
                   "count": 999, "tasks": copy.deepcopy(self.tasks)}
        with patch("home_mcp_server.todoist.TodoistClient.list_tasks", return_value=payload) as peer:
            response = self.request(runtime, arguments=arguments)
        return response, peer

    def test_collection_virtual_resource_and_exact_readonly_registry(self):
        self.assertEqual({name for name, binding in self.bindings.items() if binding.model_visible},
                         {TOOL, "todoist_get_daily_routines_snapshot"})
        self.assertFalse(self.bindings["home_todoist_task_options"].model_visible)
        resource = self.registry.require(TOOL).target_resolver(self.first, {"label": "Second"})
        self.assertEqual(resource.resource_id, f"collection:{PROJECT}")
        self.assertEqual(resource.collection_id, PROJECT)
        self.assertEqual(resource.owner_principal_id, self.first.principal_id)

    def test_collection_only_does_not_authorize_tasks_or_project_metadata(self):
        response, peer = self.invoke(self.runtime(self.first, items=False))
        peer.assert_called_once_with(None)
        self.assertEqual(response["result"]["structuredContent"], {"tasks": []})
        self.assertNotIn("PRIVATE", json.dumps(response))
        self.assertNotIn("999", json.dumps(response))

    def test_no_collection_permission_blocks_peer_and_snapshot_stays_unavailable(self):
        runtime = self.runtime(self.first, collection=False, items=False)
        response, peer = self.invoke(runtime)
        self.assertTrue(response["result"]["isError"])
        peer.assert_not_called()
        catalog = self.request(runtime, method="tools/list")["result"]["tools"]
        self.assertEqual(catalog, [])
        with patch("home_mcp_server.todoist.TodoistClient.project_snapshot") as snapshot:
            response = self.request(runtime, name="todoist_get_daily_routines_snapshot")
        self.assertTrue(response["result"]["isError"])
        snapshot.assert_not_called()

    def test_self_rules_separate_principals_and_any_requires_explicit_rule(self):
        for context, expected in ((self.first, "taskfirst"), (self.second, "tasksecond")):
            response, _ = self.invoke(self.runtime(context))
            self.assertEqual([task["id"] for task in response["result"]["structuredContent"]["tasks"]], [expected])
        response, _ = self.invoke(self.runtime(self.first, ownership=OwnershipScope.ANY))
        self.assertEqual(len(response["result"]["structuredContent"]["tasks"]), 2)

    def test_unknown_mixed_unassigned_unbound_and_duplicate_labels_hidden_even_with_any(self):
        self.tasks += [self.task("private" + str(index), labels) for index, labels in enumerate((
            [], ["First", "Second"], ["First", "Mystery"], ["Unbound"],
            ["First", "FIRST"], [12], ["First", "category"],
        ))]
        response, _ = self.invoke(self.runtime(self.first, ownership=OwnershipScope.ANY))
        wire = json.dumps(response)
        self.assertNotIn("private", wire)
        self.assertEqual(len(response["result"]["structuredContent"]["tasks"]), 2)

    def test_cross_project_task_invalidates_entire_response_without_leak(self):
        self.tasks.append(self.task("PRIVATE WRONG PROJECT", ["First"], project_id="other-project"))
        response, _ = self.invoke(self.runtime(self.first))
        self.assertTrue(response["result"]["isError"])
        self.assertNotIn("PRIVATE", json.dumps(response))

    def test_caller_person_label_only_narrows_and_cannot_change_authorized_owner(self):
        response, peer = self.invoke(self.runtime(self.first), arguments={"label": "Second"})
        peer.assert_called_once_with("Second")
        self.assertEqual(response["result"]["structuredContent"]["tasks"], [])
        # Even an upstream that ignores its filter cannot change item ownership.
        self.assertNotIn("tasksecond", json.dumps(response))


if __name__ == "__main__":
    unittest.main()

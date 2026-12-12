from dataclasses import replace
import unittest

from home_mcp_server.integrations.tasks.domain import (
    PreparedTaskMutation, TaskResourceFacts, TaskTargetFacts,
)
from home_mcp_server.security.models import Action, SharingScope
from home_mcp_server.task_bridge import prepare_security_record
from tests.security.helpers import NOW, make_context, make_descriptor


class TaskBridgeTests(unittest.TestCase):
    def setUp(self):
        self.context = make_context()
        self.descriptor = make_descriptor(
            tool_name="todoist_update_daily_routine", action=Action.UPDATE,
            operation="todoist.task.update", resource_type="todoist.task", audience="todoist",
        )
        self.intent = {"task_id": "task123456", "content": "Original intent"}
        self.resource = TaskResourceFacts(
            "todoist", "project123456", "todoist.task", "task123456",
            self.context.principal_id, SharingScope.PRIVATE,
        )
        self.targets = TaskTargetFacts(
            self.resource, (self.resource,), (("project123456", "task123456"),),
            None, None, (), {"task": {"id": "task123456"}}, "a" * 64,
        )
        self.plan = PreparedTaskMutation(
            self.descriptor.tool_name, self.descriptor.operation, self.targets,
            self.intent, {"content": "Normalized provider payload"},
            {"schema_version": 1, "summary": "Change routine", "changes": {"Title": "Updated"}}, "b" * 64,
        )

    def convert(self, plan=None):
        return prepare_security_record(
            self.context, self.descriptor, plan or self.plan,
            original_intent=self.intent, collection_id="project123456", now=NOW,
        )

    def test_original_intent_and_effective_payload_remain_distinct(self):
        result = self.convert()
        self.assertEqual(dict(result.intent_arguments), self.intent)
        self.assertEqual(result.effective_payload["content"], "Normalized provider payload")
        self.assertEqual(result.primary.resource.owner_principal_id, self.context.principal_id)
        self.assertEqual(result.primary.resource.household_id, self.context.household_id)
        self.assertEqual(result.primary.resource.collection_id, "project123456")
        self.assertEqual(result.affected, ())

    def test_forged_intent_and_operation_are_rejected(self):
        for plan in (
            replace(self.plan, intent_arguments={"content": "Changed"}),
            replace(self.plan, operation="todoist.task.complete"),
            replace(self.plan, tool_name="unregistered"),
        ):
            with self.assertRaises(ValueError):
                self.convert(plan)

    def test_foreign_collection_provider_and_wrong_type_never_become_authority(self):
        for item in (
            replace(self.resource, resource_type="todoist.project"),
            replace(self.resource, collection_id="other-project"),
            replace(self.resource, provider="trello"),
            replace(self.resource, resource_id="new:todoist.task.update:" + "a" * 64),
            replace(self.resource, resource_id="collection:project123456"),
        ):
            with self.assertRaises(ValueError):
                self.convert(replace(self.plan, targets=replace(self.targets, primary=item)))

    def test_wrong_type_related_target_is_rejected_instead_of_relaxing_descriptor(self):
        wrong = replace(self.resource, resource_type="todoist.project")
        with self.assertRaises(ValueError):
            self.convert(replace(self.plan, targets=replace(self.targets, affected=(wrong,))))


if __name__ == "__main__":
    unittest.main()

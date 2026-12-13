"""Current-task authorization and Today evidence; synthetic peers/SQLite only."""
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import copy
import json
import os
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from home_mcp_server.integrations.tasks.domain import TaskDomainAdapter, TaskDomainError
from home_mcp_server.integrations.tasks.routine_completion import (
    RoutineDayEvidence, RoutineHistoryLimits, RoutineHistoryReadBudget,
    make_routine_day_window,
)
from home_mcp_server.runtime import FamilySecurityDependencies, ServerRuntime, _family_bindings
from home_mcp_server.security import (
    Action, ConnectorDirectoryRegistry, ConnectorResourceDirectory, DescriptorRegistry,
    OwnershipScope, PolicyEngine, PolicyRule, PolicySecurityKernel, PolicySnapshot,
    RuleEffect, StartupProfile,
)
from home_mcp_server.security.factories import SqliteAuditAdapter, SqliteProposalCoordinator
from home_mcp_server.security.proposals import canonical_task_digest
from home_mcp_server.task_broker import FamilyTaskBroker
from home_mcp_server.todoist import TodoistActivityEventFacts, TodoistActivityPageFacts
from home_mcp_server.tool_errors import RpcError
from tests.integrations.tasks import test_domain as domain_fixtures
from tests.security.test_durable_security import make_config, make_store
from tests.test_runtime_security import FakeVerifier


PROJECT = "project123456"
TOOL = "todoist_list_daily_routines"
ALPHA, BETA = domain_fixtures.ALPHA, domain_fixtures.BETA


class RoutineTodayBrokerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.now = datetime.now(timezone.utc)
        fixture = domain_fixtures.TodoistDomainTests()
        fixture.setUp()
        self.peer = fixture.client
        self.peer.project_id = PROJECT
        self.tasks = {fixture.task["id"]: copy.deepcopy(fixture.task)}
        for task in self.tasks.values():
            task["due"]["date"] = self.now.date().isoformat()
        self.peer.list_tasks.side_effect = lambda: {"tasks": list(self.tasks.values())}
        self.peer.read_task_facts.side_effect = lambda identifier: copy.deepcopy(self.tasks[identifier])
        self.peer.read_label_facts.side_effect = lambda identifier: {
            "id": identifier, "name": "Exact Provider Label" if identifier == "providerlabel01" else "Other Person Label",
        }
        self.peer.read_task_activity_page.return_value = TodoistActivityPageFacts((), None)
        self.directory = ConnectorResourceDirectory("todoist", PROJECT,
            {}, {"providerlabel01": ALPHA, "providerlabel02": BETA}, {}, {})
        with patch.dict(os.environ, {"HOME_MCP_TODOIST_TOKEN": "syntheticToken1234567890",
            "HOME_MCP_TODOIST_PROJECT_ID": PROJECT, "HOME_MCP_TODOIST_ACCESS": "read-write"}, clear=True):
            self.bindings = _family_bindings()
        registry = DescriptorRegistry(b.descriptor for b in self.bindings.values())
        base = make_config()
        member = replace(base.members[0], principal_id=ALPHA, login="alpha@example.com")
        granted = {TOOL} if getattr(self, "view_only", False) else {TOOL, "todoist_complete_daily_routine"}
        rules = [PolicyRule(uuid4(), RuleEffect.ALLOW, b.descriptor.action,
            b.descriptor.operation, b.descriptor.resource_type, principal_id=ALPHA,
            collection_id=PROJECT, ownership_scope=getattr(self, "ownership", OwnershipScope.SELF),
            resource_id=f"collection:{PROJECT}" if getattr(self, "collection_only", False) else None)
            for name, b in self.bindings.items() if name in granted]
        config = replace(base, members=(member,), descriptors=registry,
            policy=PolicySnapshot.create(1, rules),
            connector_directories=ConnectorDirectoryRegistry((self.directory,)))
        self.store = make_store(Path(self.temp.name) / "security.sqlite3", config)
        self.context = self.store.context_for_login(member.login, now=self.now)
        kernel = PolicySecurityKernel(registry, PolicyEngine(config.policy),
                                      connector_directories=config.connector_directories)
        self.coordinator = SqliteProposalCoordinator(self.store, kernel)
        dependencies = FamilySecurityDependencies(FakeVerifier(self.context), kernel,
            SqliteAuditAdapter(self.store, registry), self.coordinator)
        runtime = ServerRuntime(StartupProfile.FAMILY, self.bindings, registry, dependencies)
        def factory(context, preflight):
            return TaskDomainAdapter(todoist=self.peer, trello=None, directory=self.directory,
                canonical_digest=canonical_task_digest, context=context)
        self.broker = FamilyTaskBroker(runtime, {"todoist": factory}, clock=lambda: self.now)

    def tearDown(self):
        self.temp.cleanup()

    def read(self, **params):
        return self.broker.invoke("home/tasks/list", self.context,
            {"connector": "todoist", "calendar_timezone": "UTC", **params}, now=self.now)

    def task(self):
        return next(iter(self.tasks.values()))

    def test_empty_exhausted_log_is_observed_not_done_without_changing_complete(self):
        view = self.read()["items"][0]
        self.assertEqual(view["today"]["state"], "not_completed")
        self.assertEqual(view["today"]["date"], self.now.date().isoformat())
        self.assertFalse(view["complete"])
        self.assertTrue(view["can_complete_today"])
        self.assertEqual(set(view["today"]), {"date", "timezone", "state", "as_of", "completed_at", "reason"})
        self.assertIsNone(view["today"]["completed_at"])
        self.peer._request.assert_not_called()

    def test_completion_is_from_history_not_advanced_due(self):
        task = self.task()
        task["due"]["date"] = (self.now.date() + timedelta(days=1)).isoformat()
        empty = self.read()["items"][0]
        self.assertEqual(empty["today"]["state"], "not_completed")
        self.assertFalse(empty["can_complete_today"])
        self.peer.read_task_activity_page.return_value = TodoistActivityPageFacts((
            TodoistActivityEventFacts(task["id"], PROJECT, "completed", self.now - timedelta(seconds=1)),
        ), None)
        done = self.read()["items"][0]
        self.assertEqual(done["today"]["state"], "completed")
        self.assertFalse(done["complete"])
        self.assertFalse(done["can_complete_today"])
        self.assertIsNotNone(done["today"]["completed_at"])

    def test_legacy_missing_zone_and_trello_do_not_query_history(self):
        result = self.broker.invoke("home/tasks/list", self.context, {"connector": "todoist"}, now=self.now)
        self.assertIsNone(result["items"][0]["today"])
        self.assertFalse(result["items"][0]["can_complete_today"])
        self.peer.read_task_activity_page.assert_not_called()
        self.assertIsNone(self.broker._routine_window({"connector": "trello", "calendar_timezone": "Invalid"}, self.now))

    def test_invalid_zone_and_missing_database_are_distinct_before_provider(self):
        with self.assertRaises(RpcError) as error:
            self.read(calendar_timezone="Mars/Olympus")
        self.assertEqual(error.exception.code, -32602)
        self.peer.list_tasks.assert_not_called()
        from zoneinfo import ZoneInfoNotFoundError
        with patch("home_mcp_server.integrations.tasks.routine_completion.ZoneInfo", side_effect=ZoneInfoNotFoundError):
            with self.assertRaises(RpcError) as error:
                self.read()
        self.assertEqual(error.exception.code, -32603)
        self.peer.read_task_activity_page.assert_not_called()

    def test_current_other_unknown_tasks_never_query_history(self):
        self.task()["labels"] = ["Other Person Label"]
        self.assertEqual(self.read()["items"], [])
        self.peer.read_task_activity_page.assert_not_called()
        self.task()["labels"] = ["Unknown Person"]
        self.assertEqual(self.read()["items"], [])
        self.peer.read_task_activity_page.assert_not_called()

    def test_collection_grant_alone_never_authorizes_history(self):
        self.tearDown()
        self.collection_only = True
        self.setUp()
        self.assertEqual(self.read()["items"], [])
        self.peer.read_task_activity_page.assert_not_called()

    def test_today_not_done_does_not_create_completion_permission(self):
        self.tearDown()
        self.view_only = True
        self.setUp()
        view = self.read()["items"][0]
        self.assertEqual(view["today"]["state"], "not_completed")
        self.assertNotIn("todoist_complete_daily_routine", view["allowed_operations"])
        self.assertFalse(view["can_complete_today"])

    def test_each_history_page_has_fresh_durable_and_item_audit_gate(self):
        self.peer.read_task_activity_page.side_effect = [TodoistActivityPageFacts((), "next.page"), TodoistActivityPageFacts((), None)]
        trace = []
        refresh, authorize = self.broker._refresh_collection, self.broker._authorize_view
        def audited(*args):
            trace.append("durable")
            return refresh(*args)
        def item(*args):
            trace.append("item")
            return authorize(*args)
        original = self.peer.read_task_activity_page.side_effect
        pages = iter(original)
        def page(*args, **kwargs):
            self.assertEqual(trace[-2:], ["durable", "item"])
            trace.append("history")
            return next(pages)
        self.peer.read_task_activity_page.side_effect = page
        with patch.object(self.broker, "_refresh_collection", side_effect=audited), patch.object(self.broker, "_authorize_view", side_effect=item):
            self.assertEqual(self.read()["items"][0]["today"]["state"], "not_completed")
        self.assertEqual(trace.count("history"), 2)

    def test_durable_or_audit_failures_are_not_converted_to_unknown(self):
        with patch.object(self.coordinator, "authorize_preflight", side_effect=OSError("synthetic audit unavailable")):
            with self.assertRaises(OSError):
                self.read()
        self.peer.list_tasks.assert_not_called()
        self.peer.read_task_activity_page.assert_not_called()
        with patch.object(self.broker, "_refresh_collection", side_effect=PermissionError("synthetic revoked")):
            with self.assertRaises(PermissionError):
                self.read()
        self.peer.read_task_activity_page.assert_not_called()

    def test_item_audit_failure_at_history_gate_prevents_get(self):
        audit = self.broker.runtime.security.audit
        original = audit.record_authorization
        calls = []
        def record(*args, **kwargs):
            calls.append(1)
            if len(calls) == 2:
                raise OSError("Synthetic item audit unavailable")
            return original(*args, **kwargs)
        with patch.object(audit, "record_authorization", side_effect=record):
            with self.assertRaises(OSError):
                self.read()
        self.peer.read_task_activity_page.assert_not_called()

    def test_final_current_facts_after_history_and_metadata_control_publication(self):
        def metadata(*args):
            self.task()["content"] = "Current title"
            self.task()["due"]["date"] = (self.now.date() + timedelta(days=1)).isoformat()
            return {"assignees": [], "destinations": []}
        with patch.object(self.broker, "_list_metadata", side_effect=metadata):
            view = self.read()["items"][0]
        self.assertEqual(view["title"], "Current title")
        self.assertFalse(view["can_complete_today"])
        self.assertEqual(view["today"]["state"], "not_completed")
        def reassigned(*args, **kwargs):
            self.task()["labels"] = ["Other Person Label"]
            return TodoistActivityPageFacts((), None)
        self.peer.read_task_activity_page.side_effect = reassigned
        self.assertEqual(self.read()["items"], [])

    def test_history_failure_is_unknown_and_never_exposes_peer_content(self):
        self.peer.read_task_activity_page.side_effect = OSError("PRIVATE HISTORICAL TITLE")
        result = self.read()
        self.assertEqual(result["items"][0]["today"]["reason"], "history_unavailable")
        self.assertFalse(result["items"][0]["can_complete_today"])
        self.assertNotIn("PRIVATE", json.dumps(result))

    def _invalidate(self, kind):
        with self.store._connect() as connection:
            if kind == "session":
                connection.execute("UPDATE sessions SET revoked_at=? WHERE id=?",
                    (self.now.isoformat(), str(self.context.session_id)))
            elif kind == "expiry":
                connection.execute("UPDATE sessions SET absolute_expires_at=? WHERE id=?",
                    ((self.now - timedelta(seconds=1)).isoformat(), str(self.context.session_id)))
            elif kind == "policy":
                connection.execute("UPDATE households SET policy_version=policy_version+1 WHERE id=?",
                    (str(self.context.household_id),))
            else:
                raise AssertionError("Unknown synthetic invalidation")

    def test_session_revoked_between_history_pages_aborts_before_second_get(self):
        def page(*args, **kwargs):
            self._invalidate("session")
            return TodoistActivityPageFacts((), "next.page")
        self.peer.read_task_activity_page.side_effect = page
        with self.assertRaises(Exception):
            self.read()
        self.assertEqual(self.peer.read_task_activity_page.call_count, 1)
        self.peer._request.assert_not_called()

    def _assert_final_get_revocation(self, kind):
        phase = {"metadata_done": False, "invalidated": False}
        original = self.broker._list_metadata
        def metadata(*args):
            result = original(*args)
            phase["metadata_done"] = True
            return result
        def current(identifier):
            if phase["metadata_done"] and not phase["invalidated"]:
                phase["invalidated"] = True
                self._invalidate(kind)
            return copy.deepcopy(self.tasks[identifier])
        self.peer.read_task_facts.side_effect = current
        with patch.object(self.broker, "_list_metadata", side_effect=metadata):
            with self.assertRaises(Exception):
                self.read()
        self.assertTrue(phase["invalidated"], "revocation must occur in the post-metadata final current read")
        self.assertEqual(self.peer.read_task_facts.call_count, 3)
        self.assertEqual(self.peer.read_task_activity_page.call_count, 1)
        self.peer._request.assert_not_called()

    def test_session_revoke_during_last_current_get_aborts_publication(self):
        self._assert_final_get_revocation("session")

    def test_session_expiry_during_last_current_get_aborts_publication(self):
        self._assert_final_get_revocation("expiry")

    def test_policy_change_during_last_current_get_aborts_publication(self):
        self._assert_final_get_revocation("policy")

    def test_unknown_final_classification_is_omitted_and_foreign_failure_aborts(self):
        def unknown(*args, **kwargs):
            self.task()["labels"] = ["Unknown Person"]
            return TodoistActivityPageFacts((), None)
        self.peer.read_task_activity_page.side_effect = unknown
        self.assertEqual(self.read()["items"], [])
        self.task()["labels"] = ["Exact Provider Label"]
        def foreign(*args, **kwargs):
            self.task()["project_id"] = "foreignproject1"
            return TodoistActivityPageFacts((), None)
        self.peer.read_task_activity_page.side_effect = foreign
        with self.assertRaises(TaskDomainError):
            self.read()

    def test_owner_drift_discards_evidence_even_for_explicit_any_view(self):
        self.tearDown()
        self.ownership = OwnershipScope.ANY
        self.setUp()
        def moved(*args, **kwargs):
            self.task()["labels"] = ["Other Person Label"]
            return TodoistActivityPageFacts((), None)
        self.peer.read_task_activity_page.side_effect = moved
        view = self.read()["items"][0]
        self.assertEqual(view["today"]["state"], "unknown")
        self.assertEqual(view["today"]["reason"], "resource_changed")
        self.assertFalse(view["owned_by_me"])
        self.assertFalse(view["can_complete_today"])

    def _assert_owner_changes_after_first_history_page(self, *, any_view):
        if any_view:
            self.tearDown()
            self.ownership = OwnershipScope.ANY
            self.setUp()
        def page(*args, **kwargs):
            self.task()["labels"] = ["Other Person Label"]
            return TodoistActivityPageFacts((), "next.page")
        self.peer.read_task_activity_page.side_effect = page
        result = self.read()
        self.assertEqual(self.peer.read_task_activity_page.call_count, 1)
        if any_view:
            self.assertEqual(result["items"][0]["today"]["reason"], "resource_changed")
            self.assertEqual(result["items"][0]["today"]["state"], "unknown")
            self.assertFalse(result["items"][0]["can_complete_today"])
        else:
            self.assertEqual(result["items"], [])

    def test_owner_change_between_pages_stops_before_second_history_get(self):
        self._assert_owner_changes_after_first_history_page(any_view=False)

    def test_owner_change_between_pages_discards_history_under_any_view(self):
        self._assert_owner_changes_after_first_history_page(any_view=True)

    def test_midnight_during_history_stops_before_second_history_page(self):
        self.now = self.now.replace(hour=23, minute=59, second=59, microsecond=999999)
        def page(*args, **kwargs):
            self.now += timedelta(microseconds=1)
            return TodoistActivityPageFacts((), "next.page")
        self.peer.read_task_activity_page.side_effect = page
        with self.assertRaises(RpcError) as error:
            self.read()
        self.assertEqual(error.exception.code, -32602)
        self.assertEqual(self.peer.read_task_activity_page.call_count, 1)

    def test_midnight_during_callback_current_read_prevents_history_get(self):
        self.now = self.now.replace(hour=23, minute=59, second=59, microsecond=999999)
        original = self.broker._current_routine
        def current(*args):
            result = original(*args)
            self.now += timedelta(microseconds=1)
            return result
        with patch.object(self.broker, "_current_routine", side_effect=current):
            with self.assertRaises(RpcError):
                self.read()
        self.peer.read_task_activity_page.assert_not_called()

    def test_midnight_during_final_current_read_never_publishes_old_day_action(self):
        self.now = self.now.replace(hour=23, minute=59, second=59, microsecond=999999)
        phase = {"metadata_done": False, "crossed": False}
        original = self.broker._list_metadata
        def metadata(*args):
            result = original(*args)
            phase["metadata_done"] = True
            return result
        def current(identifier):
            if phase["metadata_done"] and not phase["crossed"]:
                phase["crossed"] = True
                self.now += timedelta(microseconds=1)
            return copy.deepcopy(self.tasks[identifier])
        self.peer.read_task_facts.side_effect = current
        with patch.object(self.broker, "_list_metadata", side_effect=metadata):
            with self.assertRaises(RpcError):
                self.read()
        self.assertTrue(phase["crossed"])
        self.assertEqual(self.peer.read_task_activity_page.call_count, 1)

    def test_day_projection_rejects_unapproved_history_fields(self):
        from home_mcp_server.task_views import _today_view
        window = make_routine_day_window(now=self.now, timezone_name="UTC")
        evidence = RoutineDayEvidence(self.task()["id"], "not_completed", window, None, None, "0" * 64)
        value = self.broker._today_projection(window, evidence)
        for key in ("historical_title", "actor", "events", "evidence_digest"):
            with self.assertRaises(ValueError):
                _today_view({**value, key: "PRIVATE"})
        self.assertEqual(set(_today_view(value)), {"date", "timezone", "state", "as_of", "completed_at", "reason"})

    def test_aggregate_history_deadline_produces_unknown_without_further_gets(self):
        from home_mcp_server.integrations.tasks import routine_completion
        elapsed = [0.0]
        original = RoutineHistoryReadBudget
        class ClockBudget(original):
            def __init__(self):
                super().__init__(RoutineHistoryLimits(), clock=lambda: elapsed[0])
        task = copy.deepcopy(self.task())
        task["id"] = "tasksecond01"
        self.tasks[task["id"]] = task
        def timeout(*args, **kwargs):
            self.assertLessEqual(kwargs["timeout_seconds"], 2)
            elapsed[0] = 5
            return TodoistActivityPageFacts((), None)
        self.peer.read_task_activity_page.side_effect = timeout
        with patch.object(routine_completion, "RoutineHistoryReadBudget", ClockBudget):
            views = self.read()["items"]
        self.assertEqual(self.peer.read_task_activity_page.call_count, 1)
        self.assertTrue(all(view["today"]["reason"] == "budget_exhausted" for view in views))
        self.assertFalse(any(view["can_complete_today"] for view in views))

    def test_cursor_binds_zone_day_and_current_context_before_io(self):
        self.now = self.now.replace(hour=23, minute=59, second=59, microsecond=999999)
        template = self.task()
        self.tasks = {f"task{index:08d}": {**copy.deepcopy(template), "id": f"task{index:08d}"} for index in range(101)}
        first = self.read()
        self.assertEqual(len(first["items"]), 100)
        self.assertEqual(self.peer.read_task_activity_page.call_count, 32)
        self.assertEqual(first["items"][32]["today"]["reason"], "budget_exhausted")
        before = self.peer.list_tasks.call_count
        with self.assertRaises(RpcError):
            self.broker.invoke("home/tasks/list", replace(self.context, principal_id=BETA),
                {"connector": "todoist", "calendar_timezone": "UTC", "cursor": first["next_cursor"]}, now=self.now)
        for zone in ("Etc/UTC", None):
            params = {"connector": "todoist", "cursor": first["next_cursor"]}
            if zone is not None:
                params["calendar_timezone"] = zone
            with self.assertRaises(RpcError):
                self.broker.invoke("home/tasks/list", self.context, params, now=self.now)
        self.now += timedelta(microseconds=1)
        with self.assertRaises(RpcError):
            self.read(cursor=first["next_cursor"])
        self.assertEqual(self.peer.list_tasks.call_count, before)

    def test_cursor_same_zone_day_returns_only_pending_current_ids(self):
        template = self.task()
        self.tasks = {f"task{index:08d}": {**copy.deepcopy(template), "id": f"task{index:08d}"} for index in range(101)}
        first = self.read()
        self.peer.read_task_activity_page.reset_mock()
        second = self.read(cursor=first["next_cursor"])
        self.assertEqual([v["id"] for v in second["items"]], ["task00000100"])
        self.assertEqual(self.peer.read_task_activity_page.call_count, 1)
        self.assertEqual(self.peer.read_task_activity_page.call_args.args, ("task00000100",))
        self.assertIsNone(second["next_cursor"])


if __name__ == "__main__":
    unittest.main()

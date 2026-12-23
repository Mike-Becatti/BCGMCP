"""Synthetic transports only: no credentials, production DB, or network."""
from __future__ import annotations

import copy
from contextlib import closing
from dataclasses import replace
from datetime import date, timedelta
import hashlib
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

from home_mcp_server import task_smoke as smoke
from home_mcp_server.security import (
    Action, ConnectorDirectoryRegistry, ConnectorResourceDirectory, DescriptorRegistry,
    MembershipRole, OwnershipScope, PersonLabelDirectory, PolicyRule, PolicySnapshot,
    RuleEffect, SharingScope,
)
from home_mcp_server.security.factory_config import MemberConfig, SecurityFactoryConfig
from home_mcp_server.security.envelope import ContextEnvelopeError
from home_mcp_server.todoist import TodoistClient, TodoistSettings
from home_mcp_server.trello import TrelloReadClient, TrelloSettings


A = UUID("00000000-0000-4000-8000-000000000001")
B = UUID("00000000-0000-4000-8000-000000000002")
BOARD = "board12345678"
PROJECT = "project123456"
SOURCE, DEST = "list12345678", "list23456789"


class MemoryJournal:
    def __init__(self):
        self.values = {}
        self.fail_armed = False
        self.fail_receipt = False

    def write_once(self, name, value):
        if self.fail_armed and name.endswith(".armed.json"):
            raise OSError("Synthetic journal unavailable")
        if self.fail_receipt and name.endswith(".receipt.json"):
            raise OSError("Synthetic receipt journal unavailable")
        if name in self.values:
            raise FileExistsError("Synthetic immutable record exists")
        self.values[name] = smoke.plain(value)


class Provider:
    def __init__(self):
        self.tasks, self.cards, self.checklists, self.actions = {}, {}, {}, {}
        self.effects = []
        self.fail_write = False
        self.extra_attachment = False
        self.after_get = None
        self.task_comments = []
        self.completed_children = []
        self.history_cursor = None
        self.labels = {"personlabel01": "PersonAlpha", "personlabel02": "PersonBeta",
                       "privatelabel1": "Private", "sharedlabel01": "Shared"}

    def event(self, card, kind):
        events = self.actions.setdefault(card, [])
        events.append({"id": f"action{len(self.effects):08d}", "type": kind,
                       "idMemberCreator": "operator1234", "appCreator": None})

    def __call__(self, provider, method, path, query=None, payload=None):
        if method != "GET":
            self.effects.append((provider, method, path, copy.deepcopy(payload)))
            if self.fail_write:
                raise TimeoutError("Synthetic response lost")
        result = self.todoist(method, path, payload) if provider == "todoist" else self.trello(method, path, payload)
        if method == "GET" and self.after_get: self.after_get(provider, path)
        return copy.deepcopy(result)

    def todoist(self, method, path, body):
        if method == "GET":
            if path == "/comments": return {"results": self.task_comments, "next_cursor": None}
            if path == "/tasks/completed/by_completion_date": return {"items": self.completed_children, "next_cursor": self.history_cursor}
            if path == f"/projects/{PROJECT}": return {"id": PROJECT, "name": "BCG Daily Routines", "is_archived": False}
            if path.startswith("/labels/"): return {"id": path[8:], "name": self.labels[path[8:]]}
            if path == "/tasks": return {"results": list(self.tasks.values()), "next_cursor": None}
            identifier = path[7:]
            if identifier not in self.tasks: raise smoke.SmokeHTTPError(404)
            return self.tasks[identifier]
        if path == "/tasks":
            identifier = f"task{len(self.effects):08d}"
            task = {**body, "id": identifier, "parent_id": None, "is_completed": False,
                    "due": {"date": "2026-12-20", "is_recurring": True, "string": "every day"}}
            self.tasks[identifier] = task
            return task
        identifier = path.split("/")[2]
        if method == "DELETE": del self.tasks[identifier]; return None
        task = self.tasks[identifier]
        if path.endswith("/close"):
            task["due"]["date"] = (date.fromisoformat(task["due"]["date"]) + timedelta(days=1)).isoformat()
        else: task.update(body)
        return task

    def trello(self, method, path, body):
        if method == "GET":
            if path == f"/boards/{BOARD}": return {"id": BOARD, "closed": False}
            if path == f"/boards/{BOARD}/labels": return [{"id": value} for value in self.labels]
            if path == f"/boards/{BOARD}/members": return []
            if path == f"/boards/{BOARD}/lists": return [{"id": value, "idBoard": BOARD, "name": "Test column", "closed": False} for value in (SOURCE, DEST)]
            if path == f"/boards/{BOARD}/cards/open": return list(self.cards.values())
            if path.startswith("/lists/"): return {"id": path[7:], "idBoard": BOARD, "name": "Test column", "closed": False}
            if path.startswith("/labels/"): return {"id": path[8:], "idBoard": BOARD, "name": self.labels[path[8:]]}
            if path.startswith("/checklists/"): return self.checklists[path[12:]]
            identifier = path.split("/")[2]
            if identifier not in self.cards: raise smoke.SmokeHTTPError(404)
            if path.endswith("/checklists"): return [value for value in self.checklists.values() if value["idCard"] == identifier]
            if path.endswith("/actions"): return self.actions[identifier]
            if path.endswith("/attachments"): return [{"id": "foreignattach1"}] if self.extra_attachment else []
            if "/checkItem/" in path:
                return next(item for check in self.checklists.values() for item in check["checkItems"] if item["id"] == path.split("/")[-1])
            return self.cards[identifier]
        if path == "/cards":
            identifier = f"card{len(self.effects):08d}"
            self.cards[identifier] = {**body, "id": identifier, "idBoard": BOARD, "closed": False,
                                      "due": body.get("due"), "dueComplete": False}
            self.event(identifier, "createCard")
            return self.cards[identifier]
        if path.startswith("/checklists/"):
            identifier = path.split("/")[2]
            checklist = self.checklists[identifier]
            if method == "DELETE":
                self.event(checklist["idCard"], "removeChecklistFromCard")
                del self.checklists[identifier]
                return {}
            item = {"id": f"item{len(self.effects):08d}", "idChecklist": identifier, "name": body["name"],
                    "state": "incomplete", "idMember": None, "due": None}
            checklist["checkItems"].append(item)
            self.event(checklist["idCard"], "createCheckItem")
            return item
        identifier = path.split("/")[2]
        if path.endswith("/checklists"):
            check = {"id": f"check{len(self.effects):08d}", "idCard": identifier, "idBoard": BOARD,
                     "name": body["name"], "checkItems": []}
            self.checklists[check["id"]] = check
            self.event(identifier, "addChecklistToCard")
            return check
        if "/checkItem/" in path:
            item_id = path.split("/")[-1]
            checklist = next(value for value in self.checklists.values() if any(item["id"] == item_id for item in value["checkItems"]))
            item = next(item for item in checklist["checkItems"] if item["id"] == item_id)
            if method == "DELETE":
                checklist["checkItems"].remove(item)
                self.event(identifier, "deleteCheckItem")
                return {}
            item.update(body)
            self.event(identifier, "updateCheckItem" if "name" in body else "updateCheckItemStateOnCard")
            return item
        if method == "DELETE": del self.cards[identifier]; return {}
        self.cards[identifier].update(body)
        self.event(identifier, "updateCard")
        return self.cards[identifier]


class SmokeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.journal = MemoryJournal()
        self.backend = Provider()
        self.directories = {
            "todoist": ConnectorResourceDirectory("todoist", PROJECT, {}, {"personlabel01": A, "personlabel02": B}, {}, {}),
            "trello": ConnectorResourceDirectory("trello", BOARD, {}, {"personlabel01": A, "personlabel02": B},
                {"privatelabel1": SharingScope.PRIVATE, "sharedlabel01": SharingScope.HOUSEHOLD}, {}),
        }
        self.bindings = smoke._bindings_for({"HOME_MCP_TRELLO_API_KEY": "syntheticKey", "HOME_MCP_TRELLO_TOKEN": "syntheticToken",
            "HOME_MCP_TRELLO_BOARD_SHORT_LINK": BOARD, "HOME_MCP_TRELLO_ACCESS": "read-write",
            "HOME_MCP_TODOIST_TOKEN": "syntheticToken000000000000", "HOME_MCP_TODOIST_PROJECT_ID": PROJECT, "HOME_MCP_TODOIST_ACCESS": "read-write"})
        registry = DescriptorRegistry(binding.descriptor for binding in self.bindings.values())
        members = tuple(MemberConfig(principal, uuid4(), login, "Synthetic member", role, 1, True, "", "")
            for principal, login, role in ((A, "alpha@example.test", MembershipRole.SUPER_ADMIN), (B, "beta@example.test", MembershipRole.ADULT_MEMBER)))
        rules = []
        for descriptor in registry.list():
            if descriptor.resource_type not in {"todoist.task", "todoist.option", "trello.card", "trello.option"}: continue
            collection = PROJECT if descriptor.connector_audience == "todoist" else BOARD
            for principal in (A, B):
                if principal == B and descriptor.action is Action.CREATE: continue
                for scope in (OwnershipScope.SELF, OwnershipScope.SHARED):
                    if scope is OwnershipScope.SHARED and (descriptor.connector_audience == "todoist" or (principal == B and descriptor.action is not Action.VIEW)): continue
                    rules.append(PolicyRule(uuid4(), RuleEffect.ALLOW, descriptor.action, descriptor.operation, descriptor.resource_type,
                        principal_id=principal, collection_id=collection, ownership_scope=scope))
        config = SecurityFactoryConfig(uuid4(), "Synthetic household", PolicySnapshot.create(1, rules), members, registry,
            PersonLabelDirectory((("PersonAlpha", A), ("PersonBeta", B))), ConnectorDirectoryRegistry(self.directories.values()))
        self.config = smoke.isolated_config(config, self.bindings, A, B)
        self.plan = smoke.FixedPlan("1" * 32, SOURCE, DEST, "2026-12-30T12:00:00.000Z")
        self.guard = smoke.ReceiptGuard(self.plan, self.directories, A, self.journal, self.backend)
        self.clients = {"todoist": TodoistClient(TodoistSettings("syntheticToken000000000000", PROJECT, access="read-write")),
                        "trello": TrelloReadClient(TrelloSettings("syntheticKey", "syntheticToken", BOARD, access="read-write"))}
        for provider, client in self.clients.items():
            client._request = lambda method, path, query=None, payload=None, p=provider: self.guard.request(p, method, path, query, payload)
        self.harness = smoke.SmokeHarness(self.config, self.bindings, self.clients, self.guard, self.journal,
            self.root / "security.sqlite3", b"s" * 32, A, B)

    def tearDown(self): self.temp.cleanup()

    def positives(self):
        for _ in range(smoke.POSITIVE_LIMIT): self.harness.positive_step()

    def test_full_real_canonical_domain_flow_twelve_effects_five_cleanup(self):
        self.backend.tasks["oldtask00001"] = {"id": "oldtask00001", "project_id": PROJECT, "parent_id": None,
            "content": "Preexisting synthetic task", "description": "", "labels": ["PersonBeta"], "is_completed": False}
        self.backend.cards["oldcard00001"] = {"id": "oldcard00001", "idBoard": BOARD, "idList": SOURCE,
            "name": "Preexisting synthetic card", "idLabels": [], "idMembers": [], "closed": False}
        original_tasks, original_cards = copy.deepcopy(self.backend.tasks), copy.deepcopy(self.backend.cards)
        self.guard.old_ids = {"todoist": set(original_tasks), "trello": set(original_cards)}
        self.positives()
        self.assertEqual(len(self.backend.effects), 12)
        self.assertEqual(set(self.guard.receipts), set(smoke.SLOT_TYPES))
        self.harness.negatives()
        self.harness.unknown_negatives(self.root / "negative.sqlite3", b"n" * 32)
        self.assertEqual(len(self.backend.effects), 12)
        self.harness.cleanup_all(self.root / "cleanup.sqlite3", b"c" * 32)
        self.assertEqual(len(self.backend.effects), 17)
        self.assertEqual(self.guard.deleted, set(smoke.SLOT_TYPES))
        self.assertEqual((self.backend.tasks, self.backend.cards, self.backend.checklists), (original_tasks, original_cards, {}))
        self.assertEqual(sum(name.endswith(".confirmed.json") for name in self.journal.values), 17)
        for name, value in self.journal.values.items():
            if name.endswith(".confirmed.json"): self.assertEqual(value["kind"], "TEST")
            self.assertNotIn("[Home MCP Test]", json.dumps(value))
            self.assertNotIn("Preexisting synthetic", json.dumps(value))

    def test_no_execution_flag_never_constructs_transport(self):
        with patch.object(smoke, "FixedHTTP", side_effect=AssertionError("network constructor")), patch("sys.argv", ["task_smoke"]), patch("sys.stdout", new_callable=StringIO) as output:
            smoke.main()
        self.assertEqual(json.loads(output.getvalue())["state"], "not_executed")

    def test_unarmed_or_foreign_write_never_reaches_backend(self):
        for provider, method, path in (("trello", "PUT", "/cards/foreigncard1"), ("todoist", "DELETE", "/tasks/foreigntask1")):
            with self.assertRaises(smoke.SmokeError): self.guard.request(provider, method, path, payload={})
        self.assertEqual(self.backend.effects, [])

    def test_journal_failure_before_dispatch_has_zero_effects_and_stops(self):
        self.journal.fail_armed = True
        with self.assertRaises(OSError): self.harness.positive_step()
        self.assertEqual(self.backend.effects, [])
        self.assertTrue(self.guard.stopped)
        with self.assertRaises(smoke.SmokeError): self.harness.positive_step()

    def test_lost_response_blocks_retry_and_cleanup(self):
        self.backend.fail_write = True
        with self.assertRaises(smoke.SmokeError): self.harness.positive_step()
        self.assertEqual(len(self.backend.effects), 1)
        with self.assertRaises(smoke.SmokeError): self.harness.positive_step()
        with self.assertRaises(smoke.SmokeError): self.harness.cleanup_all(self.root / "cleanup.sqlite3", b"c" * 32)
        self.assertEqual(len(self.backend.effects), 1)

    def test_tampered_fixed_intent_cannot_be_test_confirmed(self):
        step = self.plan.step(0, {})
        response = self.harness.rpc(self.harness.contexts[A], "home/proposals/create", {"tool_name": step.tool, "arguments": step.intent})
        preview = self.harness.coordinator.get_preview(self.harness.contexts[A], response["result"]["proposal_id"], now=smoke.utc())
        binding, intent = self.harness.broker._intent(step.tool, step.intent)
        _, _, prepared = self.harness.broker._prepare(self.harness.contexts[A], binding, intent, smoke.utc())
        tampered = replace(step, intent_json=json.dumps({"content": "Not in the fixed run plan"}))
        with self.assertRaises(smoke.SmokeError): self.harness.test_confirmation(tampered, preview, prepared)
        self.assertEqual(self.backend.effects, [])

    def test_external_change_on_other_root_is_not_adopted_after_own_effect(self):
        for _ in range(3): self.harness.positive_step()
        card = self.guard.receipts["CS"].resource_id
        self.backend.cards[card]["desc"] = "Synthetic external edit"
        before = len(self.backend.effects)
        with self.assertRaises(smoke.SmokeError): self.harness.positive_step()
        self.assertEqual(len(self.backend.effects), before)

    def test_unreceipted_checklist_blocks_cleanup_without_delete(self):
        self.positives()
        self.backend.checklists["foreigncheck1"] = {"id": "foreigncheck1", "idCard": self.guard._id("CA"), "idBoard": BOARD,
            "name": "Synthetic external child", "checkItems": []}
        before = len(self.backend.effects)
        with self.assertRaises(smoke.SmokeError): self.harness.cleanup_all(self.root / "cleanup.sqlite3", b"c" * 32)
        self.assertEqual(len(self.backend.effects), before)

    def test_observed_attachment_blocks_step_without_write(self):
        self.harness.positive_step(); self.harness.positive_step()
        self.backend.extra_attachment = True
        before = len(self.backend.effects)
        with self.assertRaises(smoke.SmokeError): self.harness.positive_step()
        self.assertEqual(len(self.backend.effects), before)

    def test_foreign_reads_and_query_credentials_are_rejected(self):
        for provider, path, query in (("todoist", "/tasks", {"project_id": "foreignproject"}),
                                     ("trello", "/cards/foreigncard1", {}), ("trello", "/boards/board12345678", {"token": "synthetic"})):
            with self.assertRaises(smoke.SmokeError): self.guard.request(provider, "GET", path, query=query)

    def test_typed_provisional_readback_is_not_write_or_other_type_authority(self):
        self.guard.provisional.add(("trello", "CL", "check1234567"))
        self.assertTrue(self.guard._allow_get("trello", "/checklists/check1234567", {}))
        self.assertFalse(self.guard._allow_get("trello", "/cards/check1234567", {}))
        self.assertFalse(self.guard._allow_get("todoist", "/tasks/check1234567", {}))
        with self.assertRaises(smoke.SmokeError): self.guard.request("trello", "DELETE", "/checklists/check1234567")
        self.assertEqual(self.backend.effects, [])

    def test_canonical_final_gate_rejects_revocation_during_final_get(self):
        original = self.harness.coordinator.mark_executing
        executing = [False]

        def marked(*args, **kwargs):
            original(*args, **kwargs)
            executing[0] = True

        def final_get(provider, path):
            if executing[0] and path.startswith("/labels/"):
                with self.harness.store._connect() as connection:
                    connection.execute("UPDATE sessions SET revoked_at=?", (smoke.utc().isoformat(),))

        self.backend.after_get = final_get
        with patch.object(self.harness.coordinator, "mark_executing", side_effect=marked):
            with self.assertRaises(smoke.SmokeError): self.harness.positive_step()
        self.assertEqual(self.backend.effects, [])
        with self.harness.store._connect() as connection:
            self.assertEqual(connection.execute("SELECT state FROM mutation_proposals").fetchone()[0], "failed_before_effect")

    def test_receipt_persistence_failure_stops_without_cleanup_adoption(self):
        self.journal.fail_receipt = True
        with self.assertRaises(OSError): self.harness.positive_step()
        self.assertEqual(len(self.backend.effects), 1)
        self.assertEqual(self.guard.receipts, {})
        self.assertTrue(self.guard.stopped)
        with self.assertRaises(smoke.SmokeError): self.harness.positive_step()
        self.assertEqual(len(self.backend.effects), 1)

    def test_cleanup_lost_response_is_ambiguous_and_never_retried(self):
        self.positives()
        self.backend.fail_write = True
        with self.assertRaises(smoke.SmokeError): self.harness.cleanup_all(self.root / "cleanup.sqlite3", b"c" * 32)
        self.assertEqual(len(self.backend.effects), 13)
        self.assertTrue(self.guard.stopped)
        import sqlite3
        with closing(sqlite3.connect(self.root / "cleanup.sqlite3")) as connection:
            self.assertEqual(connection.execute("SELECT state FROM mutation_proposals").fetchone()[0], "ambiguous_after_dispatch")
        with self.assertRaises(smoke.SmokeError): self.harness.cleanup_all(self.root / "cleanup.sqlite3", b"c" * 32)
        self.assertEqual(len(self.backend.effects), 13)

    def test_cleanup_does_not_trust_old_receipt_owner_after_shared_reassignment(self):
        self.positives()
        card = self.backend.cards[self.guard._id("CA")]
        card["idLabels"] = ["sharedlabel01", "personlabel02"]
        before = len(self.backend.effects)
        with self.assertRaises(smoke.SmokeError): self.harness.cleanup_all(self.root / "cleanup.sqlite3", b"c" * 32)
        self.assertEqual(len(self.backend.effects), before)

    def test_read_cap_and_finite_step_cap(self):
        self.guard.reads = 2500
        with self.assertRaises(smoke.SmokeError): self.guard.request("todoist", "GET", f"/projects/{PROJECT}")
        with self.assertRaises(smoke.SmokeError): self.plan.step(12, {})

    def test_isolated_context_cannot_verify_under_another_key(self):
        envelope = self.harness.codec.mint(self.harness.contexts[A], audience=smoke.DISPATCHER_AUDIENCE, now=smoke.utc(), lifetime=timedelta(minutes=5))
        other = smoke.HmacContextEnvelopeCodec(b"x" * 32)
        with self.assertRaises(ContextEnvelopeError):
            other.verify(envelope, expected_profile=smoke.StartupProfile.FAMILY, audience=smoke.DISPATCHER_AUDIENCE, now=smoke.utc())

    def test_extra_observed_action_after_effect_blocks_further_steps(self):
        for _ in range(3): self.harness.positive_step()
        original = self.backend.event

        def event(card, kind):
            original(card, kind)
            self.backend.actions[card].append({"id": "foreignaction1", "type": "updateCard",
                "idMemberCreator": "externalactor1", "appCreator": None})

        self.backend.event = event
        # TA edit/complete precede the next Trello mutation.
        self.harness.positive_step(); self.harness.positive_step()
        with self.assertRaises(smoke.SmokeError): self.harness.positive_step()
        self.assertTrue(self.guard.stopped)
        self.assertEqual(len(self.backend.effects), 6)

    def test_protected_read_checks_ignore_acl_and_hash_without_printing_values(self):
        target = self.root / "private-input.json"
        target.write_bytes(b'{"synthetic":true}')
        calls = []
        with patch.object(smoke, "_ignored", side_effect=lambda root, path: calls.append("ignored")), patch.object(smoke, "_safe_operation", side_effect=lambda root, operation, path: calls.append(operation)):
            self.assertEqual(smoke._read_protected(self.root, target, hashlib.sha256(target.read_bytes()).hexdigest()), target.read_bytes())
            with self.assertRaises(smoke.SmokeError): smoke._read_protected(self.root, target, "0" * 64)
        self.assertEqual(calls[:2], ["ignored", "assert-file"])

    def test_fresh_file_journal_is_exclusive_and_records_cannot_overwrite(self):
        def safe(root, operation, path):
            path = Path(path)
            if operation == "new-directory": path.mkdir()
            if operation == "assert-directory": self.assertTrue(path.is_dir())
            if operation in {"protect-file", "assert-file"}: self.assertTrue(path.is_file())

        with patch.object(smoke, "_safe_operation", side_effect=safe), patch.object(smoke, "_ignored"):
            journal = smoke.FileJournal(self.root, "2" * 32)
            journal.write_once("start.json", {"kind": "TEST"})
            before = (journal.directory / "start.json").read_bytes()
            with self.assertRaises(FileExistsError): journal.write_once("start.json", {"kind": "changed"})
            self.assertEqual((journal.directory / "start.json").read_bytes(), before)
            with self.assertRaises(smoke.SmokeError): smoke.FileJournal(self.root, "2" * 32)

    def test_invalid_approval_cannot_construct_live_transport(self):
        with patch.object(smoke, "_read_protected", return_value=b'{}'), patch.object(smoke, "FixedHTTP", side_effect=AssertionError("network constructor")), patch("sys.argv", ["task_smoke", "--approval", str(self.root / "approval.json"), "--approval-sha256", "0" * 64, "--execute-operator-test-plan"]), patch("sys.stdout", new_callable=StringIO) as output:
            with self.assertRaises(SystemExit): smoke.main()
        self.assertEqual(json.loads(output.getvalue())["state"], "stopped")

    def test_isolated_policy_preserves_explicit_role_denial(self):
        denial = PolicyRule(uuid4(), RuleEffect.DENY, Action.CREATE, "todoist.task.create", "todoist.task",
            role=MembershipRole.SUPER_ADMIN, collection_id=PROJECT, ownership_scope=OwnershipScope.SELF)
        source = replace(self.config, policy=PolicySnapshot.create(1, (*self.config.policy.rules, denial)))
        isolated = smoke.isolated_config(source, self.bindings, A, B)
        harness = smoke.SmokeHarness(isolated, self.bindings, self.clients, self.guard, self.journal,
            self.root / "denied.sqlite3", b"d" * 32, A, B)
        with self.assertRaises(smoke.SmokeError): harness.positive_step()
        self.assertEqual(self.guard.reads, 0)
        self.assertEqual(self.backend.effects, [])

    def test_completed_child_blocks_todoist_delete_even_when_active_list_has_none(self):
        self.positives()
        self.backend.completed_children = [{"id": "externalchild1", "parent_id": self.guard._id("TA"), "project_id": PROJECT}]
        with self.assertRaises(smoke.SmokeError): self.harness.cleanup_all(self.root / "cleanup.sqlite3", b"c" * 32)
        self.assertEqual(len(self.backend.effects), 16)  # Four safe Trello deletes, no cascading task DELETE.
        self.assertIn(self.guard._id("TA"), self.backend.tasks)
        self.assertFalse(any(provider == "todoist" and method == "DELETE" for provider, method, _, _ in self.backend.effects))

    def test_unknown_completed_history_page_blocks_cascading_delete(self):
        self.positives()
        self.backend.history_cursor = "uninspected-next-page"
        with self.assertRaises(smoke.SmokeError): self.harness.cleanup_all(self.root / "cleanup.sqlite3", b"c" * 32)
        self.assertFalse(any(provider == "todoist" and method == "DELETE" for provider, method, _, _ in self.backend.effects))

    def test_task_comment_is_observed_and_blocks_further_step(self):
        self.harness.positive_step()
        self.backend.task_comments = [{"id": "foreigncomment1"}]
        with self.assertRaises(smoke.SmokeError): self.harness.positive_step()
        self.assertEqual(len(self.backend.effects), 1)

    def test_unrelated_scoped_completed_history_does_not_become_cleanup_authority_or_output(self):
        self.positives()
        self.backend.completed_children = [{"id": "unrelatedtask1", "parent_id": None, "project_id": PROJECT,
                                            "content": "DO_NOT_RETAIN_COMPLETED_CONTENT"}]
        self.harness.cleanup_all(self.root / "cleanup.sqlite3", b"c" * 32)
        self.assertEqual(len(self.backend.effects), 17)
        self.assertNotIn("DO_NOT_RETAIN_COMPLETED_CONTENT", json.dumps(self.journal.values))

    def test_completed_history_wrong_project_blocks_task_delete(self):
        self.positives()
        self.backend.completed_children = [{"id": "unrelatedtask1", "parent_id": None, "project_id": "foreignproject1"}]
        with self.assertRaises(smoke.SmokeError): self.harness.cleanup_all(self.root / "cleanup.sqlite3", b"c" * 32)
        self.assertFalse(any(provider == "todoist" and method == "DELETE" for provider, method, _, _ in self.backend.effects))

    def test_completed_history_terminal_pagination_is_required_and_consumed(self):
        self.positives()
        original = self.guard.backend
        pages = []

        def paged(provider, method, path, query=None, payload=None):
            if path == "/tasks/completed/by_completion_date":
                self.assertNotIn("parent_id", query)
                pages.append(query.get("cursor"))
                if "cursor" not in query:
                    return {"items": [{"id": "unrelatedtask1", "parent_id": None, "project_id": PROJECT}], "next_cursor": "next-page"}
                return {"items": [], "next_cursor": None}
            return original(provider, method, path, query, payload)

        self.guard.backend = paged
        self.harness.cleanup_all(self.root / "cleanup.sqlite3", b"c" * 32)
        self.assertEqual(len(pages), 8)  # Four fresh preparations, each consuming both pages.
        self.assertEqual(len(self.backend.effects), 17)

    def test_completed_history_missing_parent_is_unknown_and_blocks_delete(self):
        self.positives()
        self.backend.completed_children = [{"id": "unrelatedtask1", "project_id": PROJECT}]
        with self.assertRaises(smoke.SmokeError): self.harness.cleanup_all(self.root / "cleanup.sqlite3", b"c" * 32)
        self.assertFalse(any(provider == "todoist" and method == "DELETE" for provider, method, _, _ in self.backend.effects))

    def test_runtime_cohort_detects_extra_or_changed_source_without_network(self):
        package = self.root / "home_mcp_server"
        package.mkdir()
        target = package / "sample.py"
        target.write_text("pass\n")

        def git(command, **kwargs):
            if "ls-tree" in command: return b"home_mcp_server/sample.py\n"
            if "rev-parse" in command: return b"approved-blob\n"
            return b"approved-blob\n"

        with patch.object(smoke.subprocess, "check_output", side_effect=git):
            smoke._verify_runtime(self.root, "a" * 40)
            (package / "extra.py").write_text("pass\n")
            with self.assertRaises(smoke.SmokeError): smoke._verify_runtime(self.root, "a" * 40)
        (package / "extra.py").unlink()
        with patch.object(smoke.subprocess, "check_output", side_effect=lambda command, **kwargs: b"home_mcp_server/sample.py\n" if "ls-tree" in command else b"approved\n" if "rev-parse" in command else b"changed\n"):
            with self.assertRaises(smoke.SmokeError): smoke._verify_runtime(self.root, "a" * 40)


if __name__ == "__main__": unittest.main()

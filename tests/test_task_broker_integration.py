"""Real Core + Domain + SQLite security, with synthetic provider peers only."""
from __future__ import annotations

import copy
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from io import StringIO
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from home_mcp_server.integrations.tasks.domain import TaskDomainAdapter
from home_mcp_server.runtime import FamilySecurityDependencies, ServerRuntime, _family_bindings
from home_mcp_server.security import (
    Action, ConnectorDirectoryRegistry, ConnectorResourceDirectory, DescriptorRegistry,
    MembershipRole, OwnershipScope, PolicyEngine, PolicyRule, PolicySecurityKernel,
    PolicySnapshot, RuleEffect, SharingScope, StartupProfile,
)
from home_mcp_server.security.factories import SqliteAuditAdapter, SqliteProposalCoordinator
from home_mcp_server.security.proposals import canonical_task_digest
from home_mcp_server.server import serve
from home_mcp_server.task_broker import FamilyTaskBroker
from tests.integrations.tasks.test_domain import ALPHA, BETA, Directory
from tests.integrations.tasks import test_domain as domain_fixtures
from tests.security.test_durable_security import make_config, make_store
from tests.test_runtime_security import FakeVerifier


BOARD = "board12345678"
CARD = "card12345678"
LIST = "list12345678"


class TaskBrokerIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        fixture = domain_fixtures.PreflightTests()
        fixture.setUp()
        self.peer = fixture.client
        domain_fixtures.install_listing_fixture(self.peer,
            lambda: [{**self.peer.read_card_facts.return_value, "idChecklists": []}])
        self.peer.read_columns_facts.return_value = [{
            "id": LIST, "idBoard": BOARD, "name": "Home tasks", "closed": False,
        }]
        self.peer.read_list_facts.side_effect = lambda identifier: {
            "id": identifier, "idBoard": BOARD, "closed": False, "name": "Home tasks",
        }
        source = Directory()
        self.directory = ConnectorResourceDirectory(
            "trello", BOARD, source.person_by_member_id, source.person_by_label_id,
            {key: SharingScope(value) for key, value in source.visibility_by_label_id.items()},
            source.category_by_label_id,
        )
        with patch.dict(os.environ, {
            "HOME_MCP_TRELLO_API_KEY": "syntheticKey",
            "HOME_MCP_TRELLO_TOKEN": "syntheticToken",
            "HOME_MCP_TRELLO_BOARD_SHORT_LINK": BOARD,
            "HOME_MCP_TRELLO_ACCESS": "read-write",
        }, clear=True):
            self.bindings = _family_bindings()
        registry = DescriptorRegistry(binding.descriptor for binding in self.bindings.values())
        base = make_config()
        alpha = replace(base.members[0], principal_id=ALPHA, login="alpha@example.com")
        beta = replace(base.members[0], principal_id=BETA, membership_id=uuid4(),
                       login="beta@example.com", role=MembershipRole.ADULT_MEMBER,
                       tailscale_subject="synthetic-beta", tailscale_login="beta@tailnet.test")
        rules = []
        for descriptor in registry.list():
            if descriptor.resource_type not in {"trello.card", "trello.option"}:
                continue
            rules.append(PolicyRule(
                uuid4(), RuleEffect.ALLOW, descriptor.action, descriptor.operation, descriptor.resource_type,
                principal_id=ALPHA, collection_id=BOARD, ownership_scope=OwnershipScope.ANY,
            ))
            if descriptor.action is Action.VIEW:
                rules.append(PolicyRule(
                    uuid4(), RuleEffect.ALLOW, Action.VIEW, descriptor.operation, descriptor.resource_type,
                    principal_id=BETA, collection_id=BOARD,
                    ownership_scope=OwnershipScope.SHARED if descriptor.resource_type == "trello.card" else OwnershipScope.SELF,
                ))
                if descriptor.resource_type == "trello.card":
                    rules.append(PolicyRule(
                        uuid4(), RuleEffect.ALLOW, Action.VIEW, descriptor.operation, descriptor.resource_type,
                        principal_id=BETA, collection_id=BOARD, ownership_scope=OwnershipScope.SELF,
                    ))
        config = replace(base, members=(alpha, beta), descriptors=registry,
                         policy=PolicySnapshot.create(1, rules),
                         connector_directories=ConnectorDirectoryRegistry((self.directory,)))
        self.store = make_store(Path(self.temp.name) / "security.sqlite3", config)
        now = datetime.now(timezone.utc)
        self.alpha = self.store.context_for_login(alpha.login, now=now)
        self.beta = self.store.context_for_login(beta.login, now=now)
        kernel = PolicySecurityKernel(registry, PolicyEngine(config.policy),
                                      connector_directories=config.connector_directories)
        self.coordinator = SqliteProposalCoordinator(self.store, kernel)
        deps = FamilySecurityDependencies(FakeVerifier(self.alpha), kernel,
                                           SqliteAuditAdapter(self.store, registry), self.coordinator)
        runtime = ServerRuntime(StartupProfile.FAMILY, self.bindings, registry, deps)

        def adapter(context, preflight):
            return TaskDomainAdapter(todoist=None, trello=self.peer, directory=self.directory,
                                     canonical_digest=canonical_task_digest, context=context)

        self.broker = FamilyTaskBroker(runtime, {"trello": adapter})
        self.runtime = replace(runtime, task_broker=self.broker)

    def tearDown(self):
        self.temp.cleanup()

    def rpc(self, method, params, context=None):
        runtime = replace(self.runtime, security=replace(
            self.runtime.security, verifier=FakeVerifier(context or self.alpha)))
        output = StringIO()
        serve(StringIO(json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
            "params": {**params, "_meta": {"com.becatti.bcgmcp/request-context": "valid-context"}}}) + "\n"), output, runtime)
        return json.loads(output.getvalue())

    def confirmed(self, tool, intent):
        response = self.rpc("home/proposals/create", {"tool_name": tool, "arguments": intent})
        self.assertIn("result", response, response)
        preview = response["result"]
        proof = self.coordinator.confirm_prepared(self.alpha, preview["proposal_id"],
                                                 preview["binding_sha256"], now=datetime.now(timezone.utc))
        return preview, proof

    def dispatch(self, tool, intent, proof):
        runtime = self.runtime
        output = StringIO()
        serve(StringIO(json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": tool, "arguments": intent, "_meta": {
                "com.becatti.bcgmcp/request-context": "valid-context",
                "com.becatti.bcgmcp/proposal": proof.evidence,
            }}}) + "\n"), output, runtime)
        return json.loads(output.getvalue())["result"]

    def test_real_domain_edit_executes_one_effective_request_and_replay_denies(self):
        tool, intent = "trello_update_home_card", {"card_id": CARD, "name": "Confirmed title"}
        preview, proof = self.confirmed(tool, intent)
        self.assertEqual(preview["preview"]["schema_version"], 1)
        self.assertNotIn(str(ALPHA), json.dumps(preview))
        def mutate(method, path, *, payload):
            self.assertEqual((method, path), ("PUT", f"/cards/{CARD}"))
            self.assertEqual(payload, {"name": "Confirmed title"})
            self.peer.read_card_facts.return_value.update(payload)
            return {"id": CARD}
        self.peer._request.side_effect = mutate
        self.assertFalse(self.dispatch(tool, intent, proof)["isError"])
        self.assertTrue(self.dispatch(tool, intent, proof)["isError"])
        self.peer._request.assert_called_once()

    def _invalidate_at_boundary(self, kind, proposal_id):
        now = datetime.now(timezone.utc)
        with self.store._connect() as connection:
            if kind == "revoke":
                connection.execute("UPDATE sessions SET revoked_at=? WHERE id=?",
                                   (now.isoformat(), str(self.alpha.session_id)))
            elif kind == "session_expiry":
                connection.execute("UPDATE sessions SET absolute_expires_at=? WHERE id=?",
                                   ((now - timedelta(seconds=1)).isoformat(), str(self.alpha.session_id)))
            elif kind == "policy_change":
                connection.execute("UPDATE households SET policy_version=policy_version+1 WHERE id=?",
                                   (str(self.alpha.household_id),))
            elif kind == "proposal_expiry":
                deadline = connection.execute("SELECT expires_at FROM mutation_proposals WHERE id=?",
                                              (proposal_id,)).fetchone()[0]
                after_deadline = datetime.fromisoformat(deadline) + timedelta(seconds=1)
                self.broker.clock = lambda: after_deadline
            else:
                raise AssertionError("Unknown synthetic invalidation.")

    def _stored_state(self, proposal_id):
        with self.store._connect() as connection:
            return connection.execute("SELECT state FROM mutation_proposals WHERE id=?",
                                      (proposal_id,)).fetchone()[0]

    def _assert_final_get_denies(self, kind):
        tool, intent = "trello_update_home_card", {"card_id": CARD, "name": "Confirmed title"}
        preview, proof = self.confirmed(tool, intent)
        card = copy.deepcopy(self.peer.read_card_facts.return_value)
        self.peer.read_card_facts.reset_mock()

        def read(identifier):
            self.assertEqual(identifier, CARD)
            if self.peer.read_card_facts.call_count == 3:
                self._invalidate_at_boundary(kind, preview["proposal_id"])
            return copy.deepcopy(card)

        self.peer.read_card_facts.side_effect = read
        result = self.dispatch(tool, intent, proof)
        self.assertTrue(result["isError"], result)
        self.assertEqual(self.peer.read_card_facts.call_count, 3)
        self.peer._request.assert_not_called()
        self.assertEqual(self._stored_state(preview["proposal_id"]), "failed_before_effect")
        self.assertNotIn("unknown", json.dumps(result).casefold())

    def test_session_revoked_in_final_domain_get_prevents_write(self):
        self._assert_final_get_denies("revoke")

    def test_session_expired_in_final_domain_get_prevents_write(self):
        self._assert_final_get_denies("session_expiry")

    def test_policy_changed_in_final_domain_get_prevents_write(self):
        self._assert_final_get_denies("policy_change")

    def test_proposal_expired_in_final_domain_get_records_known_no_effect(self):
        self._assert_final_get_denies("proposal_expiry")

    def test_final_gate_audit_failure_prevents_write_and_records_known_no_effect(self):
        tool, intent = "trello_update_home_card", {"card_id": CARD, "name": "Confirmed title"}
        preview, proof = self.confirmed(tool, intent)
        service = self.coordinator._prepared()
        original_audit = service._audit

        def audit(connection, context, row, event, now):
            if event == "proposal.before_effect_allowed":
                raise OSError("Synthetic final audit unavailable")
            return original_audit(connection, context, row, event, now)

        with patch.object(self.coordinator, "_prepared", return_value=service), patch.object(service, "_audit", side_effect=audit):
            self.assertTrue(self.dispatch(tool, intent, proof)["isError"])
        self.peer._request.assert_not_called()
        self.assertEqual(self._stored_state(preview["proposal_id"]), "failed_before_effect")

    def test_revocation_after_provider_dispatch_preserves_truthful_success_and_no_retry(self):
        tool, intent = "trello_update_home_card", {"card_id": CARD, "name": "Confirmed title"}
        preview, proof = self.confirmed(tool, intent)

        def mutate(method, path, *, payload):
            self.peer.read_card_facts.return_value.update(payload)
            self._invalidate_at_boundary("revoke", preview["proposal_id"])
            return {"id": CARD}

        self.peer._request.side_effect = mutate
        self.assertFalse(self.dispatch(tool, intent, proof)["isError"])
        self.assertEqual(self._stored_state(preview["proposal_id"]), "succeeded")
        self.assertTrue(self.dispatch(tool, intent, proof)["isError"])
        self.peer._request.assert_called_once()

    def test_revocation_after_dispatch_with_lost_response_preserves_ambiguous_outcome(self):
        tool, intent = "trello_update_home_card", {"card_id": CARD, "name": "Confirmed title"}
        preview, proof = self.confirmed(tool, intent)

        def mutate(method, path, *, payload):
            self._invalidate_at_boundary("revoke", preview["proposal_id"])
            raise TimeoutError("Synthetic response lost after dispatch")

        self.peer._request.side_effect = mutate
        self.assertTrue(self.dispatch(tool, intent, proof)["isError"])
        self.assertEqual(self._stored_state(preview["proposal_id"]), "ambiguous_after_dispatch")
        self.assertTrue(self.dispatch(tool, intent, proof)["isError"])
        self.peer._request.assert_called_once()

    def _inventory(self, labels, count=101):
        template = copy.deepcopy(self.peer.read_card_facts.return_value)
        cards = {}
        for index in range(count):
            card = {**copy.deepcopy(template), "id": f"card{index:08d}",
                    "name": f"Current task {index}", "idLabels": list(labels), "idChecklists": []}
            cards[card["id"]] = card
        domain_fixtures.install_listing_fixture(self.peer, lambda: list(cards.values()))
        self.peer.read_card_facts.side_effect = lambda identifier: copy.deepcopy(cards[identifier])
        return cards

    def _continuation(self, cursor, *, as_tool=False, label=None):
        params = {"cursor": cursor}
        if label is not None:
            params["label"] = label
        if as_tool:
            result = self.rpc("tools/call", {"name": "trello_list_home_cards", "arguments": params}, self.beta)
            self.assertFalse(result["result"]["isError"], result)
            structured = result["result"]["structuredContent"]
            self.assertEqual(json.loads(result["result"]["content"][0]["text"]), structured)
            return {"items": structured["cards"], "next_cursor": structured["next_cursor"]}, result
        result = self.rpc("home/tasks/list", {"connector": "trello", **params}, self.beta)
        self.assertIn("result", result, result)
        return result["result"], result

    def _assert_cursor_drift_hidden(self, initial_labels, change, *, label=None):
        cards = self._inventory(initial_labels)
        last = cards["card00000100"]
        for as_tool in (False, True):
            with self.subTest(as_tool=as_tool):
                last["idLabels"] = list(initial_labels)
                last["name"] = "OLD_PRIVATE_CURSOR_TEXT"
                last["idBoard"] = BOARD
                params = {"connector": "trello"}
                if label is not None:
                    params["label"] = label
                first = self.rpc("home/tasks/list", params, self.beta)["result"]
                self.assertEqual(len(first["items"]), 100)
                self.assertIsNotNone(first["next_cursor"])
                cached = self.broker._pages[first["next_cursor"]]
                self.assertEqual(cached[3], (last["id"],))
                self.assertNotIn("OLD_PRIVATE_CURSOR_TEXT", repr(cached))
                before = self.peer.read_listing_facts.call_count
                change(last)
                last["name"] = "NEW_PRIVATE_CURSOR_TEXT"
                second, wire = self._continuation(first["next_cursor"], as_tool=as_tool, label=label)
                self.assertGreater(self.peer.read_listing_facts.call_count, before)
                self.assertEqual(second["items"], [])
                self.assertIsNone(second["next_cursor"])
                self.assertNotIn("PRIVATE_CURSOR_TEXT", json.dumps(wire))

    def test_cursor_hides_shared_card_changed_to_foreign_private_in_structured_and_text(self):
        self._assert_cursor_drift_hidden(["sharedlabel01", "personlabel01"],
            lambda card: card.update(idLabels=["privatelabel1", "personlabel01"]))

    def test_cursor_hides_private_own_card_reassigned_to_another_owner(self):
        self._assert_cursor_drift_hidden(["privatelabel1", "personlabel02"],
            lambda card: card.update(idLabels=["privatelabel1", "personlabel01"]))

    def test_cursor_hides_newly_unknown_classification_in_structured_and_text(self):
        self._assert_cursor_drift_hidden(["sharedlabel01", "personlabel01"],
            lambda card: card.update(idLabels=["sharedlabel01", "unknownlabel"]))

    def test_cursor_hides_newly_malformed_classification_in_structured_and_text(self):
        self._assert_cursor_drift_hidden(["sharedlabel01", "personlabel01"],
            lambda card: card.update(idLabels="sharedlabel01"))

    def test_cursor_drops_deleted_card_without_old_projection(self):
        cards = self._inventory(["sharedlabel01", "personlabel01"])
        first = self.rpc("home/tasks/list", {"connector": "trello"}, self.beta)["result"]
        del cards["card00000100"]
        second, _ = self._continuation(first["next_cursor"], as_tool=True)
        self.assertEqual(second, {"items": [], "next_cursor": None})

    def test_cursor_foreign_collection_integrity_error_fails_closed_without_cached_text(self):
        cards = self._inventory(["sharedlabel01", "personlabel01"])
        for as_tool in (False, True):
            with self.subTest(as_tool=as_tool):
                last = cards["card00000100"]
                last.update(idBoard=BOARD, name="OLD_FOREIGN_CURSOR_TEXT")
                first = self.rpc("home/tasks/list", {"connector": "trello"}, self.beta)["result"]
                last.update(idBoard="foreignboard1", name="NEW_FOREIGN_CURSOR_TEXT")
                if as_tool:
                    result = self.rpc("tools/call", {"name": "trello_list_home_cards",
                        "arguments": {"cursor": first["next_cursor"]}}, self.beta)
                    self.assertTrue(result["result"]["isError"], result)
                else:
                    result = self.rpc("home/tasks/list", {"connector": "trello",
                        "cursor": first["next_cursor"]}, self.beta)
                    self.assertIn("error", result)
                self.assertNotIn("FOREIGN_CURSOR_TEXT", json.dumps(result))

    def test_cursor_preserves_category_narrowing_on_current_facts(self):
        self._assert_cursor_drift_hidden(["sharedlabel01", "personlabel01", "category0001"],
            lambda card: card.update(idLabels=["sharedlabel01", "personlabel01"]), label="category0001")

    def test_cursor_returns_current_shared_assignment_title_and_revision(self):
        cards = self._inventory(["sharedlabel01", "personlabel01"])
        first = self.rpc("home/tasks/list", {"connector": "trello"}, self.beta)["result"]
        last = cards["card00000100"]
        binding = self.bindings["trello_list_home_cards"]
        adapter = self.broker._adapter(self.beta, binding, {}, datetime.now(timezone.utc))
        old_revision = adapter.get_target(binding.descriptor.tool_name, last["id"]).revision_digest
        last.update(name="Fresh shared task", idLabels=["sharedlabel01", "personlabel02"])
        second, _ = self._continuation(first["next_cursor"], as_tool=True)
        self.assertEqual(len(second["items"]), 1)
        item = second["items"][0]
        self.assertEqual(item["title"], "Fresh shared task")
        self.assertNotEqual(item["revision"], old_revision)
        self.assertTrue(item["owned_by_me"])
        self.assertEqual(item["assignees"], [{"id": "personlabel02", "label": "PersonBeta"}])
        self.assertIsNone(second["next_cursor"])

    def test_cursor_denies_other_context_before_provider_and_can_still_be_used_by_owner(self):
        self._inventory(["sharedlabel01", "personlabel01"])
        first = self.rpc("home/tasks/list", {"connector": "trello"}, self.beta)["result"]
        before = self.peer.read_listing_facts.call_count
        forged = self.rpc("home/tasks/list", {"connector": "trello", "cursor": first["next_cursor"]})
        self.assertIn("error", forged)
        self.assertEqual(self.peer.read_listing_facts.call_count, before)
        second, _ = self._continuation(first["next_cursor"])
        self.assertEqual(len(second["items"]), 1)

    def test_known_changed_real_domain_facts_never_reach_write(self):
        tool, intent = "trello_update_home_card", {"card_id": CARD, "name": "Confirmed title"}
        preview, proof = self.confirmed(tool, intent)
        self.peer.read_card_facts.return_value["desc"] = "Changed after confirmation"
        self.assertTrue(self.dispatch(tool, intent, proof)["isError"])
        self.peer._request.assert_not_called()
        self.assertEqual(self.coordinator.get_status(self.alpha, preview["proposal_id"],
                                                     now=datetime.now(timezone.utc)).state, "rejected")

    def test_shared_unassigned_create_binds_planned_target_and_validated_receipt(self):
        tool = "trello_create_home_card"
        intent = {"list_id": LIST, "name": "Shared unassigned task", "sharing": "household",
                  "assignee_option_id": None}
        preview, proof = self.confirmed(tool, intent)
        def mutate(method, path, *, payload):
            self.assertEqual((method, path), ("POST", "/cards"))
            self.assertEqual(payload["idLabels"], ["sharedlabel01"])
            self.peer.read_card_facts.return_value = {
                "id": "newcard12345", "idBoard": BOARD, "idList": LIST, "closed": False,
                "name": payload["name"], "desc": payload["desc"], "due": None,
                "idLabels": payload["idLabels"], "idMembers": [], "dueComplete": False,
            }
            return {"id": "newcard12345"}
        self.peer._request.side_effect = mutate
        self.assertFalse(self.dispatch(tool, intent, proof)["isError"])
        status = self.rpc("home/proposals/status", {"proposal_id": preview["proposal_id"]})["result"]
        self.assertEqual(status["created_resources"], [{
            "resource_id": "newcard12345", "resource_type": "trello.card", "parent_resource_id": None,
        }])
        shared = self.rpc("home/tasks/list", {"connector": "trello"}, self.beta)["result"]["items"]
        self.assertEqual([item["id"] for item in shared], ["newcard12345"])
        self.assertFalse(shared[0]["owned_by_me"])
        self.assertEqual(shared[0]["visibility"], "household")

    def test_unknown_card_is_hidden_even_with_manager_any_rule(self):
        self.peer.read_card_facts.return_value["idLabels"].append("unknownlabel")
        response = self.rpc("home/tasks/list", {"connector": "trello"})
        self.assertEqual(response["result"]["items"], [])

    def test_authorized_options_and_checklists_have_no_raw_provider_fields(self):
        self.peer.read_card_checklists_facts.return_value = [{
            "id": "checklist123", "idCard": CARD, "idBoard": BOARD, "name": "Daily checklist",
            "checkItems": [{"id": "checkitem123", "idChecklist": "checklist123", "idMember": None,
                            "name": "Do the task", "state": "incomplete", "privateExtra": "DO_NOT_PROJECT"}],
        }]
        domain_fixtures.install_listing_fixture(self.peer,
            lambda: [{**self.peer.read_card_facts.return_value, "idChecklists": ["checklist123"]}])
        result = self.rpc("home/tasks/list", {"connector": "trello"})["result"]
        item = result["items"][0]
        self.assertEqual(item["checklists"][0]["items"][0], {
            "id": "checkitem123", "title": "Do the task", "complete": False,
        })
        self.assertEqual(item["column"], {"id": LIST, "label": "Home tasks"})
        self.assertEqual(item["assignees"], [{"id": "personlabel01", "label": "PersonAlpha"}])
        self.assertNotIn("DO_NOT_PROJECT", json.dumps(result))
        self.assertNotIn("idLabels", json.dumps(result))
        options = self.rpc("home/tasks/options", {
            "tool_name": "trello_update_home_card", "target_id": CARD,
        })["result"]
        self.assertEqual(len(options["assignees"]), 2)
        self.assertIn("trello_update_home_card", [operation["tool_name"] for operation in options["operations"]])
        operations = {operation["tool_name"]: operation for operation in options["operations"]}
        self.assertEqual(operations["trello_update_home_card"]["label"], "Edit")
        self.assertEqual(operations["trello_complete_home_card"]["label"], "Complete")
        self.assertFalse(operations["trello_update_home_card"]["input_schema"]["additionalProperties"])
        self.assertNotIn(str(ALPHA), json.dumps(options))

    def test_hidden_options_cannot_be_called_as_model_tool(self):
        self.peer.reset_mock()
        response = self.rpc("tools/call", {"name": "home_trello_task_options", "arguments": {}})
        self.assertTrue(response["result"]["isError"])
        self.assertEqual(self.peer.mock_calls, [])

    def test_non_manager_denied_before_mutation_target_get(self):
        self.peer.reset_mock()
        response = self.rpc("home/proposals/create", {
            "tool_name": "trello_update_home_card", "arguments": {"card_id": CARD, "name": "Changed"},
        }, self.beta)
        self.assertIn("error", response)
        self.assertEqual(self.peer.mock_calls, [])

    def test_ordinary_edit_cannot_reassign_reclassify_or_forge_identity(self):
        for extra in ({"assignee_option_id": "personlabel02"}, {"sharing": "private"},
                      {"assignee_principal_id": str(BETA)}, {"effective_payload": {}}):
            self.peer.reset_mock()
            response = self.rpc("home/proposals/create", {
                "tool_name": "trello_update_home_card", "arguments": {"card_id": CARD, **extra},
            })
            self.assertEqual(response["error"]["code"], -32602)
            self.assertEqual(self.peer.mock_calls, [])

    def test_actual_domain_ambiguous_result_is_recorded_and_not_retried(self):
        tool, intent = "trello_update_home_card", {"card_id": CARD, "name": "Confirmed title"}
        preview, proof = self.confirmed(tool, intent)
        self.peer._request.side_effect = TimeoutError("synthetic response lost")
        self.assertTrue(self.dispatch(tool, intent, proof)["isError"])
        self.assertTrue(self.dispatch(tool, intent, proof)["isError"])
        self.peer._request.assert_called_once()
        status = self.rpc("home/proposals/status", {"proposal_id": preview["proposal_id"]})["result"]
        self.assertEqual(status["state"], "ambiguous_after_dispatch")
        self.assertFalse(status["retry_allowed"])

    def test_wrong_create_readback_is_ambiguous_without_fake_receipt(self):
        tool, intent = "trello_create_home_card", {"list_id": LIST, "name": "Confirmed title"}
        preview, proof = self.confirmed(tool, intent)
        self.peer._request.return_value = {"id": "newcard12345"}
        self.assertTrue(self.dispatch(tool, intent, proof)["isError"])
        self.peer._request.assert_called_once()
        status = self.rpc("home/proposals/status", {"proposal_id": preview["proposal_id"]})["result"]
        self.assertEqual(status["state"], "ambiguous_after_dispatch")
        self.assertEqual(status["created_resources"], [])

    def test_child_create_authorizes_parent_card_and_records_verified_child_receipt(self):
        tool, intent = "trello_create_home_checklist", {"card_id": CARD, "name": "Daily checklist"}
        preview, proof = self.confirmed(tool, intent)
        self.peer._request.return_value = {"id": "newchecklist1"}
        self.peer.read_checklist_facts.return_value = {
            "id": "newchecklist1", "idCard": CARD, "idBoard": BOARD, "name": "Daily checklist",
        }
        self.assertFalse(self.dispatch(tool, intent, proof)["isError"])
        self.peer._request.assert_called_once_with("POST", f"/cards/{CARD}/checklists",
                                                   payload={"name": "Daily checklist", "pos": "bottom"})
        status = self.rpc("home/proposals/status", {"proposal_id": preview["proposal_id"]})["result"]
        self.assertEqual(status["created_resources"], [{
            "resource_id": "newchecklist1", "resource_type": "trello.checklist", "parent_resource_id": CARD,
        }])


if __name__ == "__main__":
    unittest.main()

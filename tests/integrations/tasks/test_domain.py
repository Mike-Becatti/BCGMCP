from dataclasses import dataclass, field
import hashlib
import json
from types import MappingProxyType
import unittest
from unittest.mock import Mock
from uuid import UUID

from home_mcp_server.integrations.tasks.domain import (
    TaskDomainAdapter, TaskDomainError, classify_trello_card, get_intent_schema,
)
from home_mcp_server.trello import TrelloListingFacts, TrelloListingMetadata
from tests.security.helpers import make_context


ALPHA = UUID("00000000-0000-4000-8000-000000000001")
BETA = UUID("00000000-0000-4000-8000-000000000002")


def fixture_digest(value):
    # An injected synthetic digest; production uses Identity's canonical function.
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def install_listing_fixture(peer, full_card_inventory):
    """TEST ONLY. Callback returns full raw cards, including explicit idChecklists.

    No ownership inference: current metadata is supplied by existing mock peers.
    Mutation read_card_facts and all write/final-gate peers remain independent.
    """
    def listing(*, expected_board_id):
        return TrelloListingFacts("SyntheticBoard", peer.read_board_facts(), tuple(full_card_inventory()))

    def metadata(listing):
        inventory = peer.read_directory_facts()
        return TrelloListingMetadata(inventory["board_id"],
            tuple(peer.read_label_facts(identifier) for identifier in inventory["label_ids"]),
            tuple(inventory["member_ids"]), tuple(peer.read_columns_facts()))

    peer.read_listing_facts.side_effect = listing
    peer.read_listing_metadata_facts.side_effect = metadata


@dataclass(frozen=True)
class Directory:
    connector_audience: str = "trello"
    collection_id: str = "board12345678"
    person_by_label_id: object = field(default_factory=lambda: MappingProxyType({
        "personlabel01": ALPHA, "personlabel02": BETA, "unboundlabel1": None,
    }))
    person_by_member_id: object = field(default_factory=lambda: MappingProxyType({
        "member123456": ALPHA, "member234567": BETA,
    }))
    visibility_by_label_id: object = field(default_factory=lambda: MappingProxyType({
        "privatelabel1": "private", "sharedlabel01": "household",
    }))
    category_by_label_id: object = field(default_factory=lambda: MappingProxyType({"category0001": "chores"}))


def classify(card):
    directory = Directory()
    return classify_trello_card(
        card,
        person_by_label_id=directory.person_by_label_id,
        person_by_member_id=directory.person_by_member_id,
        visibility_by_label_id=directory.visibility_by_label_id,
        category_by_label_id=directory.category_by_label_id,
    )


class ClassificationTests(unittest.TestCase):
    def test_shared_visibility_and_assignment_are_independent(self):
        facts = classify({"idLabels": ["sharedlabel01", "personlabel01"], "idMembers": []})
        self.assertEqual(facts.sharing, "household")
        self.assertEqual(facts.owner_principal_id, ALPHA)

    def test_unassigned_shared_has_no_owner(self):
        facts = classify({"idLabels": ["sharedlabel01"], "idMembers": []})
        self.assertEqual(facts.sharing, "household")
        self.assertIsNone(facts.owner_principal_id)

    def test_private_label_and_matching_optional_member_are_valid(self):
        facts = classify({"idLabels": ["privatelabel1", "personlabel01", "category0001"],
                          "idMembers": ["member123456"]})
        self.assertEqual(facts.owner_principal_id, ALPHA)

    def test_unknown_missing_multiple_and_conflicting_facts_deny(self):
        cases = [
            {}, {"idLabels": [], "idMembers": []},
            {"idLabels": ["personlabel01"], "idMembers": []},
            {"idLabels": ["privatelabel1"], "idMembers": []},
            {"idLabels": ["sharedlabel01", "privatelabel1"], "idMembers": []},
            {"idLabels": ["sharedlabel01", "unknownlabel"], "idMembers": []},
            {"idLabels": ["sharedlabel01", "unboundlabel1"], "idMembers": []},
            {"idLabels": ["sharedlabel01", "personlabel01", "personlabel02"], "idMembers": []},
            {"idLabels": ["sharedlabel01", "personlabel01"], "idMembers": ["member234567"]},
            {"idLabels": ["sharedlabel01"], "idMembers": ["unknownmember"]},
            {"idLabels": ["sharedlabel01"], "idMembers": ["member123456", "member234567"]},
            {"idLabels": ["sharedlabel01", "sharedlabel01"], "idMembers": []},
            {"idLabels": "sharedlabel01", "idMembers": []},
        ]
        for card in cases:
            with self.subTest(card=card):
                self.assertIsNone(classify(card))


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.client.read_board_facts.return_value = {"id": "board12345678", "closed": False}
        self.client.read_directory_facts.return_value = {
            "board_id": "board12345678", "label_ids": ["personlabel01", "personlabel02", "unboundlabel1",
                "privatelabel1", "sharedlabel01", "category0001"],
            "member_ids": ["member123456", "member234567"],
        }
        self.client.read_list_facts.return_value = {"id": "list12345678", "idBoard": "board12345678", "closed": False}
        self.client.read_card_facts.return_value = {
            "id": "card12345678", "idBoard": "board12345678", "idList": "list12345678",
            "idLabels": ["sharedlabel01", "personlabel01"], "idMembers": [],
            "name": "Synthetic task", "desc": "", "due": None, "dueComplete": False,
            "closed": False,
        }
        self.client.read_card_checklists_facts.return_value = []
        self.client.read_label_facts.side_effect = lambda identifier: {
            "id": identifier, "idBoard": "board12345678", "name": "PersonAlpha" if identifier == "personlabel01" else "PersonBeta"}
        self.client.read_columns_facts.return_value = [self.client.read_list_facts.return_value]
        install_listing_fixture(self.client,
            lambda: [{**self.client.read_card_facts.return_value, "idChecklists": []}])
        self.adapter = TaskDomainAdapter(
            todoist=None, trello=self.client, directory=Directory(), canonical_digest=fixture_digest,
            context=make_context(principal_id=ALPHA),
        )

    def test_constructor_has_no_network(self):
        self.client.assert_not_called()
        self.assertEqual(self.client.mock_calls, [])

    def test_resolve_binds_actual_card_list_and_ownership(self):
        facts = self.adapter.resolve_target("trello_move_home_card", {
            "card_id": "card12345678", "list_id": "list12345678",
        })
        self.assertEqual(facts.primary.owner_principal_id, ALPHA)
        self.assertEqual(facts.primary.resource_id, "card12345678")
        self.assertEqual(facts.primary.collection_id, "board12345678")
        self.assertEqual(facts.source_list_id, "list12345678")
        self.assertEqual(facts.destination_list_id, "list12345678")
        with self.assertRaises(TypeError):
            facts.state["facts"]["card"]["name"] = "altered"

    def test_cross_board_or_wrong_identity_denies(self):
        for field, value in (("idBoard", "otherboard01"), ("id", "othercard001")):
            with self.subTest(field=field):
                original = self.client.read_card_facts.return_value
                self.client.read_card_facts.return_value = {**original, field: value}
                with self.assertRaises(TaskDomainError):
                    self.adapter.resolve_target("trello_move_home_card", {
                        "card_id": "card12345678", "list_id": "list12345678",
                    })
                self.client.read_card_facts.return_value = original

    def test_checklist_parent_and_item_assignment_divergence_deny(self):
        self.client.read_checklist_facts.return_value = {
            "id": "checklist123", "idCard": "othercard001", "idBoard": "board12345678",
        }
        args = {"card_id": "card12345678", "checklist_id": "checklist123",
                "check_item_id": "checkitem123", "checked": True}
        with self.assertRaises(TaskDomainError):
            self.adapter.resolve_target("trello_set_home_check_item", args)
        self.client.read_checklist_facts.return_value["idCard"] = "card12345678"
        self.client.read_check_item_facts.return_value = {
            "id": "checkitem123", "idChecklist": "checklist123", "idMember": "member234567",
        }
        with self.assertRaises(TaskDomainError):
            self.adapter.resolve_target("trello_set_home_check_item", args)

    def test_forged_owner_and_path_arguments_deny_before_network(self):
        for args in ({"card_id": "../secret"}, {"card_id": "card12345678", "owner": str(ALPHA)}):
            self.client.reset_mock()
            with self.assertRaises(TaskDomainError):
                self.adapter.resolve_target("trello_update_home_card", args)
            self.assertEqual(self.client.mock_calls, [])

    def test_revision_changes_with_assignment_list_or_confirmed_content(self):
        args = {"card_id": "card12345678", "list_id": "list12345678"}
        first = self.adapter.resolve_target("trello_move_home_card", args)
        self.client.read_card_facts.return_value["name"] = "Changed upstream"
        second = self.adapter.resolve_target("trello_move_home_card", args)
        self.assertNotEqual(first.revision_digest, second.revision_digest)

    def test_prepare_is_pure_and_changed_target_fails_before_any_write(self):
        args = {"card_id": "card12345678", "name": "Confirmed title"}
        facts = self.adapter.resolve_target("trello_update_home_card", args)
        self.client.reset_mock()
        prepared = self.adapter.prepare_mutation("trello_update_home_card", args, facts)
        self.assertEqual(self.client.mock_calls, [])
        self.client.read_card_facts.return_value["desc"] = "Changed after confirmation"
        result = self.adapter.execute_once(prepared, before_effect=lambda fresh: None)
        self.assertEqual(result.state, "failed_before_effect")
        self.client._request.assert_not_called()

    def test_update_dispatches_once_and_checks_readback(self):
        args = {"card_id": "card12345678", "name": "Confirmed title"}
        prepared = self.adapter.prepare_mutation("trello_update_home_card", args,
            self.adapter.resolve_target("trello_update_home_card", args))

        def mutate(method, path, *, payload):
            self.assertEqual((method, path), ("PUT", "/cards/card12345678"))
            self.client.read_card_facts.return_value.update(payload)
            return {"id": "card12345678"}

        self.client._request.side_effect = mutate
        result = self.adapter.execute_once(prepared, before_effect=lambda fresh: None)
        self.assertEqual(result.state, "succeeded")
        self.client._request.assert_called_once()

    def test_timeout_after_dispatch_is_ambiguous_and_never_retried(self):
        args = {"card_id": "card12345678", "name": "Confirmed title"}
        prepared = self.adapter.prepare_mutation("trello_update_home_card", args,
            self.adapter.resolve_target("trello_update_home_card", args))
        self.client._request.side_effect = TimeoutError("synthetic secret provider error")
        result = self.adapter.execute_once(prepared, before_effect=lambda fresh: None)
        self.assertEqual(result.state, "ambiguous_after_dispatch")
        self.assertEqual(result.created_receipts, ())
        self.assertNotIn("secret", str(result.safe_result))
        self.client._request.assert_called_once()

    def test_wrong_response_identity_is_ambiguous(self):
        args = {"card_id": "card12345678", "due": None}
        prepared = self.adapter.prepare_mutation("trello_update_home_card", args,
            self.adapter.resolve_target("trello_update_home_card", args))
        self.client._request.return_value = {"id": "wrongcard001"}
        self.assertEqual(self.adapter.execute_once(prepared, before_effect=lambda fresh: None).state, "ambiguous_after_dispatch")
        self.client._request.assert_called_once()

    def test_view_entry_point_and_projection_omit_collection_and_nested_data(self):
        self.client.read_card_facts.return_value["private_extra"] = "do-not-project"
        facts = self.adapter.get_target("trello_list_home_cards", "card12345678")
        display = self.adapter.project_authorized(facts)
        self.assertEqual(display["title"], "Synthetic task")
        for field in ("private_extra", "idBoard", "idLabels", "idMembers", "collection_id"):
            self.assertNotIn(field, display)
        with self.assertRaises(TaskDomainError):
            self.adapter.get_target("trello_update_home_card", "card12345678")

    def test_create_uses_trusted_actor_and_yields_exact_verified_receipt(self):
        self.adapter.context = make_context(principal_id=ALPHA)
        args = {"list_id": "list12345678", "name": "[Home MCP Test] synthetic"}
        facts = self.adapter.resolve_target("trello_create_home_card", args)
        self.assertIsNone(facts.primary.resource_id)
        self.assertEqual(facts.primary.owner_principal_id, ALPHA)
        prepared = self.adapter.prepare_mutation("trello_create_home_card", args, facts)
        self.assertEqual(set(prepared.effective_payload["body"]["idLabels"]), {"personlabel01", "privatelabel1"})

        def mutate(method, path, *, payload):
            self.client.read_card_facts.return_value.update(payload)
            self.client.read_card_facts.return_value.update(id="newcard12345", idBoard="board12345678")
            return {"id": "newcard12345", "idBoard": "board12345678"}

        self.client._request.side_effect = mutate
        result = self.adapter.execute_once(prepared, before_effect=lambda fresh: None)
        self.assertEqual(result.state, "succeeded")
        self.assertEqual(result.created_resource_ids, ("newcard12345",))
        receipt = result.created_receipts[0]
        self.assertEqual(receipt.resource_id, "newcard12345")
        self.assertEqual(receipt.collection_id, "board12345678")
        self.assertEqual(receipt.owner_principal_id, ALPHA)
        self.client._request.assert_called_once()

    def test_manager_assignment_binds_old_and_new_owner_without_policy_matching(self):
        self.adapter.context = make_context(principal_id=ALPHA)
        args = {"card_id": "card12345678", "assignee_option_id": "personlabel02"}
        facts = self.adapter.resolve_target("trello_assign_home_card", args)
        self.assertEqual([item.owner_principal_id for item in facts.affected], [ALPHA, BETA])
        prepared = self.adapter.prepare_mutation("trello_assign_home_card", args, facts)
        self.assertEqual(set(prepared.effective_payload["body"]["idLabels"]), {"personlabel02", "sharedlabel01"})
        self.assertEqual(prepared.operation, "trello.card.assign")

    def test_unknown_directory_label_missing_from_inventory_denies(self):
        self.client.read_directory_facts.return_value["label_ids"] = ["sharedlabel01"]
        with self.assertRaises(TaskDomainError):
            self.adapter.get_target("trello_list_home_cards", "card12345678")

    def test_original_intent_assignment_is_stable_option_not_principal_uuid(self):
        schema = get_intent_schema("trello_assign_home_card")
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(set(schema["properties"]), {"card_id", "assignee_option_id"})
        self.client.reset_mock()
        with self.assertRaises(TaskDomainError):
            self.adapter.resolve_target("trello_assign_home_card", {
                "card_id": "card12345678", "assignee_principal_id": str(BETA)})
        self.assertEqual(self.client.mock_calls, [])

    def test_human_preview_has_no_provider_payload_ids_or_principal_ids(self):
        self.adapter.context = make_context(principal_id=ALPHA)
        args = {"card_id": "card12345678", "assignee_option_id": "personlabel02"}
        prepared = self.adapter.prepare_mutation("trello_assign_home_card", args,
            self.adapter.resolve_target("trello_assign_home_card", args))
        preview = json.dumps(dict(prepared.confirmation_summary), default=lambda value: dict(value))
        self.assertIn("PersonBeta", preview)
        for forbidden in (str(ALPHA), str(BETA), "board12345678", "card12345678", "personlabel02", "idMembers", "idLabels", "path", "payload"):
            self.assertNotIn(forbidden, preview)

    def test_shared_unassigned_is_valid_but_private_unassigned_is_denied(self):
        self.adapter.context = make_context(principal_id=ALPHA)
        args = {"list_id": "list12345678", "name": "Synthetic task", "sharing": "household", "assignee_option_id": None}
        facts = self.adapter.resolve_target("trello_create_home_card", args)
        self.assertIsNone(facts.primary.owner_principal_id)
        self.assertEqual(facts.primary.sharing, "household")
        args["sharing"] = "private"
        with self.assertRaises(TaskDomainError):
            self.adapter.resolve_target("trello_create_home_card", args)

    def test_checklist_projection_validates_every_parent_and_advanced_assignee(self):
        checklist = {"id": "checklist123", "idCard": "card12345678", "idBoard": "board12345678",
                     "name": "Synthetic checklist", "checkItems": [{"id": "checkitem123", "idChecklist": "checklist123",
                     "name": "Synthetic item", "state": "incomplete", "idMember": None}]}
        self.client.read_card_checklists_facts.return_value = [checklist]
        facts = self.adapter.get_target("trello_list_home_cards", "card12345678")
        projected_item = self.adapter.project_authorized(facts)["checklists"][0]["items"][0]
        self.assertEqual(dict(projected_item), {"id": "checkitem123", "title": "Synthetic item", "complete": False})
        with self.assertRaises(TypeError):
            projected_item["complete"] = True
        checklist["checkItems"][0]["idMember"] = "member234567"
        with self.assertRaisesRegex(TaskDomainError, "assignment_divergence"):
            self.adapter.get_target("trello_list_home_cards", "card12345678")
        checklist["checkItems"][0]["idMember"] = None
        checklist["checkItems"][0]["idChecklist"] = "othercheck01"
        with self.assertRaisesRegex(TaskDomainError, "parent_mismatch"):
            self.adapter.get_target("trello_list_home_cards", "card12345678")

    def test_check_item_toggle_binds_full_chain_and_writes_once(self):
        item = {"id": "checkitem123", "idChecklist": "checklist123", "name": "Synthetic item", "state": "incomplete", "idMember": None}
        checklist = {"id": "checklist123", "idCard": "card12345678", "idBoard": "board12345678", "name": "Synthetic checklist", "checkItems": [item]}
        self.client.read_card_checklists_facts.return_value = [checklist]
        self.client.read_checklist_facts.return_value = checklist
        self.client.read_check_item_facts.side_effect = lambda *args: dict(item)
        args = {"card_id": "card12345678", "checklist_id": "checklist123", "check_item_id": "checkitem123"}
        prepared = self.adapter.prepare_mutation("trello_complete_home_check_item", args,
            self.adapter.resolve_target("trello_complete_home_check_item", args))
        self.assertEqual(prepared.targets.primary.resource_id, "card12345678")
        def mutate(method, path, *, payload):
            item.update(payload)
            return dict(item)
        self.client._request.side_effect = mutate
        self.assertEqual(self.adapter.execute_once(prepared, before_effect=lambda fresh: None).state, "succeeded")
        self.client._request.assert_called_once()

    def test_list_candidates_have_private_cursor_and_unknown_cards_hidden(self):
        actual = self.client.read_card_facts.return_value
        install_listing_fixture(self.client, lambda: [
            {**actual, "idChecklists": []},
            {**actual, "id": "unknowncard1", "idLabels": [], "idChecklists": []}])
        page = self.adapter.list_targets()
        self.assertEqual(len(page.candidates), 1)
        self.assertIsNone(page.next_cursor)
        self.client.reset_mock()
        with self.assertRaises(TaskDomainError):
            self.adapter.list_targets(label="untrustedcategory")
        self.assertEqual(self.client.mock_calls, [])

    def test_options_return_typed_candidates_without_raw_member_records(self):
        self.client.read_columns_facts.return_value = [{"id": "list12345678", "idBoard": "board12345678", "closed": False, "name": "Synthetic column"}]
        options = self.adapter.get_option_facts("trello_create_home_card")
        self.assertEqual({option.kind for option in options}, {"assignee", "column"})
        self.assertTrue(all(set(option.display) == {"title"} for option in options))

    def test_unknown_assignment_option_cannot_become_owner(self):
        self.adapter.context = make_context(principal_id=ALPHA)
        with self.assertRaises(TaskDomainError):
            self.adapter.resolve_target("trello_assign_home_card", {
                "card_id": "card12345678", "assignee_option_id": "unknownlabel"})
        self.client._request.assert_not_called()

    def test_every_existing_card_operation_identifies_distinct_permitted_target(self):
        intents = {
            "trello_complete_home_card": {}, "trello_reopen_home_card": {},
            "trello_update_home_card": {"name": "Same requested edit"},
            "trello_move_home_card": {"list_id": "list12345678"},
            "trello_assign_home_card": {"assignee_option_id": "personlabel02"},
            "trello_reclassify_home_card": {"sharing": "private"},
        }
        for tool, extra in intents.items():
            with self.subTest(tool=tool):
                previews = []
                for identifier, name in (("card12345678", "First permitted task"), ("card23456789", "Second permitted task")):
                    self.client.read_card_facts.return_value.update(id=identifier, name=name)
                    args = {"card_id": identifier, **extra}
                    prepared = self.adapter.prepare_mutation(tool, args, self.adapter.resolve_target(tool, args))
                    previews.append(prepared.confirmation_summary)
                    self.assertEqual(previews[-1]["changes"]["Task"], name)
                self.assertNotEqual(previews[0], previews[1])

    def test_same_card_item_previews_show_trusted_checklist_and_item_titles(self):
        items = [
            {"id": "checkitem123", "idChecklist": "checklist123", "name": "First permitted item", "state": "incomplete", "idMember": None},
            {"id": "checkitem234", "idChecklist": "checklist123", "name": "Second permitted item", "state": "incomplete", "idMember": None},
        ]
        checklist = {"id": "checklist123", "idCard": "card12345678", "idBoard": "board12345678", "name": "Trusted checklist", "checkItems": items}
        self.client.read_card_checklists_facts.return_value = [checklist]
        self.client.read_checklist_facts.return_value = checklist
        self.client.read_check_item_facts.side_effect = lambda card, identifier: dict(next(item for item in items if item["id"] == identifier))
        previews = []
        for item in items:
            args = {"card_id": "card12345678", "checklist_id": "checklist123", "check_item_id": item["id"]}
            prepared = self.adapter.prepare_mutation("trello_complete_home_check_item", args,
                self.adapter.resolve_target("trello_complete_home_check_item", args))
            preview = prepared.confirmation_summary
            self.assertEqual(preview["changes"]["Task"], "Synthetic task")
            self.assertEqual(preview["changes"]["Checklist"], "Trusted checklist")
            self.assertEqual(preview["changes"]["Item"], item["name"])
            previews.append(preview)
        self.assertNotEqual(previews[0], previews[1])

    def test_target_title_change_invalidates_prepared_completion(self):
        args = {"card_id": "card12345678"}
        prepared = self.adapter.prepare_mutation("trello_complete_home_card", args,
            self.adapter.resolve_target("trello_complete_home_card", args))
        self.client.read_card_facts.return_value["name"] = "Different target title after preview"
        with self.assertRaisesRegex(TaskDomainError, "target_changed"):
            self.adapter.revalidate(prepared)
        self.client._request.assert_not_called()

    def test_final_callback_is_required_keyword_only_and_omission_has_no_io(self):
        args = {"card_id": "card12345678"}
        prepared = self.adapter.prepare_mutation("trello_complete_home_card", args,
            self.adapter.resolve_target("trello_complete_home_card", args))
        self.client.reset_mock()
        with self.assertRaises(TypeError):
            self.adapter.execute_once(prepared)
        with self.assertRaises(TypeError):
            self.adapter.execute_once(prepared, lambda fresh: None)
        self.assertEqual(self.client.mock_calls, [])
        result = self.adapter.execute_once(prepared, before_effect=None)
        self.assertEqual(result.state, "failed_before_effect")
        self.assertEqual(self.client.mock_calls, [])

    def test_final_authorization_callback_is_after_all_gets_immediately_before_write(self):
        args = {"card_id": "card12345678"}
        prepared = self.adapter.prepare_mutation("trello_complete_home_card", args,
            self.adapter.resolve_target("trello_complete_home_card", args))
        events = []
        for name in ("read_board_facts", "read_card_facts", "read_directory_facts", "read_list_facts",
                     "read_card_checklists_facts", "read_label_facts"):
            read = getattr(self.client, name)
            old_effect = read.side_effect
            def traced(*call_args, selected=read, effect=old_effect, label=name):
                events.append(label)
                return effect(*call_args) if effect is not None else selected.return_value
            read.side_effect = traced
        self.client._require_write.side_effect = lambda: events.append("write_mode")
        def authorize(fresh):
            self.assertEqual(fresh.revision_digest, prepared.revision_digest)
            self.assertEqual(events[-1], "write_mode")
            events.append("final_authorization")
        def mutate(method, path, *, payload):
            self.assertEqual(events[-1], "final_authorization")
            events.append("provider_write")
            self.client.read_card_facts.return_value.update(payload)
            return {"id": "card12345678"}
        self.client._request.side_effect = mutate
        result = self.adapter.execute_once(prepared, before_effect=authorize)
        self.assertEqual(result.state, "succeeded")
        boundary = events.index("final_authorization")
        self.assertEqual(events[boundary:boundary + 2], ["final_authorization", "provider_write"])
        self.client._request.assert_called_once()

    def test_revocation_during_last_get_is_denied_at_final_callback_without_effect(self):
        args = {"card_id": "card12345678"}
        prepared = self.adapter.prepare_mutation("trello_complete_home_card", args,
            self.adapter.resolve_target("trello_complete_home_card", args))
        active = {"session": True}
        original_label_read = self.client.read_label_facts.side_effect
        def revoke_on_last_get(identifier):
            active["session"] = False
            return original_label_read(identifier)
        self.client.read_label_facts.side_effect = revoke_on_last_get
        def canonical_authorization(fresh):
            self.assertFalse(active["session"])
            self.assertEqual(fresh.revision_digest, prepared.revision_digest)
            raise PermissionError("synthetic revoked session; private detail must not escape")
        callback = Mock(side_effect=canonical_authorization)
        result = self.adapter.execute_once(prepared, before_effect=callback)
        self.assertEqual(result.state, "failed_before_effect")
        self.assertNotIn("private detail", str(result.safe_result))
        self.assertEqual(result.created_receipts, ())
        callback.assert_called_once()
        self.client._request.assert_not_called()

    def test_async_or_non_none_authorization_result_is_not_treated_as_permission(self):
        args = {"card_id": "card12345678"}
        prepared = self.adapter.prepare_mutation("trello_complete_home_card", args,
            self.adapter.resolve_target("trello_complete_home_card", args))
        async def accidentally_async(fresh):
            raise PermissionError("must not be bypassed by an unawaited coroutine")
        for callback in (lambda fresh: False, lambda fresh: {"allowed": True}, accidentally_async):
            with self.subTest(callback=callback):
                result = self.adapter.execute_once(prepared, before_effect=callback)
                self.assertEqual(result.state, "failed_before_effect")
        self.client._request.assert_not_called()

    def test_authorized_dispatch_failure_remains_ambiguous_without_retry(self):
        args = {"card_id": "card12345678"}
        prepared = self.adapter.prepare_mutation("trello_complete_home_card", args,
            self.adapter.resolve_target("trello_complete_home_card", args))
        callback = Mock(return_value=None)
        self.client._request.side_effect = TimeoutError("synthetic provider disconnect")
        result = self.adapter.execute_once(prepared, before_effect=callback)
        self.assertEqual(result.state, "ambiguous_after_dispatch")
        callback.assert_called_once()
        self.client._request.assert_called_once()

    def test_wire_intent_cannot_supply_authorization_callback(self):
        self.client.reset_mock()
        with self.assertRaises(TaskDomainError):
            self.adapter.resolve_target("trello_complete_home_card", {"card_id": "card12345678", "before_effect": "allow"})
        self.assertEqual(self.client.mock_calls, [])


class TodoistDomainTests(unittest.TestCase):
    def setUp(self):
        self.client = Mock()
        self.client.read_project_facts.return_value = {"id": "project123456", "name": "Synthetic routines"}
        self.task = {"id": "task12345678", "project_id": "project123456", "parent_id": None,
                     "labels": ["Exact Provider Label"], "content": "Synthetic routine", "description": "",
                     "is_completed": False, "priority": 1,
                     "due": {"date": "2026-12-12", "is_recurring": True, "string": "every day"}}
        self.client.read_task_facts.side_effect = lambda identifier: dict(self.task)
        self.client.list_tasks.return_value = {"tasks": [dict(self.task)]}
        self.client.read_label_facts.side_effect = lambda identifier: {"id": identifier, "name": "Exact Provider Label"}
        self.directory = Directory(connector_audience="todoist", collection_id="project123456",
            person_by_label_id=MappingProxyType({"providerlabel01": ALPHA}),
            person_by_member_id=MappingProxyType({}), visibility_by_label_id=MappingProxyType({}),
            category_by_label_id=MappingProxyType({}))
        self.adapter = TaskDomainAdapter(todoist=self.client, trello=None, directory=self.directory,
            canonical_digest=fixture_digest, context=make_context(principal_id=ALPHA))

    def test_own_creation_injects_exact_provider_name_not_lowercase_canonical_name(self):
        args = {"content": "Synthetic routine"}
        prepared = self.adapter.prepare_mutation("todoist_create_daily_routine", args,
            self.adapter.resolve_target("todoist_create_daily_routine", args))
        self.assertEqual(prepared.effective_payload["body"]["labels"], ("Exact Provider Label",))
        self.assertEqual(prepared.effective_payload["body"]["due_string"], "every day")
        self.assertIsNone(prepared.targets.primary.resource_id)

    def test_recurring_completion_reports_next_occurrence(self):
        args = {"task_id": "task12345678"}
        prepared = self.adapter.prepare_mutation("todoist_complete_daily_routine", args,
            self.adapter.resolve_target("todoist_complete_daily_routine", args))

        def mutate(method, path, *, payload):
            self.assertTrue(path.endswith("/close"))
            self.task["due"] = {"date": "2026-12-13", "is_recurring": True, "string": "every day"}

        self.client._request.side_effect = mutate
        result = self.adapter.execute_once(prepared, before_effect=lambda fresh: None)
        self.assertEqual(result.state, "succeeded")
        self.assertEqual(result.effect, "occurrence_advanced")
        self.assertEqual(result.safe_result["due"]["date"], "2026-12-13")
        self.client._request.assert_called_once()

    def test_root_and_subtask_collateral_are_denied(self):
        for task_parent, children in (("parent123456", []), (None, [{"id": "child123456", "parent_id": "task12345678"}])):
            with self.subTest(parent=task_parent):
                self.task["parent_id"] = task_parent
                self.client.list_tasks.return_value = {"tasks": children}
                with self.assertRaisesRegex(TaskDomainError, "collateral"):
                    self.adapter.resolve_target("todoist_complete_daily_routine", {"task_id": "task12345678"})
        self.client._request.assert_not_called()

    def test_owner_change_between_confirmation_and_dispatch_has_no_effect(self):
        args = {"task_id": "task12345678", "content": "Confirmed routine"}
        prepared = self.adapter.prepare_mutation("todoist_update_daily_routine", args,
            self.adapter.resolve_target("todoist_update_daily_routine", args))
        self.task["labels"] = ["Unknown Other Person"]
        self.assertEqual(self.adapter.execute_once(prepared, before_effect=lambda fresh: None).state, "failed_before_effect")
        self.client._request.assert_not_called()

    def test_nonrecurring_or_timed_creation_is_rejected_before_network(self):
        for due_string in ("tomorrow", "every day at 07:00"):
            self.client.reset_mock()
            with self.assertRaises(TaskDomainError):
                self.adapter.resolve_target("todoist_create_daily_routine", {"content": "Test", "due_string": due_string})
            self.assertEqual(self.client.mock_calls, [])

    def test_payload_and_preview_are_deeply_frozen(self):
        args = {"content": "Synthetic routine"}
        prepared = self.adapter.prepare_mutation("todoist_create_daily_routine", args,
            self.adapter.resolve_target("todoist_create_daily_routine", args))
        args["content"] = "Tampered"
        self.assertEqual(prepared.intent_arguments["content"], "Synthetic routine")
        with self.assertRaises(TypeError):
            prepared.effective_payload["body"]["content"] = "Tampered"

    def test_post_create_wrong_or_missing_metadata_never_returns_receipt(self):
        args = {"content": "Synthetic routine"}
        prepared = self.adapter.prepare_mutation("todoist_create_daily_routine", args,
            self.adapter.resolve_target("todoist_create_daily_routine", args))
        for response in ({}, {"id": "newtask12345", "project_id": "otherproject1"}):
            with self.subTest(response=response):
                self.client._request.reset_mock()
                self.client._request.return_value = response
                result = self.adapter.execute_once(prepared, before_effect=lambda fresh: None)
                self.assertEqual(result.state, "ambiguous_after_dispatch")
                self.assertEqual(result.created_resource_ids, ())
                self.assertEqual(result.created_receipts, ())
                self.client._request.assert_called_once()

    def test_creation_success_has_exact_verified_canonical_receipt(self):
        args = {"content": "Synthetic routine"}
        prepared = self.adapter.prepare_mutation("todoist_create_daily_routine", args,
            self.adapter.resolve_target("todoist_create_daily_routine", args))
        def mutate(method, path, *, payload):
            self.task.update(id="newtask12345")
            return {"id": "newtask12345", "project_id": "project123456"}
        self.client._request.side_effect = mutate
        result = self.adapter.execute_once(prepared, before_effect=lambda fresh: None)
        self.assertEqual(result.state, "succeeded")
        self.assertEqual(result.created_receipts[0].resource_id, "newtask12345")
        self.assertEqual(result.created_receipts[0].owner_principal_id, ALPHA)
        self.client._request.assert_called_once()

    def test_existing_routine_preview_identifies_target_for_edit_complete_and_reopen(self):
        for tool, extra in (("todoist_update_daily_routine", {"content": "Same requested edit"}),
                            ("todoist_complete_daily_routine", {}), ("todoist_reopen_daily_routine", {})):
            with self.subTest(tool=tool):
                previews = []
                for identifier, title in (("task12345678", "First permitted routine"), ("task23456789", "Second permitted routine")):
                    self.task.update(id=identifier, content=title)
                    args = {"task_id": identifier, **extra}
                    prepared = self.adapter.prepare_mutation(tool, args, self.adapter.resolve_target(tool, args))
                    self.assertEqual(prepared.confirmation_summary["changes"]["Routine"], title)
                    previews.append(prepared.confirmation_summary)
                self.assertNotEqual(previews[0], previews[1])


if __name__ == "__main__":
    unittest.main()

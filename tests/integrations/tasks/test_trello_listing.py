"""Synthetic fixed-board transport counts; no credentials or provider IO."""
import copy
from collections import Counter
import unittest
from unittest.mock import Mock
from uuid import UUID

from home_mcp_server.integrations.tasks.domain import TaskDomainAdapter, TaskDomainError
from home_mcp_server.security.connector_directory import ConnectorResourceDirectory
from home_mcp_server.security.models import SharingScope
from home_mcp_server.security.proposals import canonical_task_digest
from home_mcp_server.trello import TrelloError, TrelloReadClient, TrelloSettings


BOARD = "board00000001"
COLUMN = "column000001"
PERSON = "personlabel01"
SHARED = "sharedlabel01"
PRIVATE = "privatelabel1"
CATEGORY = "category00001"
OWNER = UUID("00000000-0000-4000-8000-000000000001")
OTHER = UUID("00000000-0000-4000-8000-000000000002")


class ListingPeer:
    def __init__(self, total=1, known=1, children=False):
        self.board = {"id": BOARD, "closed": False}
        self.cards = [{"id": "card" + str(index).zfill(12), "idBoard": BOARD, "idList": COLUMN,
            "idLabels": [SHARED, PERSON] if index < known else [], "idMembers": [],
            "idChecklists": ["checklist001"] if children else [], "name": "Synthetic task",
            "desc": "Synthetic description", "due": None, "dueComplete": False, "closed": False}
            for index in range(total)]
        self.labels = [{"id": value, "idBoard": BOARD, "name": "Synthetic label"}
                       for value in (PERSON, SHARED, PRIVATE, CATEGORY)]
        self.members = [{"id": "member000001"}, {"id": "member000002"}]
        self.columns = [{"id": COLUMN, "idBoard": BOARD, "name": "Synthetic column", "closed": False}]
        self.checklists = [{"id": "checklist001", "idBoard": BOARD,
            "idCard": self.cards[0]["id"] if self.cards else "card000000000000", "name": "Synthetic checklist",
            "checkItems": [{"id": "checkitem001", "idChecklist": "checklist001", "name": "Synthetic item",
                            "state": "incomplete", "idMember": None}]}]
        self.calls = []
        self.client = TrelloReadClient(TrelloSettings("synthetic", "synthetic", "SYNTH001"))
        self.client._request = Mock(side_effect=AssertionError("Network forbidden"))
        self.client._get = self.get
        self.directory = ConnectorResourceDirectory("trello", BOARD,
            {"member000001": OWNER, "member000002": OTHER}, {PERSON: OWNER},
            {SHARED: SharingScope.HOUSEHOLD, PRIVATE: SharingScope.PRIVATE}, {CATEGORY: "chores"})
        self.adapter = TaskDomainAdapter(todoist=None, trello=self.client, directory=self.directory,
                                         canonical_digest=canonical_task_digest)

    def get(self, path, query=None):
        self.calls.append((path, query))
        if path == "/boards/SYNTH001":
            return copy.deepcopy(self.board)
        if path == "/boards/" + BOARD + "/cards/open":
            assert set(query) == {"fields"} and "idChecklists" in query["fields"]
            assert "checklists" not in query
            return copy.deepcopy(self.cards)
        if path == "/boards/" + BOARD + "/labels":
            return copy.deepcopy(self.labels)
        if path == "/boards/" + BOARD + "/members":
            return copy.deepcopy(self.members)
        if path == "/boards/" + BOARD + "/lists":
            return copy.deepcopy(self.columns)
        if path.startswith("/cards/") and path.endswith("/checklists"):
            return copy.deepcopy(self.checklists)
        if path.startswith("/cards/"):
            return copy.deepcopy(next(card for card in self.cards if card["id"] == path.split("/")[2]))
        if path.startswith("/lists/"):
            return copy.deepcopy(self.columns[0])
        if path.startswith("/labels/"):
            return copy.deepcopy(next(label for label in self.labels if label["id"] == path.split("/")[2]))
        raise AssertionError("Unexpected synthetic endpoint")


class TrelloListingTests(unittest.TestCase):
    def test_137_unknown_cards_drain_two_pages_with_four_gets_and_no_children(self):
        peer = ListingPeer(137, 0, children=True)
        cursor = None
        pages = []
        while True:
            page = peer.adapter.list_targets(cursor=cursor)
            pages.append(page)
            if page.next_cursor is None:
                break
            cursor = page.next_cursor
        self.assertEqual([page.next_cursor for page in pages], ["100", None])
        self.assertTrue(all(not page.candidates for page in pages))
        self.assertEqual(len(peer.calls), 4)
        self.assertTrue(all("/checklists" not in path for path, _ in peer.calls))
        peer.client._request.assert_not_called()

    def test_100_known_empty_children_share_five_gets_and_immutable_facts(self):
        peer = ListingPeer(100, 100)
        page = peer.adapter.list_targets()
        self.assertEqual(len(page.candidates), 100)
        self.assertEqual(len(peer.calls), 5)
        self.assertEqual(Counter(path for path, _ in peer.calls)["/boards/" + BOARD + "/labels"], 1)
        self.assertEqual(peer.adapter.project_authorized(page.candidates[0])["checklists"], ())
        with self.assertRaises(TypeError):
            page.candidates[0].state["facts"]["card"]["name"] = "changed"

    def test_mixed_cards_fetch_children_only_for_classified_card(self):
        peer = ListingPeer(100, 1, children=True)
        page = peer.adapter.list_targets()
        self.assertEqual(len(page.candidates), 1)
        self.assertEqual(len(peer.calls), 6)
        self.assertEqual(sum(path.endswith("/checklists") for path, _ in peer.calls), 1)
        display = peer.adapter.project_authorized(page.candidates[0])
        self.assertFalse(display["checklists"][0]["items"][0]["complete"])

    def test_positive_options_phase_still_has_its_own_uncached_gets(self):
        peer = ListingPeer(100, 100)
        peer.adapter.list_targets()
        self.assertEqual(len(peer.calls), 5)
        peer.calls.clear()
        options = peer.adapter.get_option_facts("trello_list_home_cards")
        self.assertEqual({option.kind for option in options}, {"assignee", "column"})
        # Existing options: directory3 + one bound person label + board/lists2.
        self.assertEqual(len(peer.calls), 6)
        peer.adapter.get_option_facts("trello_list_home_cards")
        self.assertEqual(len(peer.calls), 12)

    def test_unknown_visibility_assignment_and_category_cannot_establish_owner(self):
        for labels, members in (([], []), ([PERSON], []), ([SHARED, PRIVATE], []),
                ([SHARED, "unknownlabel"], []), ([SHARED, PERSON], ["unknownmember"]),
                ([SHARED, PERSON], ["member000002"]), ([CATEGORY], [])):
            with self.subTest(labels=labels, members=members):
                peer = ListingPeer()
                peer.cards[0].update(idLabels=labels, idMembers=members)
                self.assertFalse(peer.adapter.list_targets().candidates)
                self.assertEqual(len(peer.calls), 2)
        peer = ListingPeer()
        self.assertFalse(peer.adapter.list_targets(label=CATEGORY).candidates)
        self.assertEqual(len(peer.calls), 2)

    def test_unbound_assignment_hides_before_metadata(self):
        peer = ListingPeer()
        peer.adapter.directory = ConnectorResourceDirectory("trello", BOARD, {}, {PERSON: None},
            peer.directory.visibility_by_label_id, {})
        self.assertFalse(peer.adapter.list_targets().candidates)
        self.assertEqual(len(peer.calls), 2)

    def test_foreign_closed_duplicate_or_missing_child_index_fails_before_metadata(self):
        cases = [{"idBoard": "otherboard01"}, {"closed": True}, {"idChecklists": None},
                 {"idChecklists": "checklist001"}, {"idChecklists": ["checklist001", "checklist001"]},
                 {"checklists": [{"id": "unexpectedchild"}]}]
        for changes in cases:
            with self.subTest(changes=changes):
                peer = ListingPeer()
                peer.cards[0].update(changes)
                with self.assertRaises(TaskDomainError):
                    peer.adapter.list_targets()
                self.assertEqual(len(peer.calls), 2)
        peer = ListingPeer(2, 2)
        peer.cards[1]["id"] = peer.cards[0]["id"]
        with self.assertRaises(TaskDomainError):
            peer.adapter.list_targets()
        self.assertEqual(len(peer.calls), 2)
        peer = ListingPeer()
        del peer.cards[0]["idChecklists"]
        with self.assertRaises(TaskDomainError):
            peer.adapter.list_targets()
        self.assertEqual(len(peer.calls), 2)

    def test_malformed_positive_card_fails_before_metadata_or_children(self):
        for changes in ({"name": None}, {"desc": []}, {"due": {}}, {"dueComplete": "false"}):
            peer = ListingPeer(children=True)
            peer.cards[0].update(changes)
            with self.assertRaises(TaskDomainError):
                peer.adapter.list_targets()
            self.assertEqual(len(peer.calls), 2)

    def test_wrong_locked_board_stops_before_scoped_card_get(self):
        for changes in ({"id": "otherboard01"}, {"closed": True}):
            peer = ListingPeer()
            peer.board.update(changes)
            with self.assertRaises(TrelloError):
                peer.adapter.list_targets()
            self.assertEqual(len(peer.calls), 1)

    def test_directory_and_source_list_mismatch_fails_before_children(self):
        for change in ("missing_label", "duplicate_label", "foreign_label", "missing_member",
                       "duplicate_member", "missing_list", "foreign_list", "closed_list", "duplicate_list"):
            with self.subTest(change=change):
                peer = ListingPeer(children=True)
                if change == "missing_label": peer.labels.pop(0)
                if change == "duplicate_label": peer.labels.append(copy.deepcopy(peer.labels[0]))
                if change == "foreign_label": peer.labels[0]["idBoard"] = "otherboard01"
                if change == "missing_member": peer.members.pop()
                if change == "duplicate_member": peer.members.append(copy.deepcopy(peer.members[0]))
                if change == "missing_list": peer.columns.clear()
                if change == "foreign_list": peer.columns[0]["idBoard"] = "otherboard01"
                if change == "closed_list": peer.columns[0]["closed"] = True
                if change == "duplicate_list": peer.columns.append(copy.deepcopy(peer.columns[0]))
                with self.assertRaises(TaskDomainError):
                    peer.adapter.list_targets()
                self.assertFalse(any(path.endswith("/checklists") for path, _ in peer.calls))

    def test_child_parent_duplicate_and_missing_inventory_fail_closed(self):
        for change in ("foreign_board", "foreign_card", "foreign_checklist", "duplicate_item", "missing_child",
                       "duplicate_checklist", "malformed_state", "malformed_name", "malformed_items"):
            with self.subTest(change=change):
                peer = ListingPeer(children=True)
                if change == "foreign_board": peer.checklists[0]["idBoard"] = "otherboard01"
                if change == "foreign_card": peer.checklists[0]["idCard"] = "othercard001"
                if change == "foreign_checklist": peer.checklists[0]["checkItems"][0]["idChecklist"] = "otherchecklist"
                if change == "duplicate_item": peer.checklists[0]["checkItems"].append(copy.deepcopy(peer.checklists[0]["checkItems"][0]))
                if change == "missing_child": peer.checklists.clear()
                if change == "duplicate_checklist": peer.checklists.append(copy.deepcopy(peer.checklists[0]))
                if change == "malformed_state": peer.checklists[0]["checkItems"][0]["state"] = "invalid"
                if change == "malformed_name": peer.checklists[0]["name"] = None
                if change == "malformed_items": peer.checklists[0]["checkItems"] = None
                with self.assertRaises(TaskDomainError):
                    peer.adapter.list_targets()

    def test_advanced_item_assignment_divergence_hides_card(self):
        peer = ListingPeer(children=True)
        peer.checklists[0]["checkItems"][0]["idMember"] = "member000002"
        self.assertFalse(peer.adapter.list_targets().candidates)

    def test_no_snapshot_reuse_between_pages_or_fresh_target_resolution(self):
        peer = ListingPeer(137, 1)
        original = peer.adapter.list_targets().candidates[0]
        peer.calls.clear()
        peer.cards[0]["name"] = "Changed before write preparation"
        fresh = peer.adapter.resolve_target("trello_complete_home_card", {"card_id": peer.cards[0]["id"]})
        self.assertNotEqual(original.revision_digest, fresh.revision_digest)
        self.assertTrue(any(path == "/cards/" + peer.cards[0]["id"] for path, _ in peer.calls))
        peer.calls.clear()
        peer.cards[100]["idLabels"] = [SHARED, PERSON]
        self.assertEqual(len(peer.adapter.list_targets(cursor="100").candidates), 1)
        self.assertEqual(len(peer.calls), 5)

    def test_snapshot_is_frozen_and_cannot_cross_client_scope(self):
        peer = ListingPeer()
        listing = peer.client.read_listing_facts(expected_board_id=BOARD)
        with self.assertRaises(TypeError): listing.cards[0]["name"] = "altered"
        other = TrelloReadClient(TrelloSettings("synthetic", "synthetic", "OTHER001"))
        other._get = Mock(side_effect=AssertionError("No IO for invalid scope"))
        with self.assertRaises(TrelloError): other.read_listing_metadata_facts(listing)
        other._get.assert_not_called()


if __name__ == "__main__":
    unittest.main()

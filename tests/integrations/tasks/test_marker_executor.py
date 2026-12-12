from contextlib import contextmanager
from copy import deepcopy
from dataclasses import asdict, replace
import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import Mock, patch

from home_mcp_server.integrations.tasks.marker_executor import (
    FileMarkerJournal, MarkerApproval, MarkerExecutionError, TrelloMarkerTransport,
    approved_entries_digest, execute_marker_plan, load_reviewed_files, validate_reviewed_inputs,
)
from home_mcp_server.integrations.tasks.marker_plan import MarkerSpec


BOARD = "a" * 24
BOARD_FACTS = {"id": BOARD, "closed": False}
BASELINE = [{"id": "b" * 24, "idBoard": BOARD, "name": "Existing unrelated label", "color": "red"}]
SPECS = (
    MarkerSpec("visibility.private", "Home MCP / Visibility / Private", "visibility"),
    MarkerSpec("visibility.household", "Home MCP / Visibility / Household", "visibility"),
    *(MarkerSpec(f"assignment.person{index:02d}", f"Home MCP / Assignment / Person{index:02d}", "assignment") for index in range(1, 6)),
)
SOURCE = b"synthetic reviewed executor source"


def sha(value):
    return hashlib.sha256(value).hexdigest()


def fixture(*, specs=SPECS, evidence_changes=None, transport_changes=None):
    entries = [asdict(spec) for spec in specs]
    spec_bytes = json.dumps({"specs": entries}).encode()
    evidence = {"expected_board_id": BOARD, "status": "proposed_not_executed", "provider_writes": 0,
                "specs": entries, "inventory": {"board": BOARD_FACTS, "labels": BASELINE},
                "plan": {"creates": entries, "reuses": []}}
    evidence.update(evidence_changes or {})
    transport = {"operation": "POST /labels", "color": "blue", "exact_parameter_keys": ["name", "color", "idBoard"]}
    transport.update(transport_changes or {})
    data = (spec_bytes, json.dumps(evidence).encode(), json.dumps(transport).encode())
    approval = MarkerApproval(BOARD, *(sha(value) for value in data), approved_entries_digest(specs), sha(SOURCE))
    return approval, data


def reviewed_fixture():
    approval, data = fixture()
    return validate_reviewed_inputs(approval, *data, executor_bytes=SOURCE)


class MemoryJournal:
    def __init__(self):
        self.records = {}
        self.mutex = threading.Lock()
        self.fail_suffix = None

    @contextmanager
    def lock(self):
        if not self.mutex.acquire(blocking=False):
            raise MarkerExecutionError("markers.executor_busy")
        try:
            yield
        finally:
            self.mutex.release()

    def read(self, name):
        return deepcopy(self.records.get(name))

    def write_once(self, name, value):
        if self.fail_suffix and name.endswith(self.fail_suffix):
            raise OSError("synthetic persistence failure")
        if name in self.records:
            raise FileExistsError()
        self.records[name] = deepcopy(value)


class FakeTransport:
    def __init__(self, journal):
        self.labels = deepcopy(BASELINE)
        self.requests = []
        self.journal = journal
        self.fail_after_post = False
        self.crash_after_post = False
        self.fail_readback = False
        self.posts = 0

    def read_board(self):
        self.requests.append(("GET", f"/boards/{BOARD}"))
        return dict(BOARD_FACTS)

    def read_labels(self):
        self.requests.append(("GET", f"/boards/{BOARD}/labels"))
        return deepcopy(self.labels)

    def allow_verified_receipt(self, receipt):
        pass

    def check_write_enabled(self):
        pass

    def create_marker(self, spec):
        dispatch = self.journal.read(f"{spec.key}.dispatch.json")
        if not dispatch or dispatch["state"] != "dispatching":
            raise AssertionError("dispatch was not persisted before effect")
        self.requests.append(("POST", "/labels"))
        self.posts += 1
        value = {"id": f"{self.posts:024x}", "idBoard": BOARD, "name": spec.exact_name, "color": "blue"}
        self.labels.append(value)
        if self.crash_after_post:
            raise KeyboardInterrupt()
        if self.fail_after_post:
            raise TimeoutError("synthetic secret private URL")
        return dict(value)

    def read_returned_label(self, identifier):
        self.requests.append(("GET", f"/labels/{identifier}"))
        if self.fail_readback:
            raise TimeoutError("synthetic private provider body")
        return dict(next(label for label in self.labels if label["id"] == identifier))


class ReviewBindingTests(unittest.TestCase):
    def test_every_input_and_source_hash_is_required(self):
        approval, data = fixture()
        for field in ("spec_sha256", "plan_sha256", "transport_sha256", "executor_sha256", "approved_entries_sha256"):
            with self.subTest(field=field), self.assertRaises(MarkerExecutionError):
                validate_reviewed_inputs(replace(approval, **{field: "0" * 64}), *data, executor_bytes=SOURCE)

    def test_exactly_seven_approved_roles_and_keys_required(self):
        for specs in (SPECS[:-1], (*SPECS, MarkerSpec("assignment.person06", "Home MCP / Assignment / Person06", "assignment"))):
            approval, data = fixture(specs=specs)
            with self.subTest(count=len(specs)), self.assertRaises(MarkerExecutionError):
                validate_reviewed_inputs(approval, *data, executor_bytes=SOURCE)

    def test_lookalike_unapproved_spec_and_endpoint_are_rejected_even_with_matching_file_hashes(self):
        for changed in ({"operation": "POST /cards"}, {"color": "red"}, {"exact_parameter_keys": ["name", "idBoard", "key"]}):
            approval, data = fixture(transport_changes=changed)
            with self.subTest(changed=changed), self.assertRaises(MarkerExecutionError):
                validate_reviewed_inputs(approval, *data, executor_bytes=SOURCE)
        altered = (replace(SPECS[0], exact_name="Unrelated production label"), *SPECS[1:])
        approval, data = fixture(specs=altered)
        with self.assertRaises(MarkerExecutionError):
            validate_reviewed_inputs(approval, *data, executor_bytes=SOURCE)

    def test_wrong_stable_board_or_previously_executed_plan_rejected(self):
        for changed in ({"expected_board_id": "c" * 24}, {"provider_writes": 1}, {"status": "executed"}):
            approval, data = fixture(evidence_changes=changed)
            with self.subTest(changed=changed), self.assertRaises(MarkerExecutionError):
                validate_reviewed_inputs(approval, *data, executor_bytes=SOURCE)

    def test_board_alias_is_not_a_full_stable_id(self):
        approval, data = fixture()
        with self.assertRaises(MarkerExecutionError):
            replace(approval, expected_board_id="SyntheticBoard")


class MarkerExecutionTests(unittest.TestCase):
    def setUp(self):
        self.reviewed = reviewed_fixture()
        self.journal = MemoryJournal()
        self.transport = FakeTransport(self.journal)

    def run_plan(self):
        return execute_marker_plan(self.reviewed, self.transport, self.journal)

    def test_seven_single_creates_are_journaled_and_verified(self):
        summary = self.run_plan()
        self.assertEqual(summary, {"state": "verified", "created": 7, "reused": 0, "total": 7})
        self.assertEqual(self.transport.posts, 7)
        for spec in SPECS:
            receipt = self.journal.read(f"{spec.key}.receipt.json")
            self.assertEqual(receipt["state"], "verified")
            self.assertEqual(receipt["receipt"]["board_id"], BOARD)
        self.assertEqual(self.transport.labels[0], BASELINE[0])
        self.assertNotIn(BOARD, json.dumps(summary))

    def test_receipt_rerun_reads_exact_ids_and_creates_nothing(self):
        self.run_plan()
        self.transport.requests.clear()
        summary = self.run_plan()
        self.assertEqual(summary["created"], 0)
        self.assertEqual(summary["reused"], 7)
        self.assertEqual(self.transport.posts, 7)
        exact_reads = [path for method, path in self.transport.requests if path.startswith("/labels/")]
        self.assertEqual(len(exact_reads), 7)
        self.assertFalse(any(method != "GET" for method, _ in self.transport.requests))

    def test_timeout_after_effect_is_terminal_without_retry_or_adoption(self):
        self.transport.fail_after_post = True
        with self.assertRaisesRegex(MarkerExecutionError, "terminal_ambiguous"):
            self.run_plan()
        self.assertEqual(self.transport.posts, 1)
        self.assertIsNone(self.journal.read(f"{SPECS[0].key}.receipt.json"))
        count = len(self.transport.requests)
        self.transport.fail_after_post = False
        with self.assertRaisesRegex(MarkerExecutionError, "terminal_ambiguous"):
            self.run_plan()
        self.assertEqual(len(self.transport.requests), count)

    def test_crash_between_dispatch_and_receipt_is_a_durable_terminal_barrier(self):
        self.transport.crash_after_post = True
        with self.assertRaises(KeyboardInterrupt):
            self.run_plan()
        self.assertIsNotNone(self.journal.read(f"{SPECS[0].key}.dispatch.json"))
        self.transport.crash_after_post = False
        with self.assertRaisesRegex(MarkerExecutionError, "terminal_ambiguous"):
            self.run_plan()
        self.assertEqual(self.transport.posts, 1)

    def test_readback_failure_is_terminal(self):
        self.transport.fail_readback = True
        with self.assertRaisesRegex(MarkerExecutionError, "terminal_ambiguous"):
            self.run_plan()
        self.assertEqual(self.transport.posts, 1)

    def test_persist_before_dispatch_failure_has_zero_effects(self):
        self.journal.fail_suffix = ".dispatch.json"
        with self.assertRaises(OSError):
            self.run_plan()
        self.assertEqual(self.transport.posts, 0)

    def test_receipt_persistence_failure_is_terminal_after_one_effect(self):
        self.journal.fail_suffix = ".receipt.json"
        with self.assertRaisesRegex(MarkerExecutionError, "terminal_ambiguous"):
            self.run_plan()
        self.assertEqual(self.transport.posts, 1)
        with self.assertRaisesRegex(MarkerExecutionError, "terminal_ambiguous"):
            self.run_plan()
        self.assertEqual(self.transport.posts, 1)

    def test_unreviewed_inventory_change_stops_without_touching_old_labels(self):
        self.transport.labels.append({"id": "c" * 24, "idBoard": BOARD, "name": "New unrelated label", "color": "green"})
        original = deepcopy(self.transport.labels)
        with self.assertRaisesRegex(MarkerExecutionError, "inventory_changed"):
            self.run_plan()
        self.assertEqual(self.transport.posts, 0)
        self.assertEqual(self.transport.labels, original)

    def test_renamed_receipted_id_is_not_repaired(self):
        self.run_plan()
        self.transport.labels[1]["name"] = "Changed by another operator"
        with self.assertRaises(ValueError):
            self.run_plan()
        self.assertEqual(self.transport.posts, 7)

    def test_corrupt_or_different_approval_journal_stops_before_network(self):
        self.journal.records["approval.json"] = {"schema_version": 1, "approval_binding": "0" * 64}
        with self.assertRaisesRegex(MarkerExecutionError, "approval_mismatch"):
            self.run_plan()
        self.assertEqual(self.transport.requests, [])

    def test_single_journal_serializes_concurrent_attempts(self):
        with self.journal.lock():
            with self.assertRaisesRegex(MarkerExecutionError, "executor_busy"):
                self.run_plan()
        self.assertEqual(self.transport.requests, [])

    def test_known_pre_dispatch_stop_resumes_only_missing_markers_from_receipts(self):
        original = self.transport.check_write_enabled
        def stop_after_three_verified():
            if self.transport.posts == 3:
                raise OSError("synthetic operator pre-dispatch stop")
            original()
        self.transport.check_write_enabled = stop_after_three_verified
        with self.assertRaises(OSError):
            self.run_plan()
        self.assertEqual(self.transport.posts, 3)
        self.assertIsNone(self.journal.read(f"{SPECS[3].key}.dispatch.json"))
        self.transport.check_write_enabled = original
        summary = self.run_plan()
        self.assertEqual(summary, {"state": "verified", "created": 4, "reused": 3, "total": 7})
        self.assertEqual(self.transport.posts, 7)

    def test_saved_receipt_tampering_is_rejected_before_provider_reads(self):
        self.run_plan()
        self.transport.requests.clear()
        self.journal.records[f"{SPECS[0].key}.receipt.json"]["receipt"]["label_id"] = "e" * 24
        with self.assertRaisesRegex(MarkerExecutionError, "receipt_binding_mismatch"):
            self.run_plan()
        self.assertEqual(self.transport.requests, [])

    def test_wrong_board_preflight_has_zero_posts(self):
        self.transport.read_board = lambda: {"id": "c" * 24, "closed": False}
        with self.assertRaisesRegex(MarkerExecutionError, "board_mismatch"):
            self.run_plan()
        self.assertEqual(self.transport.posts, 0)


class NarrowTransportTests(unittest.TestCase):
    def test_only_exact_marker_post_and_returned_id_get_are_available(self):
        client = Mock()
        reviewed = reviewed_fixture()
        transport = TrelloMarkerTransport(client, reviewed)
        result = {"id": "d" * 24, "idBoard": BOARD, "name": SPECS[0].exact_name, "color": "blue"}
        client._request.return_value = result
        transport.create_marker(SPECS[0])
        client._request.assert_called_once_with("POST", "/labels", query={"name": SPECS[0].exact_name, "color": "blue", "idBoard": BOARD})
        transport.read_returned_label("d" * 24)
        client._get.assert_called_once_with("/labels/" + "d" * 24, {"fields": "id,idBoard,name,color"})
        client._get.reset_mock()
        with self.assertRaises(MarkerExecutionError):
            transport.read_returned_label("e" * 24)
        client._get.assert_not_called()
        client._request.reset_mock()
        with self.assertRaises(MarkerExecutionError):
            transport.create_marker(MarkerSpec("other", "Unapproved marker", "assignment"))
        client._request.assert_not_called()

    def test_foreign_or_original_label_response_cannot_be_adopted(self):
        for result in ({"id": "d" * 24, "idBoard": "e" * 24, "name": SPECS[0].exact_name},
                       {"id": "b" * 24, "idBoard": BOARD, "name": SPECS[0].exact_name}):
            client = Mock()
            client._request.return_value = result
            transport = TrelloMarkerTransport(client, reviewed_fixture())
            with self.subTest(result=result), self.assertRaises(MarkerExecutionError):
                transport.create_marker(SPECS[0])
            client._get.assert_not_called()


@unittest.skipUnless(os.name == "nt", "Reviewed journal uses Windows file locking")
class FileJournalTests(unittest.TestCase):
    def test_exclusive_persistence_and_independent_instance_lock(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "apps/family-pwa/data").mkdir(parents=True)
            operations = []
            def safe(root, operation, path):
                operations.append(operation)
                if operation == "new-directory":
                    path.mkdir()
            with patch("home_mcp_server.integrations.tasks.marker_executor._ignored"), \
                 patch("home_mcp_server.integrations.tasks.marker_executor._safe_operation", side_effect=safe):
                first, second = FileMarkerJournal(root, BOARD), FileMarkerJournal(root, BOARD)
                with first.lock():
                    with self.assertRaisesRegex(MarkerExecutionError, "executor_busy"):
                        with second.lock():
                            self.fail("second executor acquired lock")
                    first.write_once("synthetic.dispatch.json", {"state": "dispatching"})
                    self.assertEqual(first.read("synthetic.dispatch.json"), {"state": "dispatching"})
                    with self.assertRaises(FileExistsError):
                        second.write_once("synthetic.dispatch.json", {"changed": True})
                self.assertIn("protect-file", operations)
                self.assertIn("assert-file", operations)

    def test_fresh_process_view_preserves_dispatch_barrier_and_never_overwrites(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "apps/family-pwa/data").mkdir(parents=True)
            def safe(root, operation, path):
                if operation == "new-directory":
                    path.mkdir()
            with patch("home_mcp_server.integrations.tasks.marker_executor._ignored"), \
                 patch("home_mcp_server.integrations.tasks.marker_executor._safe_operation", side_effect=safe):
                journal = FileMarkerJournal(root, BOARD)
                with journal.lock():
                    journal.write_once("synthetic.dispatch.json", {"state": "dispatching"})
                reconstructed = FileMarkerJournal(root, BOARD)
                with reconstructed.lock():
                    self.assertEqual(reconstructed.read("synthetic.dispatch.json"), {"state": "dispatching"})
                    with self.assertRaises(FileExistsError):
                        reconstructed.write_once("synthetic.dispatch.json", {"state": "retry"})


class ProtectedInputTests(unittest.TestCase):
    def test_hash_or_acl_failure_happens_before_any_transport_is_constructed(self):
        approval, data = fixture()
        with TemporaryDirectory() as directory:
            root = Path(directory)
            paths = tuple(root / name for name in ("spec.json", "plan.json", "transport.json"))
            for path, value in zip(paths, data):
                path.write_bytes(value)
            with patch("home_mcp_server.integrations.tasks.marker_executor._ignored"), \
                 patch("home_mcp_server.integrations.tasks.marker_executor._safe_operation", side_effect=ValueError("synthetic invalid ACL")), \
                 patch("home_mcp_server.integrations.tasks.marker_executor.TrelloReadClient") as transport:
                with self.assertRaises(ValueError):
                    load_reviewed_files(root, approval, *paths)
                transport.assert_not_called()
            with patch("home_mcp_server.integrations.tasks.marker_executor._ignored"), \
                 patch("home_mcp_server.integrations.tasks.marker_executor._safe_operation"), \
                 patch("home_mcp_server.integrations.tasks.marker_executor.TrelloReadClient") as transport:
                # Synthetic source commitment deliberately does not match the real file.
                with self.assertRaisesRegex(MarkerExecutionError, "hash_mismatch"):
                    load_reviewed_files(root, approval, *paths)
                transport.assert_not_called()


if __name__ == "__main__":
    unittest.main()

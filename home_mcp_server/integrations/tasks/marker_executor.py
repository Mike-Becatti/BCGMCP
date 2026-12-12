"""Reviewed-hash-bound operator marker execution; never a family task tool.

No live execution is implied by importing or testing this module. The operator
must supply the exact reviewed input/source hashes and an explicit execution flag.
Names never create runtime grants. Every dispatch is journaled before its effect.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
from typing import Any, Mapping, Protocol

from ...security.proposals import canonical_task_digest
from ...trello import TrelloReadClient, TrelloSettings
from .marker_evidence import _ignored, _safe_operation
from .marker_plan import MarkerReceipt, MarkerSpec, plan_marker_labels, verify_created_marker


class MarkerExecutionError(ValueError):
    """Stable diagnostic code only; private provider/evidence values stay private."""


@dataclass(frozen=True, slots=True)
class MarkerApproval:
    expected_board_id: str
    spec_sha256: str
    plan_sha256: str
    transport_sha256: str
    approved_entries_sha256: str
    executor_sha256: str

    def __post_init__(self):
        _full_id(self.expected_board_id)
        for value in (self.spec_sha256, self.plan_sha256, self.transport_sha256,
                      self.approved_entries_sha256, self.executor_sha256):
            if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
                raise MarkerExecutionError("markers.invalid_review_commitment")

    @property
    def binding(self) -> str:
        return canonical_task_digest({"schema_version": 1, "purpose": "marker_executor_approval", **asdict(self)})


@dataclass(frozen=True, slots=True)
class ReviewedMarkerPlan:
    approval: MarkerApproval
    specs: tuple[MarkerSpec, ...]
    # Frozen canonical bytes avoid mutable inventory surviving input validation.
    baseline_labels_json: str


class MarkerJournal(Protocol):
    def lock(self): ...
    def read(self, name: str) -> Mapping[str, Any] | None: ...
    def write_once(self, name: str, value: Mapping[str, Any]) -> None: ...


class MarkerTransport(Protocol):
    def read_board(self) -> Mapping[str, Any]: ...
    def read_labels(self) -> list[Mapping[str, Any]]: ...
    def allow_verified_receipt(self, receipt: MarkerReceipt) -> None: ...
    def check_write_enabled(self) -> None: ...
    def create_marker(self, spec: MarkerSpec) -> Mapping[str, Any]: ...
    def read_returned_label(self, identifier: str) -> Mapping[str, Any]: ...


def _full_id(value):
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{24}", value) is None:
        raise MarkerExecutionError("markers.full_stable_identity_required")
    return value


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def approved_entries_digest(specs: tuple[MarkerSpec, ...]) -> str:
    return canonical_task_digest({"schema_version": 1, "purpose": "marker_approved_entries",
                                 "entries": [asdict(spec) for spec in sorted(specs, key=lambda item: item.key)]})


def _labels_json(labels) -> str:
    result = []
    identifiers = set()
    for label in labels:
        identifier = _full_id(label.get("id"))
        if identifier in identifiers:
            raise MarkerExecutionError("markers.duplicate_inventory_identity")
        identifiers.add(identifier)
        result.append({key: label.get(key) for key in ("id", "idBoard", "name", "color")})
    return json.dumps(sorted(result, key=lambda item: item["id"]), sort_keys=True, ensure_ascii=False)


def validate_reviewed_inputs(approval: MarkerApproval, spec_bytes: bytes, plan_bytes: bytes,
                             transport_bytes: bytes, *, executor_bytes: bytes) -> ReviewedMarkerPlan:
    for data, expected in ((spec_bytes, approval.spec_sha256), (plan_bytes, approval.plan_sha256),
                           (transport_bytes, approval.transport_sha256), (executor_bytes, approval.executor_sha256)):
        if not hmac.compare_digest(_sha(data), expected):
            raise MarkerExecutionError("markers.review_hash_mismatch")
    try:
        specification, evidence, transport = (json.loads(data) for data in (spec_bytes, plan_bytes, transport_bytes))
        specs = tuple(MarkerSpec(**entry) for entry in specification["specs"])
        expected_keys = {"visibility.private", "visibility.household"} | {f"assignment.person{index:02d}" for index in range(1, 6)}
        if len(specs) != 7 or {spec.key for spec in specs} != expected_keys:
            raise ValueError
        for spec in specs:
            expected_role = "visibility" if spec.key.startswith("visibility.") else "assignment"
            prefix = "Home MCP / Visibility / " if expected_role == "visibility" else "Home MCP / Assignment / "
            if spec.role != expected_role or not spec.exact_name.startswith(prefix) or any(ord(char) < 32 for char in spec.exact_name):
                raise ValueError
        if not hmac.compare_digest(approved_entries_digest(specs), approval.approved_entries_sha256):
            raise ValueError
        serialized_specs = [asdict(spec) for spec in specs]
        if (evidence["expected_board_id"] != approval.expected_board_id or evidence["status"] != "proposed_not_executed"
                or evidence["provider_writes"] != 0 or evidence["specs"] != serialized_specs
                or evidence["plan"] != {"creates": serialized_specs, "reuses": []}):
            raise ValueError
        if (transport["operation"] != "POST /labels" or transport["color"] != "blue"
                or transport["exact_parameter_keys"] != ["name", "color", "idBoard"]):
            raise ValueError
        board, labels = evidence["inventory"]["board"], evidence["inventory"]["labels"]
        fresh = plan_marker_labels(approval.expected_board_id, board, labels, specs, approved_existing_ids={})
        if fresh.creates != specs or fresh.reuses:
            raise ValueError
        baseline = _labels_json(labels)
    except (KeyError, TypeError, AttributeError, ValueError):
        raise MarkerExecutionError("markers.invalid_reviewed_plan") from None
    return ReviewedMarkerPlan(approval, specs, baseline)


class TrelloMarkerTransport:
    """Four fixed operation shapes. No cards, members, keys, arbitrary endpoints."""

    def __init__(self, client: TrelloReadClient, reviewed: ReviewedMarkerPlan):
        self._client, self._reviewed = client, reviewed
        self._allowed_ids: dict[str, MarkerSpec] = {}
        self._specs = {spec.key: spec for spec in reviewed.specs}
        self._baseline_ids = {label["id"] for label in json.loads(reviewed.baseline_labels_json)}

    def read_board(self):
        # This resolves only the existing configured board alias, then the engine
        # checks the exact approved full stable ID before any scoped read/write.
        return self._client.read_board_facts()

    def read_labels(self):
        board = self._reviewed.approval.expected_board_id
        values = self._client._get(f"/boards/{board}/labels", {"fields": "id,idBoard,name,color", "limit": "1000"})
        if not isinstance(values, list) or len(values) >= 1000:
            raise MarkerExecutionError("markers.incomplete_inventory")
        return values

    def allow_verified_receipt(self, receipt):
        spec = self._specs.get(receipt.key)
        if spec is None or receipt.board_id != self._reviewed.approval.expected_board_id or receipt.exact_name != spec.exact_name:
            raise MarkerExecutionError("markers.receipt_binding_mismatch")
        self._allow_id(_full_id(receipt.label_id), spec)

    def _allow_id(self, identifier, spec):
        if identifier in self._baseline_ids or (identifier in self._allowed_ids and self._allowed_ids[identifier] != spec):
            raise MarkerExecutionError("markers.response_identity_conflict")
        self._allowed_ids[identifier] = spec

    def check_write_enabled(self):
        self._client._require_write()

    def create_marker(self, spec):
        if self._specs.get(spec.key) != spec:
            raise MarkerExecutionError("markers.unapproved_marker")
        self.check_write_enabled()
        result = self._client._request("POST", "/labels", query={
            "name": spec.exact_name, "color": "blue", "idBoard": self._reviewed.approval.expected_board_id,
        })
        identifier = _full_id(result.get("id"))
        if result.get("idBoard") != self._reviewed.approval.expected_board_id or result.get("name") != spec.exact_name:
            raise MarkerExecutionError("markers.response_binding_mismatch")
        self._allow_id(identifier, spec)
        return result

    def read_returned_label(self, identifier):
        _full_id(identifier)
        if identifier not in self._allowed_ids:
            raise MarkerExecutionError("markers.unapproved_label_read")
        return self._client._get(f"/labels/{identifier}", {"fields": "id,idBoard,name,color"})


class FileMarkerJournal:
    """One deterministic private journal per board, serialized across processes."""

    def __init__(self, root: Path, board_id: str):
        self.root = root.resolve()
        _full_id(board_id)
        base = self.root / "apps/family-pwa/data/marker-executor"
        self.directory = base / board_id
        _ignored(self.root, self.directory / "approval.json")
        for directory in (base, self.directory):
            if not directory.exists():
                try:
                    _safe_operation(self.root, "new-directory", directory)
                except Exception:
                    if not directory.exists():
                        raise MarkerExecutionError("markers.journal_unavailable") from None
            _safe_operation(self.root, "assert-directory", directory)

    def _path(self, name):
        if not isinstance(name, str) or re.fullmatch(r"[a-z0-9_.-]+\.json", name) is None:
            raise MarkerExecutionError("markers.invalid_journal_path")
        return self.directory / name

    @contextmanager
    def lock(self):
        # Windows-only reviewed ACL machinery is already required by this operator.
        import msvcrt
        path = self.directory / "executor.lock"
        _safe_operation(self.root, "guard", path)
        with path.open("a+b") as stream:
            if stream.seek(0, 2) == 0:
                stream.write(b"0")
                stream.flush()
                os.fsync(stream.fileno())
            stream.seek(0)
            try:
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError:
                raise MarkerExecutionError("markers.executor_busy") from None
            try:
                yield
            finally:
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)

    def read(self, name):
        path = self._path(name)
        _safe_operation(self.root, "guard", path)
        if not path.exists():
            return None
        _safe_operation(self.root, "assert-file", path)
        return json.loads(path.read_bytes())

    def write_once(self, name, value):
        path = self._path(name)
        _safe_operation(self.root, "guard", path)
        _ignored(self.root, path)
        with path.open("xb") as stream:
            stream.write(json.dumps(value, sort_keys=True, ensure_ascii=False).encode("utf-8"))
            stream.flush()
            os.fsync(stream.fileno())
        _safe_operation(self.root, "protect-file", path)
        _safe_operation(self.root, "assert-file", path)


def _bound_record(reviewed, spec, state):
    return {"schema_version": 1, "approval_binding": reviewed.approval.binding,
            "spec": asdict(spec), "state": state}


def _check_record(record, reviewed, spec, state):
    for key, expected in _bound_record(reviewed, spec, state).items():
        if record.get(key) != expected:
            raise MarkerExecutionError("markers.journal_binding_mismatch")


def _verify_inventory(reviewed, transport, receipts):
    board = transport.read_board()
    labels = transport.read_labels() if board.get("id") == reviewed.approval.expected_board_id and board.get("closed") is False else None
    if labels is None:
        raise MarkerExecutionError("markers.board_mismatch")
    receipt_ids = {receipt.label_id for receipt in receipts.values()}
    if len(receipt_ids) != len(receipts):
        raise MarkerExecutionError("markers.duplicate_receipt_identity")
    baseline = [label for label in labels if label.get("id") not in receipt_ids]
    if _labels_json(baseline) != reviewed.baseline_labels_json:
        raise MarkerExecutionError("markers.reviewed_inventory_changed")
    plan_marker_labels(reviewed.approval.expected_board_id, board, labels, reviewed.specs,
                       approved_existing_ids={key: receipt.label_id for key, receipt in receipts.items()})


def execute_marker_plan(reviewed: ReviewedMarkerPlan, transport: MarkerTransport, journal: MarkerJournal):
    """One reviewed plan. Uncertain dispatch state is terminal across restarts."""
    with journal.lock():
        approval_record = journal.read("approval.json")
        expected = {"schema_version": 1, "approval_binding": reviewed.approval.binding}
        if approval_record is None:
            journal.write_once("approval.json", expected)
        elif approval_record != expected:
            raise MarkerExecutionError("markers.journal_approval_mismatch")
        receipts = {}
        for spec in reviewed.specs:
            dispatch = journal.read(f"{spec.key}.dispatch.json")
            saved = journal.read(f"{spec.key}.receipt.json")
            ambiguous = journal.read(f"{spec.key}.ambiguous.json")
            if ambiguous is not None or (dispatch is not None and saved is None):
                raise MarkerExecutionError("markers.terminal_ambiguous_no_retry")
            if saved is not None:
                if dispatch is None:
                    raise MarkerExecutionError("markers.orphan_receipt")
                _check_record(dispatch, reviewed, spec, "dispatching")
                _check_record(saved, reviewed, spec, "verified")
                receipt = verify_created_marker(reviewed.approval.expected_board_id, spec, saved["response"], saved["readback"])
                if asdict(receipt) != saved["receipt"] or saved["response"].get("color") != "blue" or saved["readback"].get("color") != "blue":
                    raise MarkerExecutionError("markers.receipt_binding_mismatch")
                _full_id(receipt.label_id)
                receipts[spec.key] = receipt
                transport.allow_verified_receipt(receipt)
        _verify_inventory(reviewed, transport, receipts)
        # Recheck every receipted exact ID, never a name-search result.
        for spec in reviewed.specs:
            if spec.key in receipts:
                value = transport.read_returned_label(receipts[spec.key].label_id)
                verify_created_marker(reviewed.approval.expected_board_id, spec, value, value)
                if value.get("color") != "blue":
                    raise MarkerExecutionError("markers.receipt_metadata_changed")
        reused, created = len(receipts), 0
        for spec in reviewed.specs:
            if spec.key in receipts:
                continue
            transport.check_write_enabled()
            _verify_inventory(reviewed, transport, receipts)
            # Exclusive, fsynced, protected record MUST succeed before POST.
            journal.write_once(f"{spec.key}.dispatch.json", _bound_record(reviewed, spec, "dispatching"))
            try:
                response = transport.create_marker(spec)
                identifier = _full_id(response.get("id"))
                if identifier in {value.label_id for value in receipts.values()} or identifier in {
                        label["id"] for label in json.loads(reviewed.baseline_labels_json)}:
                    raise MarkerExecutionError("markers.response_identity_conflict")
                value = transport.read_returned_label(identifier)
                receipt = verify_created_marker(reviewed.approval.expected_board_id, spec, response, value)
                if response.get("color") != "blue" or value.get("color") != "blue":
                    raise MarkerExecutionError("markers.response_metadata_mismatch")
                saved = {**_bound_record(reviewed, spec, "verified"), "receipt": asdict(receipt),
                         "response": {key: response.get(key) for key in ("id", "idBoard", "name", "color")},
                         "readback": {key: value.get(key) for key in ("id", "idBoard", "name", "color")}}
                journal.write_once(f"{spec.key}.receipt.json", saved)
                receipts[spec.key] = receipt
                created += 1
            except Exception:
                try:
                    journal.write_once(f"{spec.key}.ambiguous.json", _bound_record(reviewed, spec, "ambiguous"))
                except Exception:
                    pass  # Dispatch record alone is already a terminal barrier.
                raise MarkerExecutionError("markers.terminal_ambiguous_no_retry") from None
        return {"state": "verified", "created": created, "reused": reused, "total": len(reviewed.specs)}


def load_reviewed_files(root, approval, spec_path, plan_path, transport_path):
    data = []
    for path in (spec_path, plan_path, transport_path):
        path = path.absolute()
        _ignored(root, path)
        _safe_operation(root, "assert-file", path)
        data.append(path.read_bytes())
    return validate_reviewed_inputs(approval, *data, executor_bytes=Path(__file__).read_bytes())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--execute-reviewed-plan", action="store_true")
    for name in ("spec", "plan", "transport"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    for name in ("expected-board-id", "spec-sha256", "plan-sha256", "transport-sha256", "approved-entries-sha256", "executor-sha256"):
        parser.add_argument(f"--{name}", required=True)
    args = parser.parse_args()
    try:
        if not args.execute_reviewed_plan:
            raise MarkerExecutionError("markers.explicit_execution_required")
        root = Path(__file__).resolve().parents[3]
        approval = MarkerApproval(args.expected_board_id, args.spec_sha256, args.plan_sha256,
                                  args.transport_sha256, args.approved_entries_sha256, args.executor_sha256)
        reviewed = load_reviewed_files(root, approval, args.spec, args.plan, args.transport)
        settings = TrelloSettings.optional_from_env()
        if settings is None:
            raise MarkerExecutionError("markers.credentials_unavailable")
        client = TrelloReadClient(settings)
        result = execute_marker_plan(reviewed, TrelloMarkerTransport(client, reviewed), FileMarkerJournal(root, approval.expected_board_id))
    except Exception:
        raise SystemExit("Marker execution stopped. Inspect protected journal; do not retry an uncertain dispatch.") from None
    print(json.dumps(result))


if __name__ == "__main__":
    main()

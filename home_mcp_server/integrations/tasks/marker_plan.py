"""Pure, fail-closed planning for explicitly approved Trello marker labels.

Names identify a provisioning request, never runtime authority. This module has
no provider write function. Existing labels are reusable only by approved ID.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping
import unicodedata


class MarkerPlanError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class MarkerSpec:
    key: str
    exact_name: str
    role: str

    def __post_init__(self):
        if not self.key or not isinstance(self.exact_name, str) or not self.exact_name.strip() or len(self.exact_name) > 160:
            raise MarkerPlanError("markers.invalid_spec")
        if self.role not in {"visibility", "assignment"}:
            raise MarkerPlanError("markers.invalid_role")


@dataclass(frozen=True, slots=True)
class MarkerReceipt:
    key: str
    label_id: str
    board_id: str
    exact_name: str


@dataclass(frozen=True, slots=True)
class MarkerProvisioningPlan:
    expected_board_id: str
    creates: tuple[MarkerSpec, ...]
    reuses: tuple[MarkerReceipt, ...]


def _name_key(value: str) -> str:
    return unicodedata.normalize("NFC", value.strip()).casefold()


def _id(value: Any) -> str:
    if not isinstance(value, str) or not 8 <= len(value) <= 64 or not value.isascii() or not value.isalnum():
        raise MarkerPlanError("markers.invalid_identity")
    return value


def plan_marker_labels(
    expected_board_id: str, board: Mapping[str, Any], labels: Iterable[Mapping[str, Any]],
    specs: tuple[MarkerSpec, ...], *, approved_existing_ids: Mapping[str, str],
) -> MarkerProvisioningPlan:
    """Refuse wrong board, duplicate names, adoption by name, and scope drift."""
    _id(expected_board_id)
    if board.get("id") != expected_board_id or board.get("closed") is not False:
        raise MarkerPlanError("markers.board_mismatch")
    if len({spec.key for spec in specs}) != len(specs) or len({_name_key(spec.exact_name) for spec in specs}) != len(specs):
        raise MarkerPlanError("markers.duplicate_spec")
    if set(approved_existing_ids) - {spec.key for spec in specs}:
        raise MarkerPlanError("markers.unknown_approved_key")
    by_id, by_name = {}, {}
    for label in labels:
        identifier = _id(label.get("id"))
        name = label.get("name")
        if label.get("idBoard") != expected_board_id or identifier in by_id or not isinstance(name, str):
            raise MarkerPlanError("markers.invalid_inventory")
        by_id[identifier] = label
        by_name.setdefault(_name_key(name), []).append(label)
    creates, reuses = [], []
    for spec in specs:
        matching = by_name.get(_name_key(spec.exact_name), [])
        if len(matching) > 1:
            raise MarkerPlanError("markers.duplicate_name_collision")
        approved_id = approved_existing_ids.get(spec.key)
        if approved_id is None:
            if matching:
                raise MarkerPlanError("markers.unapproved_name_collision")
            creates.append(spec)
            continue
        _id(approved_id)
        label = by_id.get(approved_id)
        if label is None or label.get("name") != spec.exact_name or not matching or matching[0]["id"] != approved_id:
            raise MarkerPlanError("markers.approved_identity_changed")
        reuses.append(MarkerReceipt(spec.key, approved_id, expected_board_id, spec.exact_name))
    if len({receipt.label_id for receipt in reuses}) != len(reuses):
        raise MarkerPlanError("markers.duplicate_approved_identity")
    return MarkerProvisioningPlan(expected_board_id, tuple(creates), tuple(reuses))


def verify_created_marker(
    expected_board_id: str, spec: MarkerSpec, response: Mapping[str, Any], readback: Mapping[str, Any],
) -> MarkerReceipt:
    """A caller dispatches separately; missing/conflicting evidence is ambiguous.

    This validates an exact returned ID, never searches names for cleanup. It
    does not create a canonical person mapping or grant access to any card.
    """
    try:
        _id(expected_board_id)
        identifier = _id(response.get("id"))
        if (response.get("idBoard") != expected_board_id or response.get("name") != spec.exact_name
                or readback.get("id") != identifier or readback.get("idBoard") != expected_board_id
                or readback.get("name") != spec.exact_name):
            raise ValueError
    except (TypeError, AttributeError, ValueError):
        raise MarkerPlanError("markers.ambiguous_create_no_retry") from None
    return MarkerReceipt(spec.key, identifier, expected_board_id, spec.exact_name)

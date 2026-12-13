"""Typed provider facts. Call only after canonical collection authorization.

This module classifies upstream facts; it does not grant access. Core owns verified
context, item authorization, proposal confirmation, and outcome audit.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
import inspect
from typing import Any, Callable, Mapping
from uuid import UUID

from ...security.connector_directory import ConnectorResourceDirectory
from ...security.models import RequestContext, SharingScope, freeze_json
from ...security.mutation_plans import CreatedResourceReceipt
from ...todoist import TodoistClient, TodoistError, TodoistActivityPageFacts
from ...trello import TrelloReadClient
from .routine_completion import (
    RoutineDayWindow, RoutineDayEvidence, RoutineHistoryReadBudget, RoutineHistoryError,
    reduce_today_activity,
)


class TaskDomainError(ValueError):
    """Contains only a stable, non-secret domain error code."""


@dataclass(frozen=True, slots=True)
class ProviderLabelFacts:
    label_id: str
    exact_name: str


@dataclass(frozen=True, slots=True)
class TaskClassification:
    sharing: SharingScope
    owner_principal_id: UUID | None
    person_label_ids: tuple[str, ...] = ()
    member_ids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class TaskResourceFacts:
    provider: str
    collection_id: str
    resource_type: str
    resource_id: str | None
    owner_principal_id: UUID | None
    sharing: SharingScope
    person_label_ids: tuple[str, ...] = ()
    member_ids: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class TaskTargetFacts:
    primary: TaskResourceFacts
    affected: tuple[TaskResourceFacts, ...]
    parent_edges: tuple[tuple[str, str], ...]
    source_list_id: str | None
    destination_list_id: str | None
    provider_labels: tuple[ProviderLabelFacts, ...]
    state: Mapping[str, Any] = field(repr=False)
    revision_digest: str

    def __post_init__(self):
        object.__setattr__(self, "state", freeze_json(self.state))


@dataclass(frozen=True, slots=True)
class PreparedTaskMutation:
    tool_name: str
    operation: str
    targets: TaskTargetFacts
    intent_arguments: Mapping[str, Any]
    effective_payload: Mapping[str, Any] = field(repr=False)
    confirmation_summary: Mapping[str, Any] = field(repr=False)
    revision_digest: str

    def __post_init__(self):
        for name in ("intent_arguments", "effective_payload", "confirmation_summary"):
            object.__setattr__(self, name, freeze_json(getattr(self, name)))


@dataclass(frozen=True, slots=True)
class TaskMutationOutcome:
    state: str
    effect: str
    created_resource_ids: tuple[str, ...] = ()
    safe_result: Mapping[str, Any] = field(default_factory=dict)
    created_receipts: tuple[CreatedResourceReceipt, ...] = ()

    def __post_init__(self):
        object.__setattr__(self, "safe_result", freeze_json(self.safe_result))


@dataclass(frozen=True, slots=True)
class TaskTargetPage:
    candidates: tuple[TaskTargetFacts, ...]
    next_cursor: str | None = None


@dataclass(frozen=True, slots=True)
class TaskOptionFacts:
    option_id: str
    kind: str
    collection_id: str
    owner_principal_id: UUID | None
    sharing: SharingScope
    display: Mapping[str, Any]

    def __post_init__(self):
        object.__setattr__(self, "display", freeze_json(self.display))


def _ids(value: Any) -> tuple[str, ...]:
    if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
        raise TaskDomainError("tasks.invalid_ids")
    if len(value) != len(set(value)):
        raise TaskDomainError("tasks.duplicate_ids")
    return tuple(sorted(value))


def classify_trello_card(
    card: Mapping[str, Any], *,
    person_by_label_id: Mapping[str, UUID | None],
    person_by_member_id: Mapping[str, UUID | None],
    visibility_by_label_id: Mapping[str, SharingScope],
    category_by_label_id: Mapping[str, str],
) -> TaskClassification | None:
    """Visibility is independent from assignment; unknown facts hide the card."""
    try:
        labels, members = _ids(card.get("idLabels")), _ids(card.get("idMembers"))
        known = set(person_by_label_id) | set(visibility_by_label_id) | set(category_by_label_id)
        if any(label not in known for label in labels) or any(member not in person_by_member_id for member in members):
            return None
        visibility = [visibility_by_label_id[label] for label in labels if label in visibility_by_label_id]
        people = tuple(label for label in labels if label in person_by_label_id)
        if len(visibility) != 1 or len(people) > 1 or len(members) > 1:
            return None
        sharing = SharingScope(visibility[0])
        owners = [person_by_label_id[label] for label in people] + [person_by_member_id[member] for member in members]
        if any(not isinstance(owner, UUID) for owner in owners) or len(set(owners)) > 1:
            return None
        owner = owners[0] if owners else None
        if sharing is SharingScope.PRIVATE and owner is None:
            return None
        return TaskClassification(sharing, owner, people, members)
    except (AttributeError, TypeError, ValueError):
        return None


_INTENTS = {
    "trello_list_home_cards": {"card_id"},
    "todoist_list_daily_routines": {"task_id"},
    "trello_get_home_card": {"card_id"},
    "todoist_get_daily_routine": {"task_id"},
    "trello_create_home_card": {"list_id", "name", "description", "due", "sharing", "assignee_option_id"},
    "trello_assign_home_card": {"card_id", "assignee_option_id"},
    "trello_reclassify_home_card": {"card_id", "sharing"},
    "trello_update_home_card": {"card_id", "name", "description", "due"},
    "trello_move_home_card": {"card_id", "list_id"},
    "trello_complete_home_card": {"card_id"},
    "trello_reopen_home_card": {"card_id"},
    "trello_create_home_checklist": {"card_id", "name"},
    "trello_add_home_checklist_item": {"card_id", "checklist_id", "name"},
    "trello_set_home_check_item": {"card_id", "checklist_id", "check_item_id", "checked"},
    "trello_update_home_check_item": {"card_id", "checklist_id", "check_item_id", "name"},
    "trello_complete_home_check_item": {"card_id", "checklist_id", "check_item_id"},
    "trello_reopen_home_check_item": {"card_id", "checklist_id", "check_item_id"},
    "todoist_update_daily_routine": {"task_id", "content", "description", "due_string", "priority"},
    "todoist_create_daily_routine": {"content", "description", "due_string", "priority"},
    "todoist_complete_daily_routine": {"task_id"},
    "todoist_reopen_daily_routine": {"task_id"},
}


def _identifier(value: Any) -> str:
    if not isinstance(value, str) or not 8 <= len(value) <= 64 or not value.isascii() or not value.replace("-", "").replace("_", "").isalnum() or value.startswith("tmp-"):
        raise TaskDomainError("tasks.invalid_identifier")
    return value


def _plain(value):
    if isinstance(value, Mapping):
        return {key: _plain(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_plain(item) for item in value]
    if isinstance(value, UUID):
        return str(value)
    return value


class TaskDomainAdapter:
    """Request-scoped adapter. Core must supply trusted context/directory.

    Constructor has no IO. Each resolve_target call is GET-only, after Core's
    collection gate. Returned facts must be canonically authorized before use.
    """

    def __init__(self, *, todoist: TodoistClient | None, trello: TrelloReadClient | None,
                 directory: ConnectorResourceDirectory, canonical_digest: Callable[[Mapping[str, Any]], str],
                 context: RequestContext | None = None):
        self.todoist, self.trello = todoist, trello
        self.directory, self.canonical_digest, self.context = directory, canonical_digest, context

    def resolve_target(self, tool_name: str, arguments: Mapping[str, Any]) -> TaskTargetFacts:
        allowed = _INTENTS.get(tool_name)
        if allowed is None or not isinstance(arguments, Mapping) or set(arguments) - allowed:
            raise TaskDomainError("tasks.invalid_intent")
        required = get_intent_schema(tool_name)["required"] if tool_name in _OPERATIONS else (
            ["card_id"] if tool_name.startswith("trello_") else ["task_id"])
        if set(required) - set(arguments):
            raise TaskDomainError("tasks.missing_intent_field")
        for key, value in arguments.items():
            if key == "assignee_option_id" and value is None:
                continue
            if key.endswith("_id"):
                _identifier(value)
            elif key in {"content", "name", "description"}:
                _text(value, 16384 if key == "description" else 2048, empty=key == "description")
            elif key == "due_string":
                _daily(value)
            elif key == "due":
                _due(value)
            elif key == "priority":
                _priority(value)
            elif key == "checked" and not isinstance(value, bool):
                raise TaskDomainError("tasks.invalid_checked")
        if tool_name.startswith("trello_"):
            return self._resolve_trello(tool_name, arguments)
        return self._resolve_todoist(tool_name, arguments)

    def get_target(self, tool_name: str, target_id: str) -> TaskTargetFacts:
        if tool_name == "trello_list_home_cards":
            return self.resolve_target(tool_name, {"card_id": target_id})
        if tool_name == "todoist_list_daily_routines":
            return self.resolve_target(tool_name, {"task_id": target_id})
        raise TaskDomainError("tasks.view_tool_required")

    def read_today_status(self, facts: TaskTargetFacts, *, window: RoutineDayWindow,
                          budget: RoutineHistoryReadBudget,
                          before_history_read: Callable[[TaskTargetFacts], None]) -> RoutineDayEvidence:
        """Core gates each page; authorization/audit failures must propagate."""
        if not callable(before_history_read) or inspect.iscoroutinefunction(before_history_read):
            raise TaskDomainError("tasks.history_authorization_required")
        if not isinstance(facts, TaskTargetFacts) or not isinstance(window, RoutineDayWindow) or not isinstance(budget, RoutineHistoryReadBudget):
            raise TaskDomainError("tasks.invalid_today_target")
        identifier = _identifier(facts.primary.resource_id)

        def unknown(reason):
            return reduce_today_activity(identifier, window, (), exhausted=False, failure_reason=reason)

        try:
            task = facts.state["facts"]["task"]
            labels = facts.provider_labels
            if (self.todoist is None or self.directory.connector_audience != "todoist"
                    or facts.primary.provider != "todoist" or facts.primary.resource_type != "todoist.task"
                    or facts.primary.collection_id != self.directory.collection_id
                    or self.todoist.project_id != self.directory.collection_id
                    or facts.primary.sharing is not SharingScope.PRIVATE
                    or not isinstance(facts.primary.owner_principal_id, UUID)
                    or task.get("id") != identifier or task.get("project_id") != self.directory.collection_id
                    or task.get("parent_id") is not None or task.get("is_completed") is True or task.get("checked") is True
                    or len(labels) != 1 or facts.primary.person_label_ids != (labels[0].label_id,)
                    or self.directory.person_by_label_id.get(labels[0].label_id) != facts.primary.owner_principal_id
                    or _plain(task.get("labels")) != [labels[0].exact_name]
                    or self.canonical_digest(_plain(facts.state)) != facts.revision_digest):
                return unknown("resource_changed")
        except Exception:
            return unknown("resource_changed")
        if window.query_end_utc <= window.start_utc:
            return unknown("incomplete_history")
        events, cursor, seen = [], None, set()
        while True:
            try:
                budget.claim_page(identifier)
            except RoutineHistoryError as exc:
                return unknown(exc.reason_code)
            # Intentionally OUTSIDE every provider/budget catch-to-Unknown block.
            authorized = before_history_read(facts)
            if authorized is not None:
                if inspect.iscoroutine(authorized):
                    authorized.close()
                raise TaskDomainError("tasks.invalid_history_authorization_callback")
            try:
                timeout = budget.remaining_timeout()
                page = self.todoist.read_task_activity_page(identifier, start_utc=window.start_utc,
                    end_utc=window.query_end_utc, cursor=cursor, limit=budget.limits.page_size,
                    timeout_seconds=timeout)
                # An elapsed read cannot authorize further IO or a definite status.
                budget.remaining_timeout()
            except RoutineHistoryError as exc:
                return unknown(exc.reason_code)
            except TodoistError as exc:
                return unknown("invalid_history" if str(exc).startswith("todoist.invalid_activity") else "history_unavailable")
            except Exception:
                return unknown("history_unavailable")
            if not isinstance(page, TodoistActivityPageFacts) or any(
                    event.task_id != identifier or event.project_id != self.directory.collection_id for event in page.events):
                return unknown("invalid_history")
            events.extend(page.events)
            if page.next_cursor is None:
                return reduce_today_activity(identifier, window, tuple(events), exhausted=True)
            if page.next_cursor in seen:
                return unknown("invalid_history")
            seen.add(page.next_cursor)
            cursor = page.next_cursor

    def list_targets(self, *, cursor: str | None = None, label: str | None = None) -> TaskTargetPage:
        # This cursor never crosses the wire without Core's principal/filter binding.
        if cursor is not None and (not isinstance(cursor, str) or not cursor.isascii() or not cursor.isdecimal() or len(cursor) > 8):
            raise TaskDomainError("tasks.invalid_cursor")
        offset = int(cursor or "0")
        provider = self.directory.connector_audience
        if label is not None and (provider != "trello" or label not in self.directory.category_by_label_id):
            raise TaskDomainError("tasks.unknown_category")
        if provider == "trello" and self.trello is not None:
            return self._list_trello_targets(offset, label)
        elif provider == "todoist" and self.todoist is not None:
            values = self.todoist.list_tasks()["tasks"]
            tool = "todoist_list_daily_routines"
        else:
            raise TaskDomainError("tasks.connector_unavailable")
        candidates = []
        seen = set()
        for value in values:
            identifier = _identifier(value.get("id"))
            if identifier in seen:
                raise TaskDomainError("tasks.duplicate_ids")
            seen.add(identifier)
        for value in values[offset:offset + 100]:
            try:
                facts = self.get_target(tool, value["id"])
            except TaskDomainError as exc:
                if str(exc) in {"tasks.classification_unknown", "tasks.collateral_effect_denied", "tasks.item_assignment_divergence"}:
                    continue
                raise
            if label is not None and label not in facts.state["facts"]["card"]["idLabels"]:
                continue
            candidates.append(facts)
        return TaskTargetPage(tuple(candidates), str(offset + 100) if offset + 100 < len(values) else None)

    def _list_trello_targets(self, offset, label):
        # Local variables only: these VIEW snapshots cannot reach write resolution.
        listing = self.trello.read_listing_facts(expected_board_id=self.directory.collection_id)
        board, cards = _plain(listing.board), _plain(listing.cards)
        if board.get("id") != self.directory.collection_id or board.get("closed") is not False:
            raise TaskDomainError("tasks.board_mismatch")
        seen = set()
        for card in cards:
            if not isinstance(card, dict):
                raise TaskDomainError("tasks.card_mismatch")
            identifier = _identifier(card.get("id"))
            if identifier in seen:
                raise TaskDomainError("tasks.duplicate_ids")
            seen.add(identifier)
            if card.get("idBoard") != self.directory.collection_id or card.get("closed") is not False:
                raise TaskDomainError("tasks.card_mismatch")
            _identifier(card.get("idList"))
            for identifier in _ids(card.get("idChecklists")):
                _identifier(identifier)
            if card.get("checklists", []) != []:
                raise TaskDomainError("tasks.unexpected_listing_children")
        next_cursor = str(offset + 100) if offset + 100 < len(cards) else None
        selected = []
        for card in cards[offset:offset + 100]:
            classification = classify_trello_card(card,
                person_by_label_id=self.directory.person_by_label_id,
                person_by_member_id=self.directory.person_by_member_id,
                visibility_by_label_id=self.directory.visibility_by_label_id,
                category_by_label_id=self.directory.category_by_label_id)
            if classification is None or (label is not None and label not in card["idLabels"]):
                continue
            if (not isinstance(card.get("name"), str) or not isinstance(card.get("desc"), str)
                    or type(card.get("dueComplete")) is not bool
                    or "due" not in card or (card["due"] is not None and not isinstance(card["due"], str))):
                raise TaskDomainError("tasks.invalid_listing_card")
            selected.append((card, classification))
        if not selected:
            return TaskTargetPage((), next_cursor)

        metadata = self.trello.read_listing_metadata_facts(listing)
        if metadata.board_id != self.directory.collection_id:
            raise TaskDomainError("tasks.inventory_mismatch")
        labels, columns = {}, {}
        for value in _plain(metadata.labels):
            identifier = _identifier(value.get("id"))
            if (identifier in labels or value.get("idBoard") != self.directory.collection_id
                    or not isinstance(value.get("name"), str)):
                raise TaskDomainError("tasks.label_mismatch")
            labels[identifier] = value
        member_ids = _ids(list(metadata.member_ids))
        for identifier in member_ids:
            _identifier(identifier)
        inventory = {"board_id": metadata.board_id, "label_ids": sorted(labels), "member_ids": list(member_ids)}
        self._validate_inventory(inventory)
        for value in _plain(metadata.columns):
            identifier = _identifier(value.get("id"))
            if identifier in columns:
                raise TaskDomainError("tasks.duplicate_ids")
            self._check_list(value, identifier)
            columns[identifier] = value
        candidates = []
        for card, classification in selected:
            card_id, source = card["id"], card["idList"]
            if source not in columns:
                raise TaskDomainError("tasks.list_mismatch")
            person_labels = ()
            if classification.owner_principal_id is not None:
                identifier = self._option_for_owner(classification.owner_principal_id)
                if not labels[identifier]["name"].strip():
                    raise TaskDomainError("tasks.label_mismatch")
                person_labels = (ProviderLabelFacts(identifier, labels[identifier]["name"]),)
            try:
                checklists = self._listing_checklists(card, classification)
            except TaskDomainError as exc:
                if str(exc) == "tasks.item_assignment_divergence":
                    continue
                raise
            primary = self._resource("trello", card_id, classification)
            candidates.append(self._facts(primary, [(self.directory.collection_id, source), (source, card_id)],
                {"card": card, "source_list": columns[source], "inventory": inventory, "checklists": checklists},
                source=source, labels=person_labels))
        return TaskTargetPage(tuple(candidates), next_cursor)

    def _listing_checklists(self, card, classification):
        expected = set(_ids(card["idChecklists"]))
        # Only a validated explicit empty array authorizes the zero-child shortcut.
        if not expected:
            return []
        checklists = self.trello.read_card_checklists_facts(card["id"])
        if not isinstance(checklists, list):
            raise TaskDomainError("tasks.checklist_parent_mismatch")
        seen_checklists, seen_items = set(), set()
        for checklist in checklists:
            if not isinstance(checklist, Mapping):
                raise TaskDomainError("tasks.checklist_parent_mismatch")
            identifier = _identifier(checklist.get("id"))
            if (identifier in seen_checklists or checklist.get("idCard") != card["id"]
                    or checklist.get("idBoard") != self.directory.collection_id
                    or not isinstance(checklist.get("name"), str)
                    or not isinstance(checklist.get("checkItems"), list)):
                raise TaskDomainError("tasks.checklist_parent_mismatch")
            seen_checklists.add(identifier)
            for item in checklist["checkItems"]:
                if not isinstance(item, Mapping):
                    raise TaskDomainError("tasks.item_parent_mismatch")
                item_id = _identifier(item.get("id"))
                if item_id in seen_items or item.get("idChecklist") != identifier:
                    raise TaskDomainError("tasks.item_parent_mismatch")
                if not isinstance(item.get("name"), str) or item.get("state") not in ("complete", "incomplete"):
                    raise TaskDomainError("tasks.invalid_listing_item")
                seen_items.add(item_id)
                assigned = item.get("idMember")
                if assigned is not None and (not isinstance(assigned, str) or assigned not in self.directory.person_by_member_id
                        or self.directory.person_by_member_id[assigned] is None
                        or self.directory.person_by_member_id[assigned] != classification.owner_principal_id):
                    raise TaskDomainError("tasks.item_assignment_divergence")
        if seen_checklists != expected:
            raise TaskDomainError("tasks.checklist_parent_mismatch")
        return checklists

    def project_authorized(self, facts: TaskTargetFacts) -> Mapping[str, Any]:
        """Post-parent-authorization display; nested ancestry is prevalidated."""
        raw = facts.state["facts"]
        item = raw["card"] if facts.primary.provider == "trello" else raw["task"]
        projected = {"id": facts.primary.resource_id, "title": item.get("name", item.get("content")),
            "description": item.get("desc", item.get("description", "")), "due": item.get("due"),
            "completed": item.get("dueComplete", item.get("is_completed", False))}
        if facts.primary.provider == "trello":
            projected["checklists"] = [
                {"id": checklist["id"], "title": checklist.get("name", ""), "items": [
                    {"id": check["id"], "title": check.get("name", ""), "complete": check.get("state") == "complete"}
                    for check in checklist["checkItems"]]}
                for checklist in raw["checklists"]]
        return freeze_json(projected)

    def get_option_facts(self, tool_name: str, target_id: str | None = None) -> tuple[TaskOptionFacts, ...]:
        if tool_name not in _INTENTS or not tool_name.startswith(self.directory.connector_audience + "_"):
            raise TaskDomainError("tasks.invalid_intent")
        if target_id is not None:
            self.get_target("trello_list_home_cards" if self.directory.connector_audience == "trello" else "todoist_list_daily_routines", target_id)
        if self.directory.connector_audience == "trello":
            if self.trello is None:
                raise TaskDomainError("tasks.connector_unavailable")
            inventory = self.trello.read_directory_facts()
            self._validate_inventory(inventory)
        elif self.directory.connector_audience == "todoist":
            if self.todoist is None or self.todoist.read_project_facts().get("id") != self.directory.collection_id:
                raise TaskDomainError("tasks.project_mismatch")
        else:
            raise TaskDomainError("tasks.connector_unavailable")
        options = []
        for identifier, owner in sorted(self.directory.person_by_label_id.items()):
            if owner is None:
                continue
            client = self.trello if self.directory.connector_audience == "trello" else self.todoist
            label = client.read_label_facts(identifier)
            if label.get("id") != identifier:
                raise TaskDomainError("tasks.label_mismatch")
            if self.directory.connector_audience == "trello" and label.get("idBoard") != self.directory.collection_id:
                raise TaskDomainError("tasks.label_mismatch")
            options.append(TaskOptionFacts(identifier, "assignee", self.directory.collection_id, owner,
                SharingScope.PRIVATE, {"title": label["name"]}))
        if self.directory.connector_audience == "trello":
            for column in self.trello.read_columns_facts():
                identifier = _identifier(column.get("id"))
                self._check_list(column, identifier)
                options.append(TaskOptionFacts(identifier, "column", self.directory.collection_id, None,
                    SharingScope.HOUSEHOLD, {"title": column.get("name", "")}))
        return tuple(options)

    def _resource(self, provider, resource_id, classification):
        return TaskResourceFacts(provider, self.directory.collection_id,
                                 "trello.card" if provider == "trello" else "todoist.task",
                                 resource_id, classification.owner_principal_id, classification.sharing,
                                 classification.person_label_ids, classification.member_ids)

    def _facts(self, primary, edges, state, source=None, destination=None, labels=()):
        state = _plain({"schema_version": 1, "purpose": "targetfacts", "provider": primary.provider,
                        "collection_id": primary.collection_id, "resource_id": primary.resource_id,
                        "owner": primary.owner_principal_id, "sharing": primary.sharing,
                        "household_id": str(self.context.household_id) if self.context else None,
                        "provider_labels": [{"id": value.label_id, "name": value.exact_name} for value in labels],
                        "parent_edges": edges, "source_list_id": source, "destination_list_id": destination,
                        "facts": state})
        return TaskTargetFacts(primary, (primary,), tuple(edges), source, destination, tuple(labels),
                               state, self.canonical_digest(state))

    def _resolve_trello(self, tool_name, arguments):
        client = self.trello
        if client is None or self.directory.connector_audience != "trello":
            raise TaskDomainError("tasks.connector_unavailable")
        creating = tool_name == "trello_create_home_card"
        card_id = None if creating else _identifier(arguments.get("card_id"))
        board = client.read_board_facts()
        if board.get("id") != self.directory.collection_id or board.get("closed") is not False:
            raise TaskDomainError("tasks.board_mismatch")
        if creating:
            if self.context is None:
                raise TaskDomainError("tasks.trusted_context_required")
            destination = _identifier(arguments.get("list_id"))
            target_list = client.read_list_facts(destination)
            self._check_list(target_list, destination)
            classification, label_ids = self._creation_classification(arguments)
            inventory = client.read_directory_facts()
            self._validate_inventory(inventory)
            primary = self._resource("trello", None, classification)
            return self._facts(primary, [(self.directory.collection_id, destination)],
                {"destination_list": target_list, "classification_labels": label_ids, "inventory": inventory},
                destination=destination, labels=self._person_label_metadata(classification.owner_principal_id))
        card = client.read_card_facts(card_id)
        if card.get("id") != card_id or card.get("idBoard") != self.directory.collection_id or card.get("closed") is not False:
            raise TaskDomainError("tasks.card_mismatch")
        classification = classify_trello_card(card, person_by_label_id=self.directory.person_by_label_id,
            person_by_member_id=self.directory.person_by_member_id,
            visibility_by_label_id=self.directory.visibility_by_label_id,
            category_by_label_id=self.directory.category_by_label_id)
        if classification is None:
            raise TaskDomainError("tasks.classification_unknown")
        inventory = client.read_directory_facts()
        self._validate_inventory(inventory)
        source = _identifier(card.get("idList"))
        source_list = client.read_list_facts(source)
        self._check_list(source_list, source)
        state = {"card": card, "source_list": source_list, "inventory": inventory}
        checklists = client.read_card_checklists_facts(card_id)
        seen_checklists, seen_items = set(), set()
        for checklist in checklists:
            check_id = _identifier(checklist.get("id"))
            if check_id in seen_checklists or checklist.get("idCard") != card_id or checklist.get("idBoard") != self.directory.collection_id or not isinstance(checklist.get("checkItems"), list):
                raise TaskDomainError("tasks.checklist_parent_mismatch")
            seen_checklists.add(check_id)
            for check in checklist["checkItems"]:
                check_item_id = _identifier(check.get("id"))
                if check_item_id in seen_items or check.get("idChecklist") != check_id:
                    raise TaskDomainError("tasks.item_parent_mismatch")
                seen_items.add(check_item_id)
                assigned = check.get("idMember")
                if assigned is not None and (assigned not in self.directory.person_by_member_id or
                        self.directory.person_by_member_id[assigned] is None or
                        self.directory.person_by_member_id[assigned] != classification.owner_principal_id):
                    raise TaskDomainError("tasks.item_assignment_divergence")
        state["checklists"] = checklists
        edges = [(self.directory.collection_id, source), (source, card_id)]
        destination = arguments.get("list_id")
        if destination is not None:
            target_list = client.read_list_facts(destination)
            self._check_list(target_list, destination)
            state["destination_list"] = target_list
            edges.append((self.directory.collection_id, destination))
        checklist_id, item_id = arguments.get("checklist_id"), arguments.get("check_item_id")
        if item_id is not None:
            item = client.read_check_item_facts(card_id, item_id)
            if item.get("id") != item_id:
                raise TaskDomainError("tasks.item_mismatch")
            actual_checklist = _identifier(item.get("idChecklist"))
            if checklist_id is not None and checklist_id != actual_checklist:
                raise TaskDomainError("tasks.item_parent_mismatch")
            checklist_id = actual_checklist
            assigned = item.get("idMember")
            if assigned is not None and (assigned not in self.directory.person_by_member_id or
                    self.directory.person_by_member_id[assigned] is None or
                    self.directory.person_by_member_id[assigned] != classification.owner_principal_id):
                raise TaskDomainError("tasks.item_assignment_divergence")
            state["item"] = item
        if checklist_id is not None:
            checklist = client.read_checklist_facts(checklist_id)
            if checklist.get("id") != checklist_id or checklist.get("idCard") != card_id or checklist.get("idBoard") != self.directory.collection_id:
                raise TaskDomainError("tasks.checklist_parent_mismatch")
            edges.append((card_id, checklist_id))
            state["checklist"] = checklist
            if item_id is not None:
                edges.append((checklist_id, item_id))
            if checklist_id not in seen_checklists or (item_id is not None and item_id not in seen_items):
                raise TaskDomainError("tasks.item_parent_mismatch")
        if "check_item" in tool_name and item_id is None:
            raise TaskDomainError("tasks.item_required")
        if tool_name == "trello_add_home_checklist_item" and checklist_id is None:
            raise TaskDomainError("tasks.checklist_required")
        primary = self._resource("trello", card_id, classification)
        if tool_name in {"trello_assign_home_card", "trello_reclassify_home_card"}:
            intent = {"sharing": arguments.get("sharing", classification.sharing.value),
                      "assignee_option_id": arguments["assignee_option_id"] if "assignee_option_id" in arguments else
                          self._option_for_owner(classification.owner_principal_id)}
            changed, label_ids = self._creation_classification(intent)
            state["new_classification_labels"] = label_ids
            state["new_classification"] = {"owner": str(changed.owner_principal_id) if changed.owner_principal_id else None,
                                           "sharing": changed.sharing.value}
            facts = self._facts(primary, edges, state, source, destination,
                                labels=self._person_label_metadata(changed.owner_principal_id))
            return replace(facts, affected=(primary, self._resource("trello", card_id, changed)))
        return self._facts(primary, edges, state, source, destination,
                           labels=self._person_label_metadata(classification.owner_principal_id))

    def _check_list(self, value, identifier):
        if value.get("id") != identifier or value.get("idBoard") != self.directory.collection_id or value.get("closed") is not False:
            raise TaskDomainError("tasks.list_mismatch")

    def _validate_inventory(self, inventory):
        if inventory.get("board_id") != self.directory.collection_id:
            raise TaskDomainError("tasks.inventory_mismatch")
        labels = _ids(inventory.get("label_ids"))
        members = _ids(inventory.get("member_ids"))
        configured = set(self.directory.person_by_label_id) | set(self.directory.visibility_by_label_id) | set(self.directory.category_by_label_id)
        if not configured.issubset(labels) or not set(self.directory.person_by_member_id).issubset(members):
            raise TaskDomainError("tasks.directory_inventory_mismatch")

    def _creation_classification(self, arguments):
        if self.context is None:
            raise TaskDomainError("tasks.trusted_context_required")
        option = arguments["assignee_option_id"] if "assignee_option_id" in arguments else self._option_for_owner(self.context.principal_id)
        try:
            sharing = SharingScope(arguments.get("sharing", "private"))
        except (ValueError, TypeError, AttributeError):
            raise TaskDomainError("tasks.invalid_assignment") from None
        if option is not None and (option not in self.directory.person_by_label_id or self.directory.person_by_label_id[option] is None):
            raise TaskDomainError("tasks.assignment_unmapped")
        owner = self.directory.person_by_label_id[option] if option is not None else None
        people = [key for key, principal in self.directory.person_by_label_id.items() if owner is not None and principal == owner]
        visibility = [key for key, scope in self.directory.visibility_by_label_id.items() if scope == sharing]
        if len(visibility) != 1 or (owner is not None and len(people) != 1) or (owner is None and sharing is SharingScope.PRIVATE):
            raise TaskDomainError("tasks.assignment_unmapped")
        return TaskClassification(sharing, owner, tuple(people)), tuple(sorted(people + visibility))

    def _option_for_owner(self, owner):
        if owner is None:
            return None
        labels = [key for key, value in self.directory.person_by_label_id.items() if value == owner]
        if len(labels) != 1:
            raise TaskDomainError("tasks.assignment_unmapped")
        return labels[0]

    def _person_label_metadata(self, owner):
        if owner is None:
            return ()
        identifier = self._option_for_owner(owner)
        value = self.trello.read_label_facts(identifier)
        if value.get("id") != identifier or value.get("idBoard") != self.directory.collection_id or not isinstance(value.get("name"), str) or not value["name"].strip():
            raise TaskDomainError("tasks.label_mismatch")
        return (ProviderLabelFacts(identifier, value["name"]),)

    def _resolve_todoist(self, tool_name, arguments):
        client = self.todoist
        if client is None or self.directory.connector_audience != "todoist":
            raise TaskDomainError("tasks.connector_unavailable")
        project = client.read_project_facts()
        if project.get("id") != self.directory.collection_id or project.get("is_archived") is True:
            raise TaskDomainError("tasks.project_mismatch")
        if tool_name == "todoist_create_daily_routine":
            if self.context is None:
                raise TaskDomainError("tasks.trusted_context_required")
            labels = [key for key, owner in self.directory.person_by_label_id.items() if owner == self.context.principal_id]
            if len(labels) != 1:
                raise TaskDomainError("tasks.assignment_unmapped")
            label = client.read_label_facts(labels[0])
            classification = TaskClassification(SharingScope.PRIVATE, self.context.principal_id, tuple(labels))
            return self._facts(self._resource("todoist", None, classification), [], {"project": project},
                               labels=[ProviderLabelFacts(label["id"], label["name"])])
        task_id = _identifier(arguments.get("task_id"))
        task = client.read_task_facts(task_id)
        if task.get("id") != task_id or task.get("project_id") != self.directory.collection_id:
            raise TaskDomainError("tasks.task_mismatch")
        if task.get("parent_id") is not None:
            raise TaskDomainError("tasks.collateral_effect_denied")
        tasks = client.list_tasks()["tasks"]
        if any(value.get("parent_id") == task_id for value in tasks):
            raise TaskDomainError("tasks.collateral_effect_denied")
        labels = _ids(task.get("labels"))
        # Resolve names only through metadata for configured stable label IDs.
        label_facts = tuple(client.read_label_facts(identifier) for identifier in sorted(self.directory.person_by_label_id))
        matches = [value for value in label_facts if value.get("name") in labels]
        if len(labels) != 1 or len(matches) != 1:
            raise TaskDomainError("tasks.classification_unknown")
        owner = self.directory.person_by_label_id.get(matches[0]["id"])
        if not isinstance(owner, UUID):
            raise TaskDomainError("tasks.classification_unknown")
        assigned = task.get("assignee_id", task.get("responsible_uid"))
        if assigned is not None and self.directory.person_by_member_id.get(assigned) != owner:
            raise TaskDomainError("tasks.assignment_divergence")
        classification = TaskClassification(SharingScope.PRIVATE, owner, (matches[0]["id"],))
        return self._facts(self._resource("todoist", task_id, classification),
                           [(self.directory.collection_id, task_id)], {"task": task, "project": project},
                           labels=[ProviderLabelFacts(value["id"], value["name"]) for value in matches])

    def prepare_mutation(self, tool_name, arguments, facts):
        allowed = _INTENTS.get(tool_name)
        if tool_name not in _OPERATIONS or allowed is None or not isinstance(arguments, Mapping) or set(arguments) - allowed:
            raise TaskDomainError("tasks.invalid_intent")
        body = {}
        provider = facts.primary.provider
        identifier = facts.primary.resource_id
        if provider == "todoist":
            method, path = "POST", "/tasks"
            if identifier is not None:
                path += f"/{_identifier(identifier)}"
            if tool_name == "todoist_create_daily_routine":
                body = {"content": _text(arguments.get("content"), 2048),
                        "description": _text(arguments.get("description", ""), 16384, empty=True),
                        "project_id": self.directory.collection_id,
                        "labels": [value.exact_name for value in facts.provider_labels],
                        "due_string": _daily(arguments.get("due_string", "every day")),
                        "due_lang": "en", "priority": _priority(arguments.get("priority", 1))}
            elif tool_name == "todoist_update_daily_routine":
                for key in ("content", "description", "due_string", "priority"):
                    if key in arguments:
                        body[key] = (_daily(arguments[key]) if key == "due_string" else
                                     _priority(arguments[key]) if key == "priority" else
                                     _text(arguments[key], 16384 if key == "description" else 2048, empty=key == "description"))
                if "due_string" in body:
                    body["due_lang"] = "en"
                if not body:
                    raise TaskDomainError("tasks.empty_update")
            elif tool_name == "todoist_complete_daily_routine":
                path += "/close"
            elif tool_name == "todoist_reopen_daily_routine":
                path += "/reopen"
            else:
                raise TaskDomainError("tasks.invalid_intent")
        else:
            method = "POST" if tool_name in {"trello_create_home_card", "trello_create_home_checklist", "trello_add_home_checklist_item"} else "PUT"
            path = "/cards" if identifier is None else f"/cards/{_identifier(identifier)}"
            if tool_name == "trello_create_home_card":
                body = {"idList": facts.destination_list_id, "name": _text(arguments.get("name"), 512),
                        "desc": _text(arguments.get("description", ""), 5000, empty=True),
                        "idLabels": list(facts.state["facts"]["classification_labels"]), "idMembers": []}
                if "due" in arguments:
                    body["due"] = _due(arguments["due"])
            elif tool_name == "trello_update_home_card":
                for key, upstream in (("name", "name"), ("description", "desc"), ("due", "due")):
                    if key in arguments:
                        body[upstream] = _due(arguments[key]) if key == "due" else _text(arguments[key], 5000 if key == "description" else 512, empty=key == "description")
                if not body:
                    raise TaskDomainError("tasks.empty_update")
            elif tool_name == "trello_move_home_card":
                body = {"idList": facts.destination_list_id}
            elif tool_name in {"trello_assign_home_card", "trello_reclassify_home_card"}:
                card = facts.state["facts"]["card"]
                retained = [label for label in card["idLabels"] if label in self.directory.category_by_label_id]
                body = {"idLabels": sorted(retained + list(facts.state["facts"]["new_classification_labels"])),
                        "idMembers": []}
            elif tool_name in {"trello_complete_home_card", "trello_reopen_home_card"}:
                body = {"dueComplete": tool_name == "trello_complete_home_card"}
            elif tool_name == "trello_create_home_checklist":
                path += "/checklists"
                body = {"name": _text(arguments.get("name"), 512), "pos": "bottom"}
            elif tool_name == "trello_add_home_checklist_item":
                checklist = facts.state["facts"]["checklist"]
                path = f"/checklists/{_identifier(checklist['id'])}/checkItems"
                body = {"name": _text(arguments.get("name"), 512), "checked": False, "pos": "bottom"}
            elif tool_name in {"trello_set_home_check_item", "trello_update_home_check_item", "trello_complete_home_check_item", "trello_reopen_home_check_item"}:
                item = facts.state["facts"]["item"]
                path += f"/checkItem/{_identifier(item['id'])}"
                if tool_name == "trello_update_home_check_item":
                    body = {"name": _text(arguments.get("name"), 512)}
                else:
                    checked = arguments.get("checked") if tool_name == "trello_set_home_check_item" else tool_name == "trello_complete_home_check_item"
                    if not isinstance(checked, bool):
                        raise TaskDomainError("tasks.invalid_checked")
                    body = {"state": "complete" if checked else "incomplete"}
            else:
                raise TaskDomainError("tasks.operation_not_ready")
        operation = _OPERATIONS[tool_name]
        payload = {"method": method, "path": path, "body": body}
        summary = self._preview(tool_name, facts, body)
        digest = self.canonical_digest({"schema_version": 1, "purpose": "effectivepayload",
            "targetfacts_sha256": facts.revision_digest, "intent": _plain(arguments), "payload": payload,
            "preview": summary})
        return PreparedTaskMutation(tool_name, operation, facts, arguments, payload, summary, digest)

    def _preview(self, tool_name, facts, body):
        raw = facts.state["facts"]
        changes = {}
        # Permission and digest binding do not replace human target identification.
        # Only already-resolved item facts enter the display; provider IDs stay out.
        if "card" in raw:
            changes["Task"] = _text(raw["card"].get("name"), 16384)
        if "task" in raw:
            changes["Routine"] = _text(raw["task"].get("content"), 16384)
        if "checklist" in raw:
            changes["Checklist"] = _text(raw["checklist"].get("name"), 16384)
        if "item" in raw:
            changes["Item"] = _text(raw["item"].get("name"), 16384)
        for key, title in (("name", "Title"), ("content", "Title"), ("desc", "Description"),
                           ("description", "Description"), ("due", "Due"), ("due_string", "Schedule"),
                           ("priority", "Priority"), ("dueComplete", "Completed"), ("state", "Checklist status")):
            if key in body:
                changes[title] = body[key]
        target = facts.affected[-1]
        changes["Visibility"] = "Shared with household" if target.sharing is SharingScope.HOUSEHOLD else "Private"
        changes["Assignee"] = facts.provider_labels[0].exact_name if facts.provider_labels else "Unassigned"
        if "source_list" in raw:
            changes["From column"] = raw["source_list"].get("name", "")
        if "destination_list" in raw:
            changes["To column"] = raw["destination_list"].get("name", "")
        if tool_name == "todoist_complete_daily_routine":
            changes["Completion"] = "Advance to next occurrence" if (raw["task"].get("due") or {}).get("is_recurring") else "Complete task"
            due = raw["task"].get("due")
            if isinstance(due, Mapping) and due.get("is_recurring") is True:
                value = due.get("date")
                if isinstance(value, str) and len(value) == 10:
                    from datetime import date
                    try:
                        if date.fromisoformat(value).isoformat() == value:
                            changes["Occurrence due"] = value
                    except ValueError:
                        pass
        return {"schema_version": 1, "summary": _PREVIEW_TITLES[tool_name], "changes": changes}

    def revalidate(self, prepared):
        if not isinstance(prepared, PreparedTaskMutation):
            raise TaskDomainError("tasks.invalid_prepared_mutation")
        fresh = self.prepare_mutation(prepared.tool_name, prepared.intent_arguments,
            self.resolve_target(prepared.tool_name, prepared.intent_arguments))
        if fresh.revision_digest != prepared.revision_digest or fresh.effective_payload != prepared.effective_payload or fresh.confirmation_summary != prepared.confirmation_summary:
            raise TaskDomainError("tasks.target_changed")
        return fresh

    def execute_once(
        self, prepared: PreparedTaskMutation, *,
        before_effect: Callable[[PreparedTaskMutation], None],
    ) -> TaskMutationOutcome:
        try:
            if not callable(before_effect):
                raise TaskDomainError("tasks.final_authorization_required")
            if self.context is None:
                raise TaskDomainError("tasks.trusted_context_required")
            fresh = self.revalidate(prepared)
            client = self.todoist if fresh.targets.primary.provider == "todoist" else self.trello
            client._require_write()
            payload = _plain(fresh.effective_payload)
            effect = "created" if fresh.tool_name in _CREATES else "updated"
            method, path, body = payload["method"], payload["path"], payload["body"] or None
            dispatch = client._request
            # Core's trusted callback rechecks the canonical lease/session/policy
            # AFTER the last provider GET. No further pre-effect IO follows it.
            authorization_result = before_effect(fresh)
            if authorization_result is not None:
                if inspect.iscoroutine(authorization_result):
                    authorization_result.close()
                raise TaskDomainError("tasks.invalid_final_authorization_callback")
        except Exception:
            return TaskMutationOutcome("failed_before_effect", "updated", safe_result={"code": "tasks.preflight_failed"})
        try:
            # Exactly one provider mutation. Never retry, including on lost response.
            result = dispatch(method, path, payload=body)
            return self._verify_result(fresh, result, effect)
        except Exception:
            return TaskMutationOutcome("ambiguous_after_dispatch", effect,
                                       safe_result={"code": "tasks.verify_before_retry"})

    def _verify_result(self, prepared, result, effect):
        facts = prepared.targets
        provider, identifier = facts.primary.provider, facts.primary.resource_id
        body = prepared.effective_payload["body"]
        created = ()
        if provider == "todoist":
            if prepared.tool_name == "todoist_create_daily_routine":
                identifier = _identifier(result.get("id"))
                if result.get("project_id") != self.directory.collection_id:
                    raise TaskDomainError("tasks.task_mismatch")
                created = (identifier,)
            task = self.todoist.read_task_facts(identifier)
            if task.get("id") != identifier or task.get("project_id") != self.directory.collection_id:
                raise TaskDomainError("tasks.task_mismatch")
            expected_labels = [label.exact_name for label in facts.provider_labels]
            if task.get("labels") != expected_labels or task.get("parent_id") is not None:
                raise TaskDomainError("tasks.assignment_changed")
            assigned = task.get("assignee_id", task.get("responsible_uid"))
            if assigned is not None and self.directory.person_by_member_id.get(assigned) != facts.primary.owner_principal_id:
                raise TaskDomainError("tasks.assignment_changed")
            if "due_string" in body and (not isinstance(task.get("due"), dict) or task["due"].get("is_recurring") is not True):
                raise TaskDomainError("tasks.recurrence_unverified")
            if "due_string" in body and task["due"].get("string", "").strip().casefold() != body["due_string"]:
                raise TaskDomainError("tasks.recurrence_unverified")
            for key in ("content", "description", "priority"):
                if key in body and task.get(key) != body[key]:
                    raise TaskDomainError("tasks.update_unverified")
            if prepared.tool_name == "todoist_complete_daily_routine":
                before_due = facts.state["facts"]["task"].get("due")
                if isinstance(before_due, Mapping) and before_due.get("is_recurring") is True:
                    after_due = task.get("due")
                    if not isinstance(after_due, dict) or after_due.get("is_recurring") is not True or after_due.get("date") == before_due.get("date"):
                        raise TaskDomainError("tasks.recurrence_unverified")
                    effect = "occurrence_advanced"
                elif task.get("is_completed") is not True:
                    raise TaskDomainError("tasks.completion_unverified")
                else:
                    effect = "completed"
            if prepared.tool_name == "todoist_reopen_daily_routine":
                if task.get("is_completed") is not False:
                    raise TaskDomainError("tasks.reopen_unverified")
                effect = "reopened"
            safe = {"id": identifier, "effect": effect, "due": task.get("due")}
        else:
            if not isinstance(result, dict):
                raise TaskDomainError("tasks.invalid_result")
            child = prepared.tool_name in {"trello_create_home_checklist", "trello_add_home_checklist_item"}
            if prepared.tool_name == "trello_create_home_card":
                identifier = _identifier(result.get("id"))
                created = (identifier,)
            elif child:
                created = (_identifier(result.get("id")),)
            elif result.get("id") != (facts.state["facts"]["item"]["id"] if "check_item" in prepared.tool_name else identifier):
                raise TaskDomainError("tasks.response_identity_mismatch")
            card = self.trello.read_card_facts(identifier)
            classification = classify_trello_card(card, person_by_label_id=self.directory.person_by_label_id,
                person_by_member_id=self.directory.person_by_member_id,
                visibility_by_label_id=self.directory.visibility_by_label_id,
                category_by_label_id=self.directory.category_by_label_id)
            expected_resource = facts.affected[-1]
            if card.get("id") != identifier or card.get("idBoard") != self.directory.collection_id or classification is None or classification.owner_principal_id != expected_resource.owner_principal_id or classification.sharing != expected_resource.sharing:
                raise TaskDomainError("tasks.card_mismatch")
            if child:
                if prepared.tool_name == "trello_create_home_checklist":
                    value = self.trello.read_checklist_facts(created[0])
                    if value.get("id") != created[0] or value.get("idCard") != identifier or value.get("idBoard") != self.directory.collection_id:
                        raise TaskDomainError("tasks.checklist_parent_mismatch")
                else:
                    value = self.trello.read_check_item_facts(identifier, created[0])
                    if value.get("id") != created[0] or value.get("idChecklist") != facts.state["facts"]["checklist"]["id"] or value.get("state") != "incomplete" or value.get("idMember") is not None:
                        raise TaskDomainError("tasks.item_parent_mismatch")
            elif "check_item" in prepared.tool_name:
                value = self.trello.read_check_item_facts(identifier, facts.state["facts"]["item"]["id"])
                if value.get("id") != facts.state["facts"]["item"]["id"] or value.get("idChecklist") != facts.state["facts"]["checklist"]["id"]:
                    raise TaskDomainError("tasks.item_parent_mismatch")
            else:
                value = card
            for key in ("idLabels", "idMembers"):
                if key in body and sorted(card.get(key, [])) != sorted(body[key]):
                    raise TaskDomainError("tasks.assignment_changed")
            if any(value.get(key) != expected for key, expected in body.items() if key not in {"idLabels", "idMembers", "pos", "checked"}):
                raise TaskDomainError("tasks.update_unverified")
            safe = {"id": identifier, "effect": effect}
        receipts = ()
        if created:
            resource_type = "todoist.task" if provider == "todoist" else (
                "trello.checklist" if prepared.tool_name == "trello_create_home_checklist" else
                "trello.checklist.item" if prepared.tool_name == "trello_add_home_checklist_item" else "trello.card")
            parent_id = (identifier if resource_type == "trello.checklist" else
                         facts.state["facts"]["checklist"]["id"] if resource_type == "trello.checklist.item" else None)
            digest = self.canonical_digest({"schema_version": 1, "purpose": "targetfacts",
                "provider": provider, "collection_id": self.directory.collection_id,
                "created_id": created[0], "parent_id": parent_id,
                "verified": _plain(task if provider == "todoist" else value)})
            receipts = (CreatedResourceReceipt(resource_type, created[0], self.directory.collection_id,
                parent_id, facts.primary.owner_principal_id, facts.primary.sharing, digest),)
        return TaskMutationOutcome("succeeded", effect, created, safe, receipts)


_CREATES = {"todoist_create_daily_routine", "trello_create_home_card", "trello_create_home_checklist", "trello_add_home_checklist_item"}
_OPERATIONS = {
    "todoist_create_daily_routine": "todoist.task.create", "todoist_update_daily_routine": "todoist.task.update",
    "todoist_complete_daily_routine": "todoist.task.complete", "todoist_reopen_daily_routine": "todoist.task.reopen",
    "trello_create_home_card": "trello.card.create", "trello_update_home_card": "trello.card.update",
    "trello_move_home_card": "trello.card.move", "trello_complete_home_card": "trello.card.complete",
    "trello_reopen_home_card": "trello.card.reopen", "trello_create_home_checklist": "trello.checklist.create",
    "trello_add_home_checklist_item": "trello.checklist.item.create", "trello_set_home_check_item": "trello.checklist.item.set_state",
    "trello_update_home_check_item": "trello.checklist.item.update", "trello_complete_home_check_item": "trello.checklist.item.complete",
    "trello_reopen_home_check_item": "trello.checklist.item.reopen",
    "trello_assign_home_card": "trello.card.assign", "trello_reclassify_home_card": "trello.card.reclassify",
}

_PREVIEW_TITLES = {
    "todoist_create_daily_routine": "Create routine", "todoist_update_daily_routine": "Edit routine",
    "todoist_complete_daily_routine": "Complete routine", "todoist_reopen_daily_routine": "Reopen routine",
    "trello_create_home_card": "Create household task", "trello_update_home_card": "Edit household task",
    "trello_move_home_card": "Move household task", "trello_complete_home_card": "Complete household task",
    "trello_reopen_home_card": "Reopen household task", "trello_create_home_checklist": "Create checklist",
    "trello_add_home_checklist_item": "Add checklist item", "trello_set_home_check_item": "Set checklist status",
    "trello_update_home_check_item": "Edit checklist item", "trello_complete_home_check_item": "Complete checklist item",
    "trello_reopen_home_check_item": "Reopen checklist item", "trello_assign_home_card": "Assign household task",
    "trello_reclassify_home_card": "Change household task visibility",
}


def get_intent_schema(tool_name: str) -> dict[str, Any]:
    """Original closed caller intent, never the injected provider payload."""
    if tool_name not in _OPERATIONS:
        raise TaskDomainError("tasks.mutation_tool_required")
    properties = {}
    for key in sorted(_INTENTS[tool_name]):
        if key == "assignee_option_id":
            properties[key] = {"anyOf": [{"type": "string"}, {"type": "null"}],
                "description": "Authorized assignment option ID; null explicitly unassigns a shared task."}
        elif key == "due":
            properties[key] = {"anyOf": [{"type": "string"}, {"type": "null"}]}
        elif key == "sharing":
            properties[key] = {"type": "string", "enum": ["private", "household"]}
        elif key == "priority":
            properties[key] = {"type": "integer", "minimum": 1, "maximum": 4}
        elif key == "checked":
            properties[key] = {"type": "boolean"}
        elif key == "due_string":
            properties[key] = {"type": "string", "enum": ["every day"]}
        else:
            properties[key] = {"type": "string"}
    required = (["content"] if tool_name == "todoist_create_daily_routine" else
                ["list_id", "name"] if tool_name == "trello_create_home_card" else
                ["task_id"] if tool_name.startswith("todoist_") else ["card_id"])
    if tool_name == "trello_move_home_card":
        required += ["list_id"]
    if "checklist_item" in tool_name or "check_item" in tool_name:
        required += ["checklist_id"]
    if "check_item" in tool_name:
        required += ["check_item_id"]
    if tool_name in {"trello_create_home_checklist", "trello_add_home_checklist_item", "trello_update_home_check_item"}:
        required += ["name"]
    if tool_name == "trello_set_home_check_item":
        required += ["checked"]
    if tool_name == "trello_assign_home_card":
        required += ["assignee_option_id"]
    if tool_name == "trello_reclassify_home_card":
        required += ["sharing"]
    return {"type": "object", "properties": properties, "required": required, "additionalProperties": False}


def _text(value, maximum, *, empty=False):
    if not isinstance(value, str) or len(value) > maximum or (not empty and not value.strip()):
        raise TaskDomainError("tasks.invalid_text")
    return value


def _daily(value):
    # Deliberately bounded v1: date-only daily recurrence, no account-timezone guess.
    if value != "every day":
        raise TaskDomainError("tasks.unsupported_recurrence")
    return value


def _priority(value):
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 4:
        raise TaskDomainError("tasks.invalid_priority")
    return value


def _due(value):
    from datetime import datetime
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise TaskDomainError("tasks.invalid_due") from None
    return value

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener


TRELLO_API_URL = "https://api.trello.com/1"
SHORT_LINK_PATTERN = re.compile(r"^[A-Za-z0-9]{8,32}$")
CREDENTIAL_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")
TRELLO_ID_PATTERN = re.compile(r"^[A-Za-z0-9]{8,64}$")


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


urlopen = build_opener(_NoRedirect()).open


TRELLO_TOOLS: list[dict[str, Any]] = [
    {
        "name": "trello_get_home_board_snapshot",
        "title": "Inspect the Home Trello board",
        "description": (
            "Read the configured Home board, its open columns, and its members. "
            "The board is fixed by owner configuration and this tool cannot change Trello."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "trello_list_home_cards",
        "title": "List Home Trello cards",
        "description": (
            "Read open cards and their checklists from the configured Home board. "
            "The board is fixed by owner configuration and this tool cannot change Trello."
        ),
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
        "annotations": {"readOnlyHint": True, "destructiveHint": False},
    },
    {
        "name": "trello_create_home_card",
        "title": "Create a Home Trello card",
        "description": "Create a card in an existing column on the configured Home board.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "list_id": {"type": "string", "description": "ID of a column on the Home board."},
                "name": {"type": "string"},
                "description": {"type": "string", "default": ""},
            },
            "required": ["list_id", "name"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
        },
    },
    {
        "name": "trello_move_home_card",
        "title": "Move a Home Trello card",
        "description": "Move an existing Home-board card to another Home-board column.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "card_id": {"type": "string"},
                "list_id": {"type": "string"},
            },
            "required": ["card_id", "list_id"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
        },
    },
    {
        "name": "trello_create_home_checklist",
        "title": "Create a checklist on a Home card",
        "description": "Create an empty checklist on a card belonging to the Home board.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "card_id": {"type": "string"},
                "name": {"type": "string"},
            },
            "required": ["card_id", "name"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
        },
    },
    {
        "name": "trello_add_home_checklist_item",
        "title": "Add a Home checklist item",
        "description": "Add an incomplete item to a checklist belonging to the Home board.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "checklist_id": {"type": "string"},
                "name": {"type": "string"},
            },
            "required": ["checklist_id", "name"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
        },
    },
    {
        "name": "trello_set_home_check_item",
        "title": "Set a Home checklist item state",
        "description": "Mark a checklist item complete or incomplete on a Home-board card.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "card_id": {"type": "string"},
                "check_item_id": {"type": "string"},
                "checked": {"type": "boolean"},
            },
            "required": ["card_id", "check_item_id", "checked"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
        },
    },
]


class TrelloError(Exception):
    pass


def _freeze_listing(value):
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze_listing(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_listing(item) for item in value)
    return value


@dataclass(frozen=True)
class TrelloListingFacts:
    """One list invocation's provider snapshot, never write authority or a cache."""
    board_short_link: str
    board: Mapping[str, Any] = field(repr=False)
    cards: tuple[Mapping[str, Any], ...] = field(repr=False)

    def __post_init__(self):
        object.__setattr__(self, "board", _freeze_listing(self.board))
        object.__setattr__(self, "cards", _freeze_listing(self.cards))


@dataclass(frozen=True)
class TrelloListingMetadata:
    board_id: str
    labels: tuple[Mapping[str, Any], ...] = field(repr=False)
    member_ids: tuple[str, ...] = field(repr=False)
    columns: tuple[Mapping[str, Any], ...] = field(repr=False)

    def __post_init__(self):
        for name in ("labels", "member_ids", "columns"):
            object.__setattr__(self, name, _freeze_listing(getattr(self, name)))


@dataclass(frozen=True)
class TrelloSettings:
    api_key: str = field(repr=False)
    token: str = field(repr=False)
    board_short_link: str = "lw7IDvXF"
    timeout_seconds: float = 10.0
    access: str = "read-only"

    @classmethod
    def optional_from_env(cls) -> TrelloSettings | None:
        api_key = os.getenv("HOME_MCP_TRELLO_API_KEY")
        token = os.getenv("HOME_MCP_TRELLO_TOKEN")
        if api_key is None and token is None:
            return None
        if not api_key or not token:
            raise ValueError(
                "HOME_MCP_TRELLO_API_KEY and HOME_MCP_TRELLO_TOKEN must both be set."
            )
        settings = cls(
            api_key=api_key,
            token=token,
            board_short_link=os.getenv("HOME_MCP_TRELLO_BOARD_SHORT_LINK", "lw7IDvXF"),
            timeout_seconds=float(os.getenv("HOME_MCP_TRELLO_TIMEOUT_SECONDS", "10")),
            access=os.getenv("HOME_MCP_TRELLO_ACCESS", "read-only"),
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        if not CREDENTIAL_PATTERN.fullmatch(self.api_key):
            raise ValueError("HOME_MCP_TRELLO_API_KEY has an invalid format.")
        if not CREDENTIAL_PATTERN.fullmatch(self.token):
            raise ValueError("HOME_MCP_TRELLO_TOKEN has an invalid format.")
        if not SHORT_LINK_PATTERN.fullmatch(self.board_short_link):
            raise ValueError("HOME_MCP_TRELLO_BOARD_SHORT_LINK has an invalid format.")
        if self.timeout_seconds <= 0 or self.timeout_seconds > 60:
            raise ValueError("HOME_MCP_TRELLO_TIMEOUT_SECONDS must be between 0 and 60.")
        if self.access not in {"read-only", "read-write"}:
            raise ValueError("HOME_MCP_TRELLO_ACCESS must be read-only or read-write.")


class TrelloReadClient:
    """Fixed-board Trello client with explicit, allowlisted writes."""

    def __init__(self, settings: TrelloSettings) -> None:
        settings.validate()
        self._settings = settings

    @property
    def write_enabled(self) -> bool:
        return self._settings.access == "read-write"

    def read_board_facts(self) -> dict[str, Any]:
        return self._facts_get(f"/boards/{self._settings.board_short_link}", "id,closed")

    def read_listing_facts(self, *, expected_board_id: str) -> TrelloListingFacts:
        _trello_id(expected_board_id, "board_id")
        board = self.read_board_facts()
        if board.get("id") != expected_board_id or board.get("closed") is not False:
            raise TrelloError("trello.listing_board_mismatch")
        # The endpoint comes from the locked alias's verified response, never intent.
        board_id = _trello_id(board["id"], "board_id")
        cards = self._get(f"/boards/{board_id}/cards/open", {
            "fields": "id,idBoard,idList,idLabels,idMembers,idChecklists,name,desc,due,dueComplete,closed",
        })
        if not isinstance(cards, list) or any(not isinstance(card, dict) for card in cards):
            raise TrelloError("trello.invalid_listing_cards")
        return TrelloListingFacts(self._settings.board_short_link, board, tuple(cards))

    def read_listing_metadata_facts(self, listing: TrelloListingFacts) -> TrelloListingMetadata:
        if (not isinstance(listing, TrelloListingFacts)
                or listing.board_short_link != self._settings.board_short_link
                or listing.board.get("closed") is not False):
            raise TrelloError("trello.invalid_listing_scope")
        board_id = _trello_id(_required_string(listing.board, "id"), "board_id")
        labels = self._get(f"/boards/{board_id}/labels", {"fields": "id,idBoard,name", "limit": "1000"})
        members = self._get(f"/boards/{board_id}/members", {"fields": "id"})
        columns = self._get(f"/boards/{board_id}/lists", {"filter": "open", "fields": "id,idBoard,name,closed"})
        if (not isinstance(labels, list) or len(labels) >= 1000
                or not isinstance(members, list) or not isinstance(columns, list)
                or any(not isinstance(value, dict) for value in labels + members + columns)):
            raise TrelloError("trello.invalid_listing_metadata")
        try:
            member_ids = tuple(_trello_id(_required_string(value, "id"), "member_id") for value in members)
        except (TypeError, ValueError):
            raise TrelloError("trello.invalid_listing_metadata") from None
        return TrelloListingMetadata(board_id, tuple(labels), member_ids, tuple(columns))

    def read_card_facts(self, card_id: str) -> dict[str, Any]:
        _trello_id(card_id, "card_id")
        return self._facts_get(f"/cards/{card_id}", "id,idBoard,idList,idLabels,idMembers,name,desc,due,dueComplete,closed")

    def read_list_facts(self, list_id: str) -> dict[str, Any]:
        _trello_id(list_id, "list_id")
        return self._facts_get(f"/lists/{list_id}", "id,idBoard,name,closed")

    def read_label_facts(self, label_id: str) -> dict[str, Any]:
        _trello_id(label_id, "label_id")
        return self._facts_get(f"/labels/{label_id}", "id,idBoard,name")

    def read_columns_facts(self) -> list[dict[str, Any]]:
        board = self.read_board_facts()
        board_id = _trello_id(_required_string(board, "id"), "board_id")
        values = self._get(f"/boards/{board_id}/lists", {"filter": "open", "fields": "id,idBoard,name,closed"})
        if not isinstance(values, list) or any(not isinstance(value, dict) for value in values):
            raise TrelloError("trello.invalid_columns")
        return values

    def read_checklist_facts(self, checklist_id: str) -> dict[str, Any]:
        _trello_id(checklist_id, "checklist_id")
        return self._facts_get(f"/checklists/{checklist_id}", "id,idBoard,idCard,name")

    def read_card_checklists_facts(self, card_id: str) -> list[dict[str, Any]]:
        _trello_id(card_id, "card_id")
        values = self._get(f"/cards/{card_id}/checklists", {
            "fields": "id,idCard,idBoard,name", "checkItems": "all",
            "checkItem_fields": "id,idChecklist,name,state,idMember,due",
        })
        if not isinstance(values, list) or any(not isinstance(value, dict) for value in values):
            raise TrelloError("trello.invalid_checklist_inventory")
        return values

    def read_check_item_facts(self, card_id: str, item_id: str) -> dict[str, Any]:
        _trello_id(card_id, "card_id")
        _trello_id(item_id, "check_item_id")
        return self._facts_get(f"/cards/{card_id}/checkItem/{item_id}", "id,idChecklist,name,state,idMember,due")

    def read_directory_facts(self) -> dict[str, Any]:
        board = self.read_board_facts()
        board_id = _trello_id(_required_string(board, "id"), "board_id")
        labels = self._get(f"/boards/{board_id}/labels", {"fields": "id", "limit": "1000"})
        members = self._get(f"/boards/{board_id}/members", {"fields": "id"})
        if not isinstance(labels, list) or len(labels) >= 1000 or not isinstance(members, list):
            raise TrelloError("trello.invalid_directory_inventory")
        try:
            label_ids = [_trello_id(_required_string(value, "id"), "label_id") for value in labels]
            member_ids = [_trello_id(_required_string(value, "id"), "member_id") for value in members]
        except (ValueError, AttributeError, TypeError):
            raise TrelloError("trello.invalid_directory_inventory") from None
        if len(set(label_ids)) != len(label_ids) or len(set(member_ids)) != len(member_ids):
            raise TrelloError("trello.invalid_directory_inventory")
        return {"board_id": board_id, "label_ids": sorted(label_ids), "member_ids": sorted(member_ids)}

    def _facts_get(self, path: str, fields: str) -> dict[str, Any]:
        value = self._get(path, {"fields": fields})
        if not isinstance(value, dict):
            raise TrelloError("trello.invalid_target_facts")
        return value

    def board_snapshot(self) -> dict[str, Any]:
        board = self._get(
            f"/boards/{self._settings.board_short_link}",
            {"fields": "id,name,url,closed,desc"},
        )
        columns = self._get(
            f"/boards/{self._settings.board_short_link}/lists",
            {"filter": "open", "fields": "id,name,pos,closed"},
        )
        members = self._get(
            f"/boards/{self._settings.board_short_link}/members",
            {"fields": "id,username,fullName"},
        )
        if not isinstance(board, dict) or not isinstance(columns, list) or not isinstance(members, list):
            raise TrelloError("Trello returned an invalid board snapshot.")
        return {"board": board, "columns": columns, "members": members}

    def list_cards(self) -> dict[str, Any]:
        cards = self._get(
            f"/boards/{self._settings.board_short_link}/cards/open",
            {
                "fields": "id,name,idBoard,idList,idLabels,idMembers,due,dueComplete,url",
                "checklists": "all",
                "checklist_fields": "id,name,pos",
                "checkItem_fields": "id,name,state,pos,idMember",
            },
        )
        if not isinstance(cards, list):
            raise TrelloError("Trello returned an invalid card list.")
        return {"cards": cards}

    def create_card(self, list_id: str, name: str, description: str = "") -> dict[str, Any]:
        self._require_write()
        self._assert_list_on_board(list_id)
        card = self._request(
            "POST",
            "/cards",
            payload={"idList": list_id, "name": name, "desc": description},
        )
        if not isinstance(card, dict):
            raise TrelloError("Trello returned an invalid created card.")
        return {"card": card}

    def move_card(self, card_id: str, list_id: str) -> dict[str, Any]:
        self._require_write()
        self._assert_card_on_board(card_id)
        self._assert_list_on_board(list_id)
        card = self._request("PUT", f"/cards/{card_id}", payload={"idList": list_id})
        if not isinstance(card, dict):
            raise TrelloError("Trello returned an invalid updated card.")
        return {"card": card}

    def create_checklist(self, card_id: str, name: str) -> dict[str, Any]:
        self._require_write()
        self._assert_card_on_board(card_id)
        checklist = self._request(
            "POST",
            f"/cards/{card_id}/checklists",
            payload={"name": name, "pos": "bottom"},
        )
        if not isinstance(checklist, dict):
            raise TrelloError("Trello returned an invalid created checklist.")
        return {"checklist": checklist}

    def add_checklist_item(self, checklist_id: str, name: str) -> dict[str, Any]:
        self._require_write()
        self._assert_checklist_on_board(checklist_id)
        item = self._request(
            "POST",
            f"/checklists/{checklist_id}/checkItems",
            payload={"name": name, "pos": "bottom", "checked": False},
        )
        if not isinstance(item, dict):
            raise TrelloError("Trello returned an invalid created checklist item.")
        return {"check_item": item}

    def set_check_item(self, card_id: str, check_item_id: str, checked: bool) -> dict[str, Any]:
        self._require_write()
        self._assert_card_on_board(card_id)
        self._assert_check_item_on_card(card_id, check_item_id)
        item = self._request(
            "PUT",
            f"/cards/{card_id}/checkItem/{check_item_id}",
            payload={"state": "complete" if checked else "incomplete"},
        )
        if not isinstance(item, dict):
            raise TrelloError("Trello returned an invalid updated checklist item.")
        return {"check_item": item}

    def _board_id(self) -> str:
        board = self._get(f"/boards/{self._settings.board_short_link}", {"fields": "id"})
        if not isinstance(board, dict) or not isinstance(board.get("id"), str):
            raise TrelloError("Trello returned an invalid board identity.")
        return board["id"]

    def _assert_list_on_board(self, list_id: str) -> None:
        _trello_id(list_id, "list_id")
        value = self._get(f"/lists/{list_id}", {"fields": "id,idBoard"})
        if not isinstance(value, dict) or value.get("idBoard") != self._board_id():
            raise TrelloError("Access denied: list is not on the configured Home board.")

    def _assert_card_on_board(self, card_id: str) -> None:
        _trello_id(card_id, "card_id")
        value = self._get(f"/cards/{card_id}", {"fields": "id,idBoard"})
        if not isinstance(value, dict) or value.get("idBoard") != self._board_id():
            raise TrelloError("Access denied: card is not on the configured Home board.")

    def _assert_checklist_on_board(self, checklist_id: str) -> None:
        _trello_id(checklist_id, "checklist_id")
        value = self._get(f"/checklists/{checklist_id}", {"fields": "id,idBoard,idCard"})
        if not isinstance(value, dict) or value.get("idBoard") != self._board_id():
            raise TrelloError("Access denied: checklist is not on the configured Home board.")

    def _assert_check_item_on_card(self, card_id: str, check_item_id: str) -> None:
        _trello_id(card_id, "card_id")
        _trello_id(check_item_id, "check_item_id")
        value = self._get(
            f"/cards/{card_id}/checkItem/{check_item_id}",
            {"fields": "id"},
        )
        if not isinstance(value, dict) or value.get("id") != check_item_id:
            raise TrelloError("trello.scope_mismatch reason=check_item_card")

    def _require_write(self) -> None:
        if not self.write_enabled:
            raise TrelloError("Trello write access is disabled by HOME_MCP_TRELLO_ACCESS.")

    def _get(self, path: str, query: dict[str, str]) -> Any:
        return self._request("GET", path, query=query)

    def _request(
        self,
        method: str,
        path: str,
        query: dict[str, str] | None = None,
        payload: dict[str, Any] | None = None,
    ) -> Any:
        url = f"{TRELLO_API_URL}{path}"
        if query:
            url += "?" + urlencode(query)
        authorization = (
            'OAuth oauth_consumer_key="'
            + self._settings.api_key
            + '", oauth_token="'
            + self._settings.token
            + '"'
        )
        headers = {"Accept": "application/json", "Authorization": authorization}
        body = None
        if payload is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(payload).encode("utf-8")
        request = Request(url, data=body, headers=headers, method=method)
        try:
            with urlopen(request, timeout=self._settings.timeout_seconds) as response:
                payload = json.loads(response.read().decode("utf-8"))
        except HTTPError as exc:
            raise TrelloError(f"trello.upstream_http_error status={exc.code}") from exc
        except (URLError, OSError) as exc:
            raise TrelloError("trello.upstream_unavailable") from exc
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise TrelloError("Trello returned an invalid JSON response.") from exc
        return payload


def call_trello_tool(client: TrelloReadClient, name: str, arguments: Any) -> dict[str, Any]:
    if not isinstance(arguments, dict):
        return _tool_error("Tool arguments must be a JSON object.")
    try:
        if name == "trello_get_home_board_snapshot":
            _only_keys(arguments, set())
            result = client.board_snapshot()
        elif name == "trello_list_home_cards":
            _only_keys(arguments, set())
            result = client.list_cards()
        elif name == "trello_create_home_card":
            _only_keys(arguments, {"list_id", "name", "description"})
            result = client.create_card(
                _trello_id(_required_string(arguments, "list_id"), "list_id"),
                _bounded_text(arguments, "name"),
                _bounded_text(arguments, "description", default="", maximum=5000),
            )
        elif name == "trello_move_home_card":
            _only_keys(arguments, {"card_id", "list_id"})
            result = client.move_card(
                _trello_id(_required_string(arguments, "card_id"), "card_id"),
                _trello_id(_required_string(arguments, "list_id"), "list_id"),
            )
        elif name == "trello_create_home_checklist":
            _only_keys(arguments, {"card_id", "name"})
            result = client.create_checklist(
                _trello_id(_required_string(arguments, "card_id"), "card_id"),
                _bounded_text(arguments, "name"),
            )
        elif name == "trello_add_home_checklist_item":
            _only_keys(arguments, {"checklist_id", "name"})
            result = client.add_checklist_item(
                _trello_id(_required_string(arguments, "checklist_id"), "checklist_id"),
                _bounded_text(arguments, "name"),
            )
        elif name == "trello_set_home_check_item":
            _only_keys(arguments, {"card_id", "check_item_id", "checked"})
            checked = arguments.get("checked")
            if not isinstance(checked, bool):
                raise ValueError("checked is required and must be a boolean.")
            result = client.set_check_item(
                _trello_id(_required_string(arguments, "card_id"), "card_id"),
                _trello_id(_required_string(arguments, "check_item_id"), "check_item_id"),
                checked,
            )
        else:
            return _tool_error(f"Unknown tool: {name}")
    except (ValueError, TrelloError) as exc:
        return _tool_error(str(exc))
    return {
        "content": [{"type": "text", "text": json.dumps(result, indent=2, ensure_ascii=False)}],
        "structuredContent": result,
        "isError": False,
    }


def _tool_error(message: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": message}], "isError": True}


def _only_keys(arguments: dict[str, Any], allowed: set[str]) -> None:
    extras = sorted(set(arguments) - allowed)
    if extras:
        raise ValueError(f"Unexpected argument(s): {', '.join(extras)}")


def _required_string(arguments: dict[str, Any], key: str) -> str:
    value = arguments.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{key} is required and must be a non-empty string.")
    return value.strip()


def _bounded_text(
    arguments: dict[str, Any],
    key: str,
    default: str | None = None,
    maximum: int = 512,
) -> str:
    if key not in arguments and default is not None:
        return default
    value = _required_string(arguments, key)
    if len(value) > maximum:
        raise ValueError(f"{key} must be at most {maximum} characters.")
    return value


def _trello_id(value: str, key: str) -> str:
    if not TRELLO_ID_PATTERN.fullmatch(value):
        raise ValueError(f"{key} has an invalid Trello ID format.")
    return value

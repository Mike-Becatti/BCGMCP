"""Private owner-side collection validation shared by isolated live and fixture clients."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date
import os
import re
from typing import Callable, Generic, TypeVar
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import ProxyHandler, Request, build_opener

from .client import API_URL, NoRedirects, Settings, UpstreamError, _decode_response
from .scope import locked_plan_id


@dataclass(frozen=True, slots=True, repr=False)
class Account:
    key: str
    balance: int
    on_budget: bool
    closed: bool
    kind: str | None = None


@dataclass(frozen=True, slots=True, repr=False)
class Part:
    key: str
    amount: int
    category_id: str | None
    transfer_account_id: str | None


@dataclass(frozen=True, slots=True, repr=False)
class Transaction(Part):
    account_id: str
    posted: date
    approved: bool
    cleared: str
    parts: tuple[Part, ...]
    payee_id: str | None = None
    transfer_id: str | None = None


@dataclass(frozen=True, slots=True, repr=False)
class Schedule(Part):
    account_id: str
    first: date
    next_due: date
    frequency: str
    parts: tuple[Part, ...]


T = TypeVar("T", Account, Transaction, Schedule)


@dataclass(frozen=True, slots=True, repr=False)
class Collection(Generic[T]):
    plan: str
    resource: str
    since: date | None
    knowledge: int
    rows: tuple[T, ...]


def _unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate field")
    return obj


def _key(value):
    if type(value) is not str or not re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", value):
        raise ValueError("invalid ID")
    return value


def _optional_key(value):
    return None if value is None else _key(value)


def _number(value):
    if type(value) is not int or not -(2**63) <= value < 2**63:
        raise ValueError("invalid integer")
    return value


def _flag(value):
    if type(value) is not bool:
        raise ValueError("invalid flag")
    return value


def _date(value):
    day = date.fromisoformat(value)
    if day.isoformat() != value:
        raise ValueError("invalid date")
    return day


def _scope(obj, plan):
    if type(obj) is not dict or any(obj.get(k, plan) != plan for k in ("plan_id", "budget_id")):
        raise ValueError("unexpected scope")
    for field in ("plan", "budget"):
        if field in obj and (type(obj[field]) is not dict or obj[field].get("id") != plan):
            raise ValueError("unexpected scope")


def _part(row):
    return (_key(row["id"]), _number(row["amount"]), _optional_key(row.get("category_id")),
            _optional_key(row.get("transfer_account_id")))


def _parse(row, resource, plan, seen):
    if resource == "accounts":
        return Account(row["id"], _number(row["balance"]), _flag(row["on_budget"]), _flag(row["closed"]),
                       _optional_key(row.get("type")))
    scheduled = resource == "scheduled_transactions"
    parent_field = "scheduled_transaction_id" if scheduled else "transaction_id"
    if type(row["subtransactions"]) is not list:
        raise ValueError("missing split details")
    parts = []
    for child in row["subtransactions"]:
        _scope(child, plan)
        key = _key(child["id"])
        if child[parent_field] != row["id"] or key in seen:
            raise ValueError("invalid split identity")
        seen.add(key)
        if not _flag(child["deleted"]):
            parts.append(Part(*_part(child)))
    fields = _part(row)
    if parts and (sum(p.amount for p in parts) != fields[1] or fields[3] is not None):
        raise ValueError("invalid split total")
    account = _key(row["account_id"])
    children = tuple(sorted(parts, key=lambda p: p.key))
    if scheduled:
        first, due = _date(row["date_first"]), _date(row["date_next"])
        if due < first or row["frequency"] not in (
            "never", "daily", "weekly", "everyOtherWeek", "twiceAMonth", "every4Weeks",
            "monthly", "everyOtherMonth", "every3Months", "every4Months", "twiceAYear",
            "yearly", "everyOtherYear",
        ):
            raise ValueError("invalid schedule")
        return Schedule(*fields, account, first, due, row["frequency"], children)
    if row["cleared"] not in ("cleared", "uncleared", "reconciled"):
        raise ValueError("invalid cleared status")
    return Transaction(*fields, account, _date(row["date"]), _flag(row["approved"]), row["cleared"], children,
                       _optional_key(row.get("payee_id")), _optional_key(row.get("transfer_transaction_id")))


def _merge(body, plan, resource, since, previous):
    if type(body) is not bytes or len(body) > 16 * 1024 * 1024:
        raise ValueError("invalid response size")
    envelope = _decode_response(body, object_pairs_hook=_unique_object)
    _scope(envelope, plan)
    data = envelope["data"]
    _scope(data, plan)
    knowledge = _number(data["server_knowledge"])
    if "error" in envelope or type(data[resource]) is not list or knowledge < 0:
        raise ValueError("invalid response")
    if previous and knowledge < previous.knowledge:
        raise ValueError("knowledge regressed")
    rows = {r.key: r for r in previous.rows} if previous else {}
    seen = set()
    for row in data[resource]:
        _scope(row, plan)
        key = _key(row["id"])
        if key in seen:
            raise ValueError("duplicate ID")
        seen.add(key)
        if _flag(row["deleted"]):
            rows.pop(key, None)
            continue
        item = _parse(row, resource, plan, seen)
        if since and item.posted < since:
            raise ValueError("outside import window")
        rows[key] = item
    # Check retained rows as well as the delta for conflicting split identifiers.
    if resource != "accounts":
        ids = set(rows)
        for item in rows.values():
            for part in item.parts:
                if part.key in ids:
                    raise ValueError("duplicate child")
                ids.add(part.key)
    result = Collection(plan, resource, since, knowledge, tuple(rows[k] for k in sorted(rows)))
    if previous and knowledge == previous.knowledge and result != previous:
        raise ValueError("conflicting knowledge")
    return result


class RateLimited(UpstreamError):
    pass


class AuthorizationFailed(UpstreamError):
    pass


class _Collections:
    live = False

    def _check_owner(self):
        raise NotImplementedError

    @property
    def plan(self):
        self._check_owner()
        return self._plan

    def accounts(self, previous: Collection[Account] | None = None) -> Collection[Account]:
        return self._read("accounts", None, previous)

    def transactions(self, since: date, previous: Collection[Transaction] | None = None) -> Collection[Transaction]:
        if type(since) is not date:
            raise ValueError("A fixed transaction start date is required.")
        return self._read("transactions", since, previous)

    def scheduled_transactions(self, previous: Collection[Schedule] | None = None) -> Collection[Schedule]:
        return self._read("scheduled_transactions", None, previous)

    def _read(self, resource, since, previous):
        if (type(resource) is not str or resource not in ("accounts", "transactions", "scheduled_transactions")
                or (resource == "transactions" and type(since) is not date)
                or (resource != "transactions" and since is not None)):
            raise ValueError("Invalid finance route.")
        query = {"since_date": since.isoformat()} if since else {}
        if previous is not None:
            if (type(previous) is not Collection or previous.plan != self._plan
                    or previous.resource != resource or previous.since != since or _number(previous.knowledge) < 0):
                raise ValueError("Invalid prior collection.")
            query["last_knowledge_of_server"] = previous.knowledge
        body = self._get(resource, query)
        try:
            return _merge(body, self._plan, resource, since, previous)
        except (KeyError, TypeError, ValueError, UpstreamError, RecursionError, OverflowError):
            raise UpstreamError("YNAB finance response rejected.") from None

    def _get(self, resource, query):
        self._check_owner()
        routes = ("accounts", "transactions", "scheduled_transactions", "settings", "categories")
        if (type(resource) is not str or resource not in routes or type(query) is not dict
                or set(query) - {"since_date", "last_knowledge_of_server"}
                or (resource == "transactions") != ("since_date" in query)
                or (resource in ("settings", "categories") and (not self.live or query))):
            raise ValueError("Invalid finance route.")
        if "since_date" in query:
            _date(query["since_date"])
        if "last_knowledge_of_server" in query and _number(query["last_knowledge_of_server"]) < 0:
            raise ValueError("Invalid collection cursor.")
        url = f"{self._settings.upstream_url}/plans/{self._plan}/{resource}"
        request = Request(url + ("?" + urlencode(query) if query else ""), method="GET", headers={
            "Accept": "application/json", "Authorization": "Bearer " + self._settings.pat,
        })
        try:
            status, body = self._transport(request, self._settings.timeout_seconds)
        except Exception:
            raise UpstreamError("YNAB finance transport unavailable.") from None
        if status == 429:
            raise RateLimited("YNAB rate limit reached.")
        if status in (401, 403):
            raise AuthorizationFailed("YNAB access denied.")
        if type(status) is not int or status != 200:
            raise UpstreamError("YNAB finance request failed.")
        self._check_owner()
        return body


class YnabFinanceClient(_Collections):
    """Injected transport for synthetic tests only."""

    def __init__(self, plan: str, settings: Settings, transport: Callable[[Request, float], tuple[int, bytes]]):
        self._plan = plan
        self._settings = settings
        self._transport = transport
        self._check_owner()

    def _check_owner(self):
        if os.environ.get("HOME_MCP_PROFILE") != "owner":
            raise PermissionError("Owner profile required.")
        if type(self._settings) is not Settings or self._settings.synthetic is not True:
            raise ValueError("Finance fixtures require synthetic settings.")
        self._settings.validate()
        if type(self._plan) is not str or self._plan != locked_plan_id():
            raise PermissionError("Finance plan access denied.")


def require_live(plan):
    if (os.environ.get("HOME_MCP_PROFILE") != "owner"
            or os.environ.get("HOME_MCP_FINANCE_SYNC") != "read-only"
            or os.environ.get("HOME_MCP_YNAB_SYNTHETIC") == "1"
            or os.environ.get("HOME_MCP_YNAB_TEST_URL")
            or type(plan) is not str or plan.lower() in ("last-used", "default") or plan != locked_plan_id()):
        raise PermissionError("Live finance synchronization is disabled or out of scope.")


class LiveFinanceClient(_Collections):
    """Only the owner sync worker constructs this client. No caller-supplied URL or transport."""

    live = True

    def __init__(self, plan: str, *, check_config: Callable[[], None] | None = None):
        require_live(plan)
        self._check_config = check_config
        if check_config:
            check_config()
        self._plan = plan
        self._settings = Settings.from_env()
        self._check_owner()
        self._opener = build_opener(ProxyHandler({}), NoRedirects())

    def _check_owner(self):
        require_live(self._plan)
        if self._check_config:
            self._check_config()
        settings = self._settings
        if (type(settings) is not Settings or settings.synthetic or settings.upstream_url != API_URL
                or settings.pat == "synthetic-ynab-only"):
            raise PermissionError("Invalid live finance settings.")
        settings.validate()

    def _transport(self, request, timeout):
        try:
            with self._opener.open(request, timeout=timeout) as response:
                if response.status != 200:
                    return response.status, b""
                return 200, response.read(16 * 1024 * 1024 + 1)
        except HTTPError as exc:
            exc.close()
            return exc.code, b""

    def _data(self, resource):
        body = self._get(resource, {})
        try:
            if len(body) > (1024 * 1024 if resource == "settings" else 16 * 1024 * 1024):
                raise ValueError
            envelope = _decode_response(body, object_pairs_hook=_unique_object)
            data = envelope["data"]
            _scope(envelope, self._plan)
            _scope(data, self._plan)
            if "error" in envelope:
                raise ValueError
            return data
        except (KeyError, TypeError, ValueError, UpstreamError, RecursionError, OverflowError):
            raise UpstreamError("YNAB finance response rejected.") from None

    def check_currency(self):
        data = self._data("settings")
        try:
            settings = data["settings"]
            _scope(settings, self._plan)
            currency = settings["currency_format"]
            if currency["iso_code"] != "USD" or _number(currency["decimal_digits"]) != 2:
                raise ValueError
        except (KeyError, TypeError, ValueError):
            raise UpstreamError("Plan currency could not be verified.") from None

    def selection(self, since: date, accounts: frozenset[str]):
        """Private setup only. Never store names in a ledger or infer a household rule."""
        def named(row, target):
            _scope(row, self._plan)
            key, name = _key(row["id"]), row["name"]
            if key in target or type(name) is not str or not name.strip() or len(name) > 512:
                raise ValueError
            target[key] = name
            return key

        def active(row):
            _scope(row, self._plan)
            return not any(_flag(row[field]) for field in ("deleted", "hidden", "internal"))

        self.check_currency()
        eligible, categories, groups = {}, {}, {}
        try:
            for row in self._data("accounts")["accounts"]:
                _scope(row, self._plan)
                if not _flag(row["deleted"]) and _flag(row["on_budget"]) and not _flag(row["closed"]):
                    named(row, eligible)
            if not accounts <= eligible.keys():
                raise ValueError
            for group in self._data("categories")["category_groups"]:
                if not active(group):
                    continue
                group_id = named(group, groups)
                for row in group["categories"]:
                    if active(row):
                        if row["category_group_id"] != group_id:
                            raise ValueError
                        key = named(row, categories)
                        categories[key] = {"group": groups[group_id], "name": categories[key]}
        except (KeyError, TypeError, ValueError):
            raise UpstreamError("Plan selection could not be verified.") from None
        deposits = []
        if accounts:
            deposits = [dict(account=tx.account_id, transaction=tx.key, payee=tx.payee_id, date=tx.posted.isoformat())
                        for tx in self.transactions(since).rows
                        if tx.account_id in accounts and tx.approved and tx.amount > 0
                        and not tx.parts and not tx.transfer_account_id]
        return dict(accounts=eligible, categories=categories, possible_deposits=deposits)

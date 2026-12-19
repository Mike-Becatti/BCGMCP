"""Google complete-window domain port. No authorization, credentials or real IO."""
from __future__ import annotations

from dataclasses import dataclass, replace
import re
import unicodedata
from datetime import date, datetime, time, timezone
import inspect
import json
import math
import threading
import time as clock_time
from typing import Callable, Mapping, Protocol
from urllib.parse import quote, urlencode
from uuid import UUID

from .google import HOSTS, normalize_event, resolve_calendar_zone
from .ics import local_instant
from .models import AllDaySpan, CalendarError, CalendarSource, EventFacts, Provider, QueryWindow, ZoneResolver, opaque
from .transport import ReadResponse, checked_read, validate_https


@dataclass(frozen=True, slots=True)
class WindowReadLimits:
    max_gets: int = 8
    max_pages: int = 8
    max_events: int = 2000
    max_bytes: int = 8 * 1048576
    max_page_bytes: int = 1048576
    page_size: int = 250
    total_seconds: float = 10.0
    request_timeout_seconds: float = 2.0

    def __post_init__(self):
        for name, bound in (("max_gets",8),("max_pages",8),("max_events",2000),
                            ("max_bytes",8*1048576),("max_page_bytes",1048576),("page_size",250)):
            value = getattr(self,name)
            if type(value) is not int or not 1 <= value <= bound:
                raise CalendarError("calendar.invalid_window_read_limits")
        for name,bound in (("total_seconds",10),("request_timeout_seconds",2)):
            value = getattr(self,name)
            if type(value) not in {int,float} or not math.isfinite(value) or not 0 < value <= bound:
                raise CalendarError("calendar.invalid_window_read_limits")


@dataclass(frozen=True, slots=True)
class WindowReadUsage:
    gets: int
    pages: int
    events: int  # all raw rows, including cancelled/invalid rows before failure
    bytes: int


class WindowReadBudget:
    """One shared closed-operation budget; never reset by an adapter/page/source."""

    def __init__(self, limits: WindowReadLimits = WindowReadLimits(), *, clock: Callable[[],float] = clock_time.monotonic):
        if not isinstance(limits,WindowReadLimits) or not callable(clock):
            raise CalendarError("calendar.invalid_window_read_limits")
        self.limits, self._clock = limits, clock
        self._lock = threading.RLock()
        self._last = None
        self._deadline = self._now() + limits.total_seconds
        self._gets = self._pages = self._events = self._bytes = 0
        self._reserved_bytes = 0
        self._reservations = {}

    def _now(self):
        try:
            value = self._clock()
            if type(value) not in {int,float} or not math.isfinite(value) or self._last is not None and value < self._last:
                raise ValueError
        except Exception:
            raise CalendarError("calendar.invalid_window_clock") from None
        self._last = value
        return value

    def check_deadline(self):
        with self._lock:
            remaining = self._deadline - self._now()
            if remaining <= 0:
                raise CalendarError("calendar.window_budget_exhausted")
            return remaining

    def check_request(self):
        with self._lock:
            self.check_deadline()
            if (self._gets >= self.limits.max_gets or self._pages >= self.limits.max_pages
                    or self._events >= self.limits.max_events
                    or self._bytes+self._reserved_bytes >= self.limits.max_bytes):
                raise CalendarError("calendar.window_budget_exhausted")

    def claim_request(self):
        # Called AFTER before_read: callback time consumes the same deadline.
        with self._lock:
            self.check_request()
            timeout = min(self.limits.request_timeout_seconds,self.check_deadline())
            byte_cap = min(self.limits.max_page_bytes,self.limits.max_bytes-self._bytes-self._reserved_bytes)
            permit = object()
            self._reservations[permit] = byte_cap
            self._reserved_bytes += byte_cap
            self._gets += 1
            self._pages += 1
            return timeout,byte_cap,permit

    def _release(self,permit):
        cap = self._reservations.pop(permit,None)
        if cap is None:
            raise CalendarError("calendar.invalid_window_reservation")
        self._reserved_bytes -= cap
        return cap

    def fail_request(self,permit):
        # Unknown transport consumption is charged at its entire reserved cap.
        with self._lock:
            self._bytes += self._release(permit)

    def accept_response(self, size,permit):
        with self._lock:
            if type(size) is not int or size < 0:
                raise CalendarError("calendar.invalid_window_accounting")
            cap = self._release(permit)
            self._bytes += min(size,cap)
            if size > cap:
                raise CalendarError("calendar.window_budget_exhausted")
            self.check_deadline()

    def accept_rows(self, size):
        with self._lock:
            if type(size) is not int or size < 0:
                raise CalendarError("calendar.invalid_window_accounting")
            # Already observed work remains charged even if this input is
            # malformed, over quota, or the clock/deadline now rejects it.
            self._events += size
            self.check_deadline()
            if self._events > self.limits.max_events:
                raise CalendarError("calendar.window_budget_exhausted")

    def _complete_usage(self):
        with self._lock:
            self.check_deadline()
            # Another in-flight read can consume the shared event quota. Exact
            # quota is valid for a completed window; any overrun forbids it.
            if self._events > self.limits.max_events:
                raise CalendarError("calendar.window_budget_exhausted")
            return self.usage

    @property
    def usage(self):
        with self._lock:
            return WindowReadUsage(self._gets,self._pages,self._events,self._bytes)


class WindowReadTransport(Protocol):
    def request(self, method: str, url: str, *, headers: Mapping[str,str], body: bytes | None,
                timeout_seconds: float, max_response_bytes: int) -> ReadResponse:
        """Trusted transport enforces timeout and wire/decompressed byte cap.

        No redirects/retries/logging or credential/account fallback. The injected
        transport is not a model tool and must not perform IO during construction.
        """
        ...


@dataclass(frozen=True, slots=True, repr=False)
class CompleteWindowBatch:
    source_id: UUID
    window: QueryWindow
    events: tuple[EventFacts,...]
    usage: WindowReadUsage  # aggregate shared-operation usage, not a fresh page budget

    def __post_init__(self):
        events = tuple(self.events)
        if (not isinstance(self.source_id,UUID) or not isinstance(self.window,QueryWindow)
                or not isinstance(self.usage,WindowReadUsage)
                or any(not isinstance(event,EventFacts) or event.identity.source_id != self.source_id for event in events)):
            raise CalendarError("calendar.invalid_complete_window")
        object.__setattr__(self,"events",events)


@dataclass(frozen=True, slots=True, repr=False)
class _TimedTransport:
    transport: WindowReadTransport
    timeout: float
    byte_cap: int

    def request(self,method,url,*,headers,body=None):
        return self.transport.request(method,url,headers=headers,body=body,
                                      timeout_seconds=self.timeout,max_response_bytes=self.byte_cap)


def _pairs(pairs):
    result = {}
    for key,value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _invalid_constant(value):
    raise ValueError


def _page(body,page_size,budget):
    try:
        value = json.loads(body,object_pairs_hook=_pairs,parse_constant=_invalid_constant)
    except Exception:
        raise CalendarError("calendar.invalid_window_page") from None
    # A root items array is observable even when its envelope/entries are bad.
    # Charge BEFORE schema/page-size/cursor validation and outside its catch so
    # quota/clock errors retain their category. Never truncate a parsed array.
    if isinstance(value,dict) and isinstance(value.get("items"),list):
        budget.accept_rows(len(value["items"]))
    try:
        if (not isinstance(value,dict) or value.get("kind") != "calendar#events"
                or not isinstance(value.get("items"),list) or len(value["items"]) > page_size):
            raise ValueError
        # Google may downgrade a previously usable calendar to time-only access.
        # Do not interpret the placeholder title "Busy" as an ordinary event.
        if "accessRole" in value and value["accessRole"] not in ("owner", "writer"):
            raise CalendarError("calendar.provider_access_denied")
        page = value.get("nextPageToken")
        sync = value.get("nextSyncToken")
        if "nextPageToken" in value:
            opaque(page,maximum=4096)
        if "nextSyncToken" in value:
            opaque(sync,maximum=4096)  # final response hint only; never used/stored/returned
        if page is not None and sync is not None:
            raise ValueError
        return value["items"],page
    except CalendarError:
        raise
    except Exception:
        raise CalendarError("calendar.invalid_window_page") from None


def _event_span_utc(event,source_zone):
    span = event.span
    if isinstance(span,AllDaySpan):
        return (local_instant(datetime.combine(span.start,time.min),source_zone),
                local_instant(datetime.combine(span.end,time.min),source_zone))
    return span.start,span.end


def _protected_title(title):
    """Reserve AW as a word. Missing/redacted titles cannot prove safe disclosure."""
    if not isinstance(title, str):
        return True
    normalized = unicodedata.normalize("NFKC", title).strip()
    return not normalized or bool(re.search(r"(?<![^\W_])aw(?![^\W_])", normalized, re.IGNORECASE))


class GoogleWindowReadAdapter:
    def __init__(self,source: CalendarSource,transport: WindowReadTransport,resolve_zone: ZoneResolver):
        if not isinstance(source,CalendarSource) or source.account.provider is not Provider.GOOGLE:
            raise CalendarError("calendar.provider_mismatch")
        if source.provider_calendar_id in {"primary","default","last-used"}:
            raise CalendarError("calendar.provider_alias_not_allowed")
        resolve_calendar_zone(resolve_zone,source.timezone_name)
        self._source,self._transport,self._resolve_zone = source,transport,resolve_zone

    def read_window(self,window: QueryWindow,*,budget: WindowReadBudget,
                    before_read: Callable[[],None], protect_family: bool = False) -> CompleteWindowBatch:
        if not isinstance(window,QueryWindow) or not isinstance(budget,WindowReadBudget):
            raise CalendarError("calendar.invalid_window_read")
        if not callable(before_read) or inspect.iscoroutinefunction(before_read):
            raise CalendarError("calendar.sync_before_read_required")
        # Google ignores fractional seconds in timeMin/timeMax. Reject rather
        # than promise completeness after silently narrowing an authorized window.
        if window.start.microsecond or window.end.microsecond:
            raise CalendarError("calendar.window_precision_unsupported")
        source,resolver = self._source,self._resolve_zone
        source_zone = resolve_calendar_zone(resolver,source.timezone_name)
        base = "https://www.googleapis.com/calendar/v3/calendars/" + quote(source.provider_calendar_id,safe="") + "/events"
        params = {"singleEvents":"true","timeMin":window.start.isoformat(),"timeMax":window.end.isoformat(),
                  "orderBy":"startTime","showDeleted":"false","timeZone":source.timezone_name,
                  "maxResults":str(budget.limits.page_size)}
        events,ids,occurrences,pages = [],set(),set(),set()
        last_start = None
        while True:
            items, next_page = self._fetch_page(base, params, budget, before_read)
            for item in items:
                budget.check_deadline()
                if (not isinstance(item,dict) or item.get("kind","calendar#event") != "calendar#event"
                        or not isinstance(item.get("transparency","opaque"),str)
                        or item.get("transparency","opaque") not in {"opaque","transparent"}):
                    raise CalendarError("calendar.invalid_window_event_schema")
                event = normalize_event(source,item,resolver)
                identity = event.identity
                if identity.provider_event_id in ids:
                    raise CalendarError("calendar.duplicate_window_identity")
                ids.add(identity.provider_event_id)
                if identity.series_id is not None:
                    key = (identity.series_id,type(identity.original_start),identity.original_start)
                    if key in occurrences:
                        raise CalendarError("calendar.conflicting_window_occurrence")
                    occurrences.add(key)
                if event.recurrence:
                    raise CalendarError("calendar.window_contains_master")
                if event.status == "cancelled":
                    continue
                if identity.original_start is not None and ((type(identity.original_start) is date) != isinstance(event.span,AllDaySpan)):
                    raise CalendarError("calendar.invalid_window_occurrence")
                start,end = _event_span_utc(event,source_zone)
                if not start < window.end or not end > window.start:
                    raise CalendarError("calendar.event_outside_window")
                if last_start is not None and start < last_start:
                    raise CalendarError("calendar.invalid_window_order")
                last_start = start
                events.append(event)
            if next_page is None:
                if protect_family:
                    params.pop("pageToken", None)
                    events = self._protect_events(events, base, params, budget, before_read)
                return CompleteWindowBatch(source.source_id,window,tuple(events),budget._complete_usage())
            if next_page in pages:
                raise CalendarError("calendar.invalid_window_pagination")
            pages.add(next_page)
            params["pageToken"] = next_page

    def _fetch_page(self, base, params, budget, before_read):
        budget.check_request()
        url = validate_https(base+"?"+urlencode(params),HOSTS)
        # Deliberately OUTSIDE checked_read's availability catch. Durable
        # authentication/audit exceptions must propagate as their exact objects.
        callback_result = before_read()
        if callback_result is not None:
            if inspect.iscoroutine(callback_result):
                callback_result.close()
            raise CalendarError("calendar.sync_before_read_required")
        timeout,byte_cap,permit = budget.claim_request()
        try:
            response = checked_read(_TimedTransport(self._transport,timeout,byte_cap),"GET",url,
                                    headers={"Accept":"application/json"})
        except Exception:
            budget.fail_request(permit)
            raise
        budget.accept_response(len(response.body),permit)
        if response.status in {401,403}:
            raise CalendarError("calendar.provider_access_denied")
        if response.status != 200:
            raise CalendarError("calendar.window_provider_unavailable")
        return _page(response.body, budget.limits.page_size, budget)

    def _protect_events(self, events, base, params, budget, before_read):
        # Expanded instances can have a different title/visibility from their
        # master. Read one bounded, unexpanded list for the same window, never
        # a URL derived from an event. Share the original budget and source gate.
        from .https_read import SERIES_FIELDS

        needed = {e.identity.series_id for e in events if e.identity.series_id}
        public_series = set()
        if needed:
            params = dict(params, singleEvents="false", fields=SERIES_FIELDS)
            del params["orderBy"]
            pages, seen = set(), set()
            while True:
                items, token = self._fetch_page(base, params, budget, before_read)
                for item in items:
                    budget.check_deadline()
                    if not isinstance(item, dict) or not isinstance(item.get("id"), str):
                        raise CalendarError("calendar.invalid_window_event_schema")
                    key = item["id"]
                    if key not in needed:
                        continue
                    if key in seen:
                        raise CalendarError("calendar.duplicate_window_identity")
                    seen.add(key)
                    if (isinstance(item.get("recurrence"), list) and item["recurrence"]
                            and "recurringEventId" not in item
                            and item.get("status") in ("confirmed", "tentative")
                            and item.get("visibility", "default") in ("default", "public")
                            and not _protected_title(item.get("summary"))):
                        public_series.add(key)
                if token is None:
                    break
                if token in pages:
                    raise CalendarError("calendar.invalid_window_pagination")
                pages.add(token)
                params["pageToken"] = token

        # A missing master, e.g. a moved exception, is private. Never lower a
        # provider privacy classification or treat an exception as authorization.
        return [replace(e, provider_private=True)
                if _protected_title(e.title) or (e.identity.series_id and e.identity.series_id not in public_series)
                else e for e in events]

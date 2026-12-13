"""Bounded source-observed Today evidence. No policy, persistence, or scheduler."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
import hashlib
import json
import math
import time as clock_time
from typing import Callable
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ...todoist import TodoistActivityEventFacts


SAFE_HISTORY_REASONS = frozenset({"budget_exhausted", "history_unavailable", "incomplete_history",
                                  "invalid_history", "reversal", "resource_changed"})


class RoutineHistoryError(ValueError):
    def __init__(self, reason_code: str):
        self.reason_code = reason_code if reason_code in SAFE_HISTORY_REASONS else "invalid_history"
        super().__init__(self.reason_code)


class RoutineCalendarError(ValueError):
    def __init__(self, reason_code: str):
        self.reason_code = reason_code if reason_code in {
            "invalid_calendar_timezone", "calendar_timezone_unavailable"} else "invalid_calendar_timezone"
        super().__init__(self.reason_code)


def _load_zone(name):
    if not isinstance(name, str) or not name or len(name) > 128:
        raise RoutineCalendarError("invalid_calendar_timezone")
    try:
        return ZoneInfo(name)
    except ZoneInfoNotFoundError:
        try:
            ZoneInfo("UTC")
        except ZoneInfoNotFoundError:
            raise RoutineCalendarError("calendar_timezone_unavailable") from None
        raise RoutineCalendarError("invalid_calendar_timezone") from None
    except (ValueError, TypeError):
        raise RoutineCalendarError("invalid_calendar_timezone") from None


def _utc(value):
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("tasks.invalid_routine_day")
    return value.astimezone(timezone.utc)


@dataclass(frozen=True, slots=True)
class RoutineDayWindow:
    local_date: date
    timezone_name: str
    start_utc: datetime
    end_utc: datetime
    observed_at_utc: datetime

    def __post_init__(self):
        if type(self.local_date) is not date or not isinstance(self.timezone_name, str):
            raise ValueError("tasks.invalid_routine_day")
        try:
            zone = _load_zone(self.timezone_name)
            start = datetime.combine(self.local_date, time.min, zone).astimezone(timezone.utc)
            end = datetime.combine(self.local_date + timedelta(days=1), time.min, zone).astimezone(timezone.utc)
            for name in ("start_utc", "end_utc", "observed_at_utc"):
                object.__setattr__(self, name, _utc(getattr(self, name)))
            if (self.start_utc != start or self.end_utc != end
                    or not start <= self.observed_at_utc < end):
                raise ValueError
        except RoutineCalendarError:
            raise
        except Exception:
            raise ValueError("tasks.invalid_routine_day") from None

    @property
    def query_end_utc(self) -> datetime:
        return self.observed_at_utc


def make_routine_day_window(*, now: datetime, timezone_name: str) -> RoutineDayWindow:
    try:
        now = _utc(now)
        zone = _load_zone(timezone_name)
        today = now.astimezone(zone).date()
        return RoutineDayWindow(today, timezone_name,
            datetime.combine(today, time.min, zone).astimezone(timezone.utc),
            datetime.combine(today + timedelta(days=1), time.min, zone).astimezone(timezone.utc), now)
    except RoutineCalendarError:
        raise
    except Exception:
        raise ValueError("tasks.invalid_routine_day") from None


@dataclass(frozen=True, slots=True)
class RoutineDayEvidence:
    task_id: str
    state: str
    window: RoutineDayWindow
    completed_at_utc: datetime | None
    reason_code: str | None
    evidence_digest: str


def reduce_today_activity(task_id: str, window: RoutineDayWindow,
                          events: tuple[TodoistActivityEventFacts, ...], *, exhausted: bool,
                          failure_reason: str | None = None) -> RoutineDayEvidence:
    """No record means no record observed, never linearizable physical absence."""
    reason = failure_reason if failure_reason in SAFE_HISTORY_REASONS else (
        "invalid_history" if failure_reason is not None else None)
    normalized, identified, projects = set(), {}, set()
    try:
        for event in events:
            if (not isinstance(event, TodoistActivityEventFacts) or event.task_id != task_id
                    or not window.start_utc <= event.occurred_at_utc < window.query_end_utc):
                raise ValueError
            item = (event.task_id, event.project_id, event.event_type, event.occurred_at_utc.isoformat())
            projects.add(event.project_id)
            if event.event_id is not None:
                if event.event_id in identified and identified[event.event_id] != item:
                    raise ValueError
                identified[event.event_id] = item
            normalized.add(item)
        if len(projects) > 1:
            raise ValueError
    except Exception:
        reason = "invalid_history"
    if reason is None and not exhausted:
        reason = "incomplete_history"
    if reason is None and any(item[2] == "uncompleted" for item in normalized):
        reason = "reversal"
    completed = sorted(item[3] for item in normalized if item[2] == "completed")
    state = "unknown" if reason else "completed" if completed else "not_completed"
    completed_at = datetime.fromisoformat(completed[-1]) if state == "completed" else None
    digest = hashlib.sha256(b"bcgmcp-routine-day-evidence-v1\0" + json.dumps({
        "task_id": task_id, "day": window.local_date.isoformat(), "timezone": window.timezone_name,
        "as_of": window.observed_at_utc.isoformat(), "state": state, "reason": reason,
        "events": sorted(normalized), "identified": sorted(identified.items()),
    }, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return RoutineDayEvidence(task_id, state, window, completed_at, reason, digest)


@dataclass(frozen=True, slots=True)
class RoutineHistoryLimits:
    max_gets: int = 32
    max_pages_per_task: int = 2
    page_size: int = 200
    total_seconds: float = 5.0
    request_timeout_seconds: float = 2.0

    def __post_init__(self):
        for name, maximum in (("max_gets", 32), ("max_pages_per_task", 2), ("page_size", 200)):
            value = getattr(self, name)
            if type(value) is not int or not 1 <= value <= maximum:
                raise ValueError("tasks.invalid_history_limits")
        for name, maximum in (("total_seconds", 5), ("request_timeout_seconds", 2)):
            value = getattr(self, name)
            if (isinstance(value, bool) or not isinstance(value, (float, int))
                    or not math.isfinite(value) or not 0 < value <= maximum):
                raise ValueError("tasks.invalid_history_limits")


class RoutineHistoryReadBudget:
    """One request's admission budget; socket timeout is not a process deadline."""
    def __init__(self, limits: RoutineHistoryLimits | None = None, *,
                 clock: Callable[[], float] = clock_time.monotonic):
        if limits is not None and not isinstance(limits, RoutineHistoryLimits):
            raise ValueError("tasks.invalid_history_limits")
        self.limits = limits or RoutineHistoryLimits()
        self._clock = clock
        self._deadline = clock() + self.limits.total_seconds
        self.gets_reserved = 0
        self._pages: dict[str, int] = {}

    def remaining_timeout(self) -> float:
        remaining = self._deadline - self._clock()
        if not math.isfinite(remaining) or remaining <= 0:
            raise RoutineHistoryError("budget_exhausted")
        return min(self.limits.request_timeout_seconds, remaining)

    def claim_page(self, task_id: str) -> float:
        timeout = self.remaining_timeout()
        if self._pages.get(task_id, 0) >= self.limits.max_pages_per_task:
            raise RoutineHistoryError("incomplete_history")
        if self.gets_reserved >= self.limits.max_gets:
            raise RoutineHistoryError("budget_exhausted")
        self.gets_reserved += 1
        self._pages[task_id] = self._pages.get(task_id, 0) + 1
        return timeout

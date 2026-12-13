"""Pure, explicit civil Day/Week boundaries; no clock, source or authority."""
from __future__ import annotations

from datetime import date, datetime, time, timedelta, timezone
from enum import Enum
import re

from .google import resolve_calendar_zone
from .models import CalendarError, QueryWindow, ZoneResolver


class WindowKind(str, Enum):
    DAY = "day"
    WEEK = "week"


def _midnight(day: date, zone) -> datetime:
    wall = datetime.combine(day, time.min)
    candidates = set()
    failure = None
    try:
        for fold in (0, 1):
            local = wall.replace(tzinfo=zone, fold=fold)
            if local.utcoffset() is None:
                raise ValueError
            instant = local.astimezone(timezone.utc)
            back = instant.astimezone(zone)
            if back.utcoffset() is None:
                raise ValueError
            if back.replace(tzinfo=None) == wall:
                candidates.add(instant)
    except OverflowError:
        failure = "calendar.window_date_out_of_range"
    except Exception:
        failure = "calendar.invalid_timezone"
    if failure is not None:
        raise CalendarError(failure) from None
    if not candidates:
        raise CalendarError("calendar.nonexistent_window_midnight")
    if len(candidates) != 1:
        raise CalendarError("calendar.ambiguous_window_midnight")
    return candidates.pop()


def civil_query_window(*, chosen_date: date, kind: WindowKind, timezone_name: str,
                       week_start: int, resolve_zone: ZoneResolver) -> QueryWindow:
    """Return [local-midnight start, exclusive local-midnight end) as UTC.

    week_start is always explicit: 0 Monday through 6 Sunday, including DAY.
    A trusted resolver supplies the exact keyed tzinfo; this function loads no
    database, infers no timezone/date, and grants no source/event permission.
    """
    if (type(chosen_date) is not date or not isinstance(kind, WindowKind)
            or type(week_start) is not int or not 0 <= week_start <= 6):
        raise CalendarError("calendar.invalid_civil_window")
    if (type(timezone_name) is not str or not 1 <= len(timezone_name) <= 128
            or not re.fullmatch(r"[A-Za-z0-9_+\-]+(?:/[A-Za-z0-9_+\-]+)*", timezone_name)
            or timezone_name in {"localtime", "posixrules"} or not callable(resolve_zone)):
        raise CalendarError("calendar.invalid_timezone")
    # Reuse the public Calendar resolver adapter, including explicit missing-data
    # errors. No Task-private helper or second database loader is involved.
    zone = resolve_calendar_zone(resolve_zone, timezone_name)
    valid_key = False
    try:
        valid_key = type(zone.key) is str and zone.key == timezone_name
    except Exception:
        pass
    if not valid_key:
        raise CalendarError("calendar.invalid_timezone")
    start_day = end_day = None
    try:
        offset = (chosen_date.weekday() - week_start) % 7 if kind is WindowKind.WEEK else 0
        start_day = chosen_date - timedelta(days=offset)
        end_day = start_day + timedelta(days=7 if kind is WindowKind.WEEK else 1)
    except OverflowError:
        pass
    if start_day is None or end_day is None:
        raise CalendarError("calendar.window_date_out_of_range")
    return QueryWindow(_midnight(start_day, zone), _midnight(end_day, zone))

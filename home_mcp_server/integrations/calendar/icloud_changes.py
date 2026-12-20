"""Build single-event iCalendar changes. No credentials, network or authorization here."""
from __future__ import annotations

from datetime import date, datetime, timezone
import re
from uuid import UUID

from .ics import local_instant
from .models import CalendarError
from .window_read import _protected_title


def _text(title):
    from icalendar.parser import Contentline, Parameters
    from icalendar.prop import vText

    if (not isinstance(title, str) or not 1 <= len(title) <= 256 or title.strip() != title
            or any(ord(c) < 32 or ord(c) == 127 for c in title) or _protected_title(title)):
        raise CalendarError("calendar.invalid_title")
    return Contentline.from_parts("SUMMARY", Parameters(), vText(title)).to_ical()


def _times(start, end, zone):
    """Local civil dates (exclusive end) or local minute precision. Reject DST ambiguity."""
    def parse(value):
        if re.fullmatch(r"\d{4}-\d\d-\d\d", value):
            return date.fromisoformat(value), ";VALUE=DATE:" + value.replace("-", "")
        if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d", value):
            raise CalendarError("calendar.invalid_local_time")
        wall = datetime.fromisoformat(value)
        instant = local_instant(wall, zone)
        if wall.replace(tzinfo=zone, fold=1).astimezone(timezone.utc) != instant:
            raise CalendarError("calendar.ambiguous_local_time")
        return instant, instant.strftime(":%Y%m%dT%H%M%SZ")

    first, start_line = parse(start)
    last, end_line = parse(end)
    if type(first) is not type(last) or first >= last:
        raise CalendarError("calendar.invalid_dates")
    return {"DTSTART": ("DTSTART" + start_line).encode(), "DTEND": ("DTEND" + end_line).encode()}


def new_event(uid: UUID, fields, zone, stamp):
    lines = _times(fields["start"], fields["end"], zone)
    return b"\r\n".join((b"BEGIN:VCALENDAR", b"VERSION:2.0", b"PRODID:-//BCG Home//Calendar//EN",
                         b"BEGIN:VEVENT", f"UID:{uid}".encode(), f"DTSTAMP:{stamp}".encode(),
                         lines["DTSTART"], lines["DTEND"], _text(fields["title"]),
                         b"END:VEVENT", b"END:VCALENDAR", b""))


def change_event(document, fields, zone, stamp, *, delete=False):
    """Patch only known properties of one already parsed resource. Keep original folded lines."""
    if len(document.events) != 1:
        raise CalendarError("calendar.series_requires_scope")
    event, = document.events
    if (event.rule or event.exdates or event.rdates or event.facts.provider_private
            or _protected_title(event.facts.title) or event.facts.status == "cancelled"):
        raise CalendarError("calendar.event_not_editable")
    changes = {}
    if "title" in fields:
        changes["SUMMARY"] = _text(fields["title"])
    if "start" in fields or "end" in fields:
        changes.update(_times(fields["start"], fields["end"], zone))
    if not changes and not delete:
        raise CalendarError("calendar.empty_edit")
    if not document.raw_ics.endswith(b"\r\n") or b"\n" in document.raw_ics.replace(b"\r\n", b""):
        raise CalendarError("calendar.unsupported_resource")
    # Group folded lines, leaving unknown properties and subcomponents byte-for-byte intact.
    groups = re.split(br"\r\n(?![ \t])", document.raw_ics)
    stack = []
    for i, group in enumerate(groups):
        line = re.sub(br"\r\n[ \t]", b"", group)
        head, _, value = line.partition(b":")
        key = head.split(b";", 1)[0].decode("ascii").upper()
        if key in {"METHOD", "ORGANIZER", "ATTENDEE", "RECURRENCE-ID", "RRULE", "EXRULE",
                   "RDATE", "EXDATE", "DURATION", "REQUEST-STATUS"} and "VTIMEZONE" not in stack:
            raise CalendarError("calendar.scheduling_or_series_unsupported")
        if key == "BEGIN":
            stack.append(value.decode("ascii").upper())
        elif key == "END":
            stack.pop()
        elif stack == ["VCALENDAR", "VEVENT"]:
            if key in changes:
                groups[i] = changes.pop(key)
            elif key in {"DTSTAMP", "LAST-MODIFIED"}:
                groups[i] = f"{key}:{stamp}".encode()
    if changes:
        raise CalendarError("calendar.unsupported_resource")
    return None if delete else b"\r\n".join(groups)

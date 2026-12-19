"""Calendar shortcut for clients that still send schedule questions to /api/chat."""
from datetime import date, datetime, timedelta
import re
from zoneinfo import ZoneInfo

from fastapi import HTTPException

from .source_reads import CalendarRead, SourceReads, SourceView

_PERIOD = r"(today|tomorrow|this week|next week)"
_QUESTIONS = (
    rf"(?:what (?:does|will)|how (?:does|will)) {_PERIOD} look(?: like)?(?: for (?:me|us))?",
    rf"(?:what (?:events? )?do (?:i|we) have(?: scheduled)?|what(?:'s|s| is) on (?:my|our|the) calendar|(?:show me )?(?:my )?(?:agenda|calendar|schedule)) (?:for )?{_PERIOD}",
    rf"(?:what about |how about |and |show me )?{_PERIOD}",
)


def calendar_period(message: str, previous: str | None) -> str | None:
    words = " ".join(message.casefold().replace("’", "'").split()).rstrip("?.! ")
    if words in {"calendar", "my calendar", "our calendar", "the calendar"}:
        return previous or "today"
    for pattern in _QUESTIONS:
        match = re.fullmatch(pattern, words)
        if match:
            return match[1]
    return None


def _unavailable() -> HTTPException:
    return HTTPException(503, "Could not verify the schedule. Open Calendar to try again.",
                         headers={"Cache-Control": "no-store"})


async def schedule_summary(reader: SourceReads, request, actor, period: str) -> str:
    # Use the same allowlisted source operations and session checks as Calendar.
    view = SourceView.model_validate_json((await reader.read(request, expected_actor=actor)).body)
    if not view.sources:
        return "No calendar is available to this account."
    if len(view.sources) != 1:
        return "Open Calendar to select a calendar."
    source = view.sources[0]
    kind = "week" if period.endswith("week") else "day"
    if kind not in source.supported_window_kinds or "summary" not in source.supported_ceilings:
        return "Open Calendar to choose an available view."
    chosen = date.fromisoformat(source.today) + timedelta(days={"tomorrow": 1, "next week": 7}.get(period, 0))
    response = await reader.read(request, source_id=source.id, chosen_date=chosen.isoformat(),
                                 kind=kind, ceiling="summary", expected_actor=actor)
    agenda = CalendarRead.model_validate_json(response.body)
    zone = ZoneInfo(source.calendar_timezone)
    start = datetime.fromisoformat(agenda.window.start).astimezone(zone).date()
    end = datetime.fromisoformat(agenda.window.end).astimezone(zone).date()
    expected = chosen if kind == "day" else chosen - timedelta(days=(chosen.isoweekday() - source.week_start) % 7)
    if (agenda.calendar_timezone != source.calendar_timezone or start != expected
            or (end - start).days != (1 if kind == "day" else 7)):
        raise _unavailable()
    label = start.strftime("%a, %b %d")
    if kind == "week":
        label += " to " + (end - timedelta(days=1)).strftime("%a, %b %d")
    if not agenda.items:
        return f"No events on your calendar for {label}."
    rows = []
    for item in agenda.items:
        span = item.span
        if span.kind == "date":
            day = date.fromisoformat(span.start)
            when = "All day"
        else:
            local = datetime.fromisoformat(span.start).astimezone(zone)
            day = local.date()
            when = "Ongoing" if day < start else local.strftime("%I:%M %p").lstrip("0")
        visible = max(start, day)
        prefix = visible.strftime("%a, %b %d · ") if kind == "week" else ""
        title = "Busy" if item.projection == "freebusy" else " ".join((item.title or "").split()) or "Untitled event"
        rows.append((visible, span.start, f"{prefix}{when} — {title}"))
    lines = [f"{label} · {source.calendar_timezone}", *(line for _, _, line in sorted(rows)[:25])]
    if len(rows) > 25:
        lines.append("Open Calendar for the remaining events.")
    return "\n".join(lines)

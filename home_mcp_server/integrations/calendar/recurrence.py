"""Finite work and output budgets around dateutil's trusted rule implementation."""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import date, datetime, time, timedelta, timezone

from .google import resolve_calendar_zone
from .ics import IcsDocument, IcsEvent, local_instant
from .models import AllDaySpan, CalendarError, CalendarSource, EventIdentity, QueryWindow, TimedSpan, ZoneResolver


@dataclass(frozen=True, slots=True)
class ExpansionLimits:
    max_instances: int = 2000
    max_work: int = 50000
    max_anchor_days: int = 3660

    def __post_init__(self):
        for key, ceiling in (("max_instances", 2000), ("max_work", 50000), ("max_anchor_days", 3660)):
            value = getattr(self, key)
            if type(value) is not int or not 1 <= value <= ceiling:
                raise CalendarError("calendar.invalid_expansion_limits")


_WEEKDAYS = ("MO", "TU", "WE", "TH", "FR", "SA", "SU")


def _weekly_period_starts(first_ordinal, periods, interval):
    for index in range(periods):
        yield first_ordinal + index * 7 * interval


def _weekly_position(ordinal, anchor):
    # The containing first week can precede DTSTART (or date.min). Such slots
    # are still admitted candidate checks, but never occurrences or COUNT units.
    if ordinal < anchor.date().toordinal() or ordinal > date.max.toordinal():
        return None
    return datetime.combine(date.fromordinal(ordinal), anchor.replace(tzinfo=None).time())


def _weekly_byday_values(anchor, anchor_cutoff, upper, period_upper, zone,
                         all_day, weekdays, week_start, interval, count, limits, budget):
    first = anchor.date().toordinal() - (anchor.weekday() - week_start) % 7
    offsets = tuple(sorted((weekday - week_start) % 7 for weekday in weekdays))
    periods = (period_upper.date().toordinal() - first) // (7 * interval) + 1
    work = periods * (1 + len(offsets))  # physical weeks plus candidate checks
    if work > budget[0]:
        raise CalendarError("calendar.recurrence_work_budget")
    budget[0] -= work
    yielded = 0
    for first_day in _weekly_period_starts(first, periods, interval):
        for offset in offsets:
            if count is not None and yielded >= count:
                return
            value = _weekly_position(first_day + offset, anchor)
            if value is None:
                continue
            if all_day:
                if value < anchor_cutoff or value > upper:
                    continue
                instant = value.date()
            else:
                try:
                    instant = local_instant(value, zone)
                except CalendarError as exc:
                    if str(exc) == "calendar.nonexistent_local_time":
                        continue
                    raise
                if instant < anchor_cutoff or instant > upper:
                    continue
            if yielded >= limits.max_instances:
                raise CalendarError("calendar.recurrence_instance_budget")
            yielded += 1
            yield instant
            if count is not None and yielded >= count:
                return


def _rule_values(event, window, zone, limits, budget):
    from icalendar import vRecur
    from dateutil.rrule import rrulestr

    try:
        rule = vRecur.from_ical(event.rule.decode("utf-8"))
    except Exception:
        raise CalendarError("calendar.invalid_recurrence_rule") from None
    # dateutil checks UNTIL only after finding a candidate. Never send
    # filtering selectors to it: no-candidate scans cannot be stopped
    # by UNTIL or an output counter. This subset generates one dense position
    # per period, permitting an exact precomputed period/count budget.
    # WEEKLY nonordinal BYDAY uses a separate finite candidate path below.
    allowed = {"FREQ", "INTERVAL", "COUNT", "UNTIL", "WKST", "BYDAY"}
    if set(rule) - allowed or rule.get("FREQ") not in (["DAILY"], ["WEEKLY"], ["MONTHLY"], ["YEARLY"]):
        raise CalendarError("calendar.unsupported_recurrence_rule")
    for key in ("FREQ", "INTERVAL", "COUNT", "UNTIL", "WKST"):
        if key in rule and len(rule[key]) != 1:
            raise CalendarError("calendar.unsupported_recurrence_rule")
    interval = rule.get("INTERVAL", [1])[0]
    if not isinstance(interval, int) or isinstance(interval, bool) or not 1 <= interval <= 3660:
        raise CalendarError("calendar.recurrence_work_budget")
    count = rule.pop("COUNT", [None])[0]
    if count is not None and (not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= limits.max_instances):
        raise CalendarError("calendar.recurrence_instance_budget")
    if count is not None and "UNTIL" in rule:
        raise CalendarError("calendar.unsupported_recurrence_rule")
    if rule.get("WKST", ["MO"])[0] not in {"MO", "TU", "WE", "TH", "FR", "SA", "SU"}:
        raise CalendarError("calendar.unsupported_recurrence_rule")
    rule.setdefault("WKST", ["MO"])  # RFC default, independent of host calendar settings
    weekdays = None
    if "BYDAY" in rule:
        tokens = tuple(map(str, rule["BYDAY"]))
        if (rule["FREQ"] != ["WEEKLY"] or not 1 <= len(tokens) <= 7
                or len(set(tokens)) != len(tokens) or any(token not in _WEEKDAYS for token in tokens)):
            raise CalendarError("calendar.unsupported_recurrence_rule")
        weekdays = tuple(_WEEKDAYS.index(token) for token in tokens)
    all_day = isinstance(event.facts.span, AllDaySpan)
    anchor = datetime.combine(event.start_wall, time.min) if all_day else event.start_wall.replace(tzinfo=zone)
    if weekdays is not None and anchor.weekday() not in weekdays:
        # RFC DTSTART should match its recurrence pattern; do not invent COUNT
        # semantics for an inconsistent seed plus a different BYDAY pattern.
        raise CalendarError("calendar.unsupported_weekly_start")
    # Local dates determine physical recurrence periods, but every TIMED
    # ordering decision uses UTC. Same-ZoneInfo datetime comparisons otherwise
    # compare wall clocks and ignore fold (01:30 fold0 < 01:15 fold1 in UTC).
    anchor_cutoff = anchor if all_day else anchor.astimezone(timezone.utc)
    upper = window.end.astimezone(zone).replace(tzinfo=None) if all_day else window.end.astimezone(timezone.utc)
    period_upper = upper if all_day else upper.astimezone(zone)
    frequency = rule["FREQ"][0]
    if (frequency == "MONTHLY" and anchor.day > 28
            or frequency == "YEARLY" and anchor.month == 2 and anchor.day == 29):
        raise CalendarError("calendar.unsupported_sparse_recurrence")
    days = max(0, (period_upper.date() - anchor.date()).days) + 1
    if days > limits.max_anchor_days:
        raise CalendarError("calendar.recurrence_work_budget")
    until = rule.get("UNTIL", [None])[0]
    if until is not None:
        if all_day:
            if type(until) is not date:
                raise CalendarError("calendar.mixed_date_types")
            upper = min(upper, datetime.combine(until, time.max))
        else:
            if not isinstance(until, datetime) or until.tzinfo is None:
                raise CalendarError("calendar.unsupported_recurrence_rule")
            upper = min(upper, until.astimezone(timezone.utc))
    if upper < anchor_cutoff:
        return
    period_upper = upper if all_day else upper.astimezone(zone)
    if weekdays is not None:
        yield from _weekly_byday_values(anchor, anchor_cutoff, upper, period_upper, zone,
                                        all_day, weekdays, _WEEKDAYS.index(str(rule["WKST"][0])),
                                        interval, count, limits, budget)
        return
    if frequency == "DAILY":
        periods = (period_upper.date() - anchor.date()).days // interval + 1
    elif frequency == "WEEKLY":
        periods = (period_upper.date() - anchor.date()).days // (7 * interval) + 1
    elif frequency == "MONTHLY":
        periods = ((period_upper.year - anchor.year) * 12 + period_upper.month - anchor.month) // interval + 1
    else:
        periods = (period_upper.year - anchor.year) // interval + 1
    if periods > budget[0]:
        raise CalendarError("calendar.recurrence_work_budget")
    budget[0] -= periods
    rule.pop("UNTIL", None)
    rule["COUNT"] = [periods]
    # Exactly `periods` next() calls, no exhaustion/lookahead request. Every
    # accepted frequency/anchor yields a candidate each internal period. COUNT
    # sent to dateutil counts raw dense positions; original COUNT is applied
    # below after rejecting nonexistent local times, before requesting more.
    try:
        iterator = iter(rrulestr(vRecur(rule).to_ical().decode(), dtstart=anchor, cache=False))
    except Exception:
        raise CalendarError("calendar.invalid_recurrence_rule") from None
    yielded = 0
    for _ in range(periods):
        if count is not None and yielded >= count:
            return
        if yielded >= limits.max_instances:
            raise CalendarError("calendar.recurrence_instance_budget")
        value = next(iterator)
        if all_day:
            if value > upper:
                return
            instant = value.date()
        else:
            try:
                instant = local_instant(value.replace(tzinfo=None), zone)
            except CalendarError as exc:
                if str(exc) == "calendar.nonexistent_local_time":
                    continue
                raise
            if instant > upper:
                return
        yielded += 1
        yield instant


def _expand_document(document: IcsDocument, source: CalendarSource, window: QueryWindow,
                    resolve_zone: ZoneResolver, limits: ExpansionLimits = ExpansionLimits()):
    if document.source_id != source.source_id:
        raise CalendarError("calendar.source_mismatch")
    source_zone = resolve_calendar_zone(resolve_zone, source.timezone_name)
    result, count, budget = [], 0, [limits.max_work]
    overrides = {event.facts.identity.original_start: event for event in document.events
                 if event.facts.identity.series_id is not None}
    master = next(event for event in document.events if event.facts.identity.series_id is None)

    def append(event):
        nonlocal count
        facts = event.facts
        if facts.status == "cancelled" or facts.span is None:
            return
        span = facts.span
        if isinstance(span, AllDaySpan):
            start = local_instant(datetime.combine(span.start, time.min), source_zone)
            end = local_instant(datetime.combine(span.end, time.min), source_zone)
        else:
            start, end = span.start.astimezone(timezone.utc), span.end.astimezone(timezone.utc)
        if start < window.end and end > window.start:
            count += 1
            if count > limits.max_instances:
                raise CalendarError("calendar.recurrence_instance_budget")
            result.append(event)

    if master.facts.status != "cancelled":
        recurring = master.rule is not None or bool(master.rdates) or bool(master.exdates) or bool(overrides)
        if not recurring:
            append(master)
        else:
            span = master.facts.span
            all_day = isinstance(span, AllDaySpan)
            zone = resolve_calendar_zone(resolve_zone, master.timezone_name)
            anchor = span.start
            dates = {anchor, *master.rdates}
            if master.rule is not None:
                for value in _rule_values(master, window, zone, limits, budget):
                    dates.add(value)
                    if len(dates) > limits.max_instances:
                        raise CalendarError("calendar.recurrence_instance_budget")
            dates.difference_update(master.exdates)
            for original in sorted(dates):
                if original in overrides:
                    continue
                if all_day:
                    new_span = AllDaySpan(original, original + (span.end - span.start))
                    wall_start, wall_end = new_span.start, new_span.end
                else:
                    wall_start = original.astimezone(zone).replace(tzinfo=None)
                    end = original + (span.end - span.start)
                    new_span = TimedSpan(original, end, master.timezone_name)
                    wall_end = end.astimezone(zone).replace(tzinfo=None)
                suffix = "#" + ("date:" if all_day else "time:") + original.isoformat()
                identity = EventIdentity(source.source_id, document.resource_id + suffix,
                                         master.facts.identity.uid, document.resource_id, original)
                append(replace(master, facts=replace(master.facts, identity=identity, span=new_span, recurrence=()),
                               start_wall=wall_start, end_wall=wall_end, rule=None, rdates=(), exdates=()))
        # Moved-in exceptions are included even when original start lies outside
        # the requested window. Cancelled instances suppress their original slot.
        for override in overrides.values():
            append(override)
    return tuple(sorted(result, key=lambda event: (str(event.facts.span.start), str(event.facts.identity.event_id))))


def expand_document(document: IcsDocument, source: CalendarSource, window: QueryWindow,
                    resolve_zone: ZoneResolver, limits: ExpansionLimits = ExpansionLimits()):
    try:
        return _expand_document(document, source, window, resolve_zone, limits)
    except CalendarError:
        raise
    except Exception:
        raise CalendarError("calendar.invalid_recurrence_data") from None

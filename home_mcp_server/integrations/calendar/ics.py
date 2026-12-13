"""Bounded RFC5545 parsing using icalendar, with trusted timezone resolution.

Raw bytes remain the round-trip authority. Embedded VTIMEZONE definitions are
preserved but never interpreted; only resolver-known TZIDs are accepted.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import date, datetime, timedelta, timezone
from uuid import UUID

from .google import resolve_calendar_zone
from .models import (
    AllDaySpan, CalendarError, CalendarSource, EventFacts, EventIdentity,
    TimedSpan, ZoneResolver, opaque,
)


@dataclass(frozen=True, slots=True, repr=False)
class IcsEvent:
    facts: EventFacts
    start_wall: date | datetime | None
    end_wall: date | datetime | None
    timezone_name: str
    rule: bytes | None
    rdates: tuple[date | datetime, ...]
    exdates: tuple[date | datetime, ...]
    raw_component: bytes
    explicit_transparency: bool = False


@dataclass(frozen=True, slots=True, repr=False)
class IcsDocument:
    source_id: UUID
    resource_id: str
    etag: str
    raw_ics: bytes
    events: tuple[IcsEvent, ...]
    embedded_tzids: tuple[str, ...]

    def roundtrip_bytes(self) -> bytes:
        """Exact original provider bytes, including unknown properties and alarms."""
        return self.raw_ics


def _sanitized_input(raw: bytes, resolve_zone: ZoneResolver):
    from icalendar.parser import Contentlines

    if not isinstance(raw, bytes) or not raw or len(raw) > 1048576 or b"\x00" in raw:
        raise CalendarError("calendar.ics_input_budget")
    try:
        text = raw.decode("utf-8-sig")
        # Bound physical lines before unfolding; use library grammar afterwards.
        if len(text.splitlines()) > 12000:
            raise CalendarError("calendar.ics_input_budget")
        lines = Contentlines.from_ical(text)
        stack, output, tzids = [], [], []
        components, tzid, outer_count = 0, None, 0
        for index, line in enumerate(lines):
            if index >= 10000 or len(line) > 65536:
                raise CalendarError("calendar.ics_input_budget")
            if not line:
                continue
            name, params, value = line.parts()
            name = name.upper()
            if name in {"BEGIN", "END"} and params:
                raise CalendarError("calendar.invalid_component_tree")
            if "TZID" in params and "VTIMEZONE" not in stack:
                # Validate before icalendar can resolve an arbitrary provider TZID.
                resolve_calendar_zone(resolve_zone, str(params["TZID"]))
            if name == "BEGIN":
                component = value.upper()
                if component not in {"VCALENDAR", "VEVENT", "VALARM", "VTIMEZONE", "STANDARD", "DAYLIGHT"}:
                    raise CalendarError("calendar.unsupported_component")
                parent = stack[-1] if stack else None
                allowed = {None: {"VCALENDAR"}, "VCALENDAR": {"VEVENT", "VTIMEZONE"},
                           "VEVENT": {"VALARM"}, "VTIMEZONE": {"STANDARD", "DAYLIGHT"}}
                if component not in allowed.get(parent, set()):
                    raise CalendarError("calendar.invalid_component_tree")
                components += 1
                if components > 1000 or len(stack) >= 8:
                    raise CalendarError("calendar.ics_component_budget")
                stack.append(component)
                if component == "VCALENDAR":
                    outer_count += 1
                if component == "VTIMEZONE":
                    tzid = None
                if "VTIMEZONE" not in stack:
                    output.append(str(line))
            elif name == "END":
                if not stack or stack[-1] != value.upper():
                    raise CalendarError("calendar.invalid_component_tree")
                if stack[-1] == "VTIMEZONE":
                    if tzid is None:
                        raise CalendarError("calendar.invalid_timezone")
                    resolve_calendar_zone(resolve_zone, tzid)
                    tzids.append(tzid)
                if "VTIMEZONE" not in stack:
                    output.append(str(line))
                stack.pop()
            else:
                if not stack:
                    raise CalendarError("calendar.invalid_component_tree")
                if stack[-1] == "VTIMEZONE" and name == "TZID":
                    if tzid is not None:
                        raise CalendarError("calendar.invalid_timezone")
                    tzid = opaque(value, maximum=128)
                if "VTIMEZONE" not in stack:
                    output.append(str(line))
        if stack or outer_count != 1:
            raise CalendarError("calendar.invalid_component_tree")
        return ("\r\n".join(output) + "\r\n").encode(), tuple(tzids)
    except CalendarError:
        raise
    except Exception:
        raise CalendarError("calendar.invalid_ics") from None


def local_instant(wall: datetime, zone) -> datetime:
    """RFC first fold; reject nonexistent explicit times, skip them in expansion."""
    candidate = wall.replace(tzinfo=zone, fold=0)
    instant = candidate.astimezone(timezone.utc)
    if instant.astimezone(zone).replace(tzinfo=None) != wall.replace(tzinfo=None):
        raise CalendarError("calendar.nonexistent_local_time")
    return instant


def _property_time(prop, source: CalendarSource, resolve_zone: ZoneResolver):
    value = prop.dt
    if type(value) is date:
        if prop.params.get("TZID") is not None:
            raise CalendarError("calendar.invalid_timezone")
        return value, source.timezone_name, value
    if not isinstance(value, datetime):
        raise CalendarError("calendar.unsupported_time_value")
    tzid = prop.params.get("TZID")
    if tzid is not None:
        zone_name = str(tzid)
        zone = resolve_calendar_zone(resolve_zone, zone_name)
        wall = value.replace(tzinfo=None)
        return local_instant(wall, zone), zone_name, wall
    if value.tzinfo is not None:
        if not prop.to_ical().endswith(b"Z"):
            raise CalendarError("calendar.unsupported_timezone")
        return value.astimezone(timezone.utc), "UTC", value.replace(tzinfo=None)
    # Floating times require the exact trusted source zone, never a machine default.
    zone = resolve_calendar_zone(resolve_zone, source.timezone_name)
    return local_instant(value, zone), source.timezone_name, value


def _one(component, name, *, required=False):
    value = component.get(name)
    if isinstance(value, list) or required and value is None:
        raise CalendarError("calendar.duplicate_or_missing_property")
    return value


def _date_list(component, name, source, resolve_zone):
    values = component.get(name, [])
    properties = values if isinstance(values, list) else [values]
    result = []
    for prop in properties:
        for entry in prop.dts:
            if isinstance(entry.dt, tuple):
                raise CalendarError("calendar.unsupported_period")
            # vDDDTypes entry inherits the list property's TZID.
            if "TZID" in prop.params:
                entry = type(entry)(entry.dt, params={"TZID": prop.params["TZID"]})
            result.append(_property_time(entry, source, resolve_zone)[0])
            if len(result) > 2000:
                raise CalendarError("calendar.ics_instance_budget")
    return tuple(result)


def parse_ics(source: CalendarSource, resource_id: str, etag: str, raw: bytes,
              resolve_zone: ZoneResolver) -> IcsDocument:
    """Parse one trusted source resource; never fetch ATTACH/TZURL or run VALARM."""
    from icalendar import Calendar

    opaque(resource_id)
    opaque(etag)
    resolve_calendar_zone(resolve_zone, source.timezone_name)
    sanitized, tzids = _sanitized_input(raw, resolve_zone)
    try:
        calendar = Calendar.from_ical(sanitized)
        if calendar.errors or str(_one(calendar, "VERSION", required=True)) != "2.0":
            raise CalendarError("calendar.invalid_ics")
        result, identities, uids = [], set(), set()
        for component in calendar.subcomponents:
            if component.name != "VEVENT" or component.errors:
                raise CalendarError("calendar.invalid_ics")
            uid = opaque(str(_one(component, "UID", required=True)))
            uids.add(uid)
            if len(uids) != 1:
                raise CalendarError("calendar.uid_collision_in_resource")
            status = str(_one(component, "STATUS") or "CONFIRMED").lower()
            recurrence_id = _one(component, "RECURRENCE-ID")
            original = None
            if recurrence_id is not None:
                if recurrence_id.params.get("RANGE") is not None:
                    raise CalendarError("calendar.unsupported_recurrence_range")
                original = _property_time(recurrence_id, source, resolve_zone)[0]
            suffix = "" if original is None else "#" + ("time:" if isinstance(original, datetime) else "date:") + original.isoformat()
            # Provider locator is preserved, and override identity uses ORIGINAL start.
            identity = EventIdentity(source.source_id, resource_id + suffix, uid,
                                     resource_id if original is not None else None, original)
            if identity.event_id in identities:
                raise CalendarError("calendar.duplicate_occurrence_identity")
            identities.add(identity.event_id)
            start_prop, end_prop, duration_prop = (_one(component, key) for key in ("DTSTART", "DTEND", "DURATION"))
            span, start_wall, end_wall, zone_name = None, None, None, source.timezone_name
            if start_prop is not None:
                start, zone_name, start_wall = _property_time(start_prop, source, resolve_zone)
                if end_prop is not None and duration_prop is not None:
                    raise CalendarError("calendar.conflicting_event_end")
                if end_prop is not None:
                    end, end_zone, end_wall = _property_time(end_prop, source, resolve_zone)
                    if end_zone != zone_name:
                        raise CalendarError("calendar.unsupported_mixed_timezones")
                else:
                    duration = duration_prop.dt if duration_prop is not None else timedelta(days=1) if type(start) is date else timedelta(0)
                    if not isinstance(duration, timedelta) or duration <= timedelta(0):
                        raise CalendarError("calendar.unsupported_zero_duration")
                    if type(start) is date and duration.seconds:
                        raise CalendarError("calendar.invalid_dates")
                    if isinstance(start, datetime) and duration.days:
                        # icalendar normalizes PT24H and P1D to timedelta(days=1).
                        # Do not guess their distinct RFC nominal-day semantics.
                        raise CalendarError("calendar.unsupported_nominal_duration")
                    end = start + duration
                    end_wall = end if type(start) is date else end.astimezone(resolve_calendar_zone(resolve_zone, zone_name)).replace(tzinfo=None)
                if type(start) is date and type(end) is date:
                    span = AllDaySpan(start, end)
                elif isinstance(start, datetime) and isinstance(end, datetime):
                    span = TimedSpan(start, end, zone_name)
                else:
                    raise CalendarError("calendar.mixed_date_types")
            elif status != "cancelled" or end_prop is not None or duration_prop is not None:
                raise CalendarError("calendar.missing_event_start")
            rule = _one(component, "RRULE")
            if _one(component, "EXRULE") is not None:
                raise CalendarError("calendar.unsupported_recurrence_rule")
            rdates = _date_list(component, "RDATE", source, resolve_zone)
            exdates = _date_list(component, "EXDATE", source, resolve_zone)
            if original is not None and (rule is not None or rdates or exdates):
                raise CalendarError("calendar.override_has_recurrence")
            values = (original,) if original is not None else ()
            if span is not None and any((type(item) is date) != isinstance(span, AllDaySpan) for item in values + rdates + exdates):
                raise CalendarError("calendar.mixed_date_types")
            recurrence = tuple(key + ":" + str(component[key].to_ical(), "utf-8") for key in ("RRULE",) if key in component)
            privacy = str(_one(component, "CLASS") or "PUBLIC").upper()
            transparency = str(_one(component, "TRANSP") or "OPAQUE").upper()
            if privacy not in {"PUBLIC", "PRIVATE", "CONFIDENTIAL"} or transparency not in {"OPAQUE", "TRANSPARENT"}:
                raise CalendarError("calendar.invalid_event_classification")
            facts = EventFacts(identity, etag, span, status,
                               str(_one(component, "SUMMARY")) if "SUMMARY" in component else None,
                               str(_one(component, "DESCRIPTION")) if "DESCRIPTION" in component else None,
                               str(_one(component, "LOCATION")) if "LOCATION" in component else None,
                               recurrence, transparency != "TRANSPARENT", privacy in {"PRIVATE", "CONFIDENTIAL"})
            result.append(IcsEvent(facts, start_wall, end_wall, zone_name,
                                   rule.to_ical() if rule is not None else None, rdates, exdates,
                                   component.to_ical(), "TRANSP" in component))
        if not result:
            raise CalendarError("calendar.empty_ics_resource")
        masters = [event for event in result if event.facts.identity.series_id is None]
        if len(masters) != 1:
            raise CalendarError("calendar.missing_or_duplicate_master")
        master = masters[0]
        all_day = isinstance(master.facts.span, AllDaySpan)
        for event in result:
            if event.facts.identity.series_id is not None and master.facts.span is not None:
                if (type(event.facts.identity.original_start) is date) != all_day:
                    raise CalendarError("calendar.mixed_date_types")
        result = [replace(event, facts=replace(event.facts,
                  title=event.facts.title if event.facts.title is not None else master.facts.title,
                  description=event.facts.description if event.facts.description is not None else master.facts.description,
                  location=event.facts.location if event.facts.location is not None else master.facts.location,
                  busy=event.facts.busy if event.explicit_transparency else master.facts.busy,
                  provider_private=event.facts.provider_private or master.facts.provider_private))
                  if event.facts.identity.series_id is not None else event for event in result]
        return IcsDocument(source.source_id, resource_id, etag, bytes(raw), tuple(result), tzids)
    except CalendarError:
        raise
    except Exception:
        raise CalendarError("calendar.invalid_ics") from None

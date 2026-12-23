"""Closed DATA ONLY projections of already-authorized facts; no ACL or RPC."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timezone
from enum import Enum
import json
from uuid import UUID

from .source_read_bindings import MAX_OUTPUT_BYTES, ReadSpecError, canonical_text, resolve_calendar_zone
from .integrations.calendar.models import AllDaySpan, TimedSpan, QueryWindow


class Projection(str, Enum):
    FREEBUSY = "freebusy"
    SUMMARY = "summary"
    DETAILS = "details"


def _id(value: UUID) -> str:
    if type(value) is not UUID or not value.int:
        raise ReadSpecError("source_read.invalid_handle")
    return str(value)


def _utc(value: datetime) -> str:
    if type(value) is not datetime or value.tzinfo is None or value.utcoffset() is None:
        raise ReadSpecError("source_read.invalid_time")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _content(value: str | None, maximum: int) -> None:
    if value is not None and (type(value) is not str or len(value) > maximum
                              or any(0xD800 <= ord(c) <= 0xDFFF for c in value)):
        raise ReadSpecError("source_read.invalid_content")


def encode_read_response(value: CalendarRead | DeviceRead | ReadNavigation | ConnectionStatus | ManualGuide | GoogleSourceView | DeviceSourceView,
                         *, max_output_bytes: int = MAX_OUTPUT_BYTES) -> bytes:
    """No arbitrary mapping accepted; cap UTF-8 bytes before MCP duplication."""
    if (type(value) not in {CalendarRead, DeviceRead, ReadNavigation, ConnectionStatus, ManualGuide, GoogleSourceView, DeviceSourceView}
            or type(max_output_bytes) is not int or not 1 <= max_output_bytes <= MAX_OUTPUT_BYTES):
        raise ReadSpecError("source_read.invalid_response")
    chunks, size = [], 0
    encoder = json.JSONEncoder(ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    for chunk in encoder.iterencode(value.to_json()):
        encoded = chunk.encode("utf-8")
        size += len(encoded)
        if size > max_output_bytes:
            raise ReadSpecError("source_read.output_limit")
        chunks.append(encoded)
    return b"".join(chunks)


@dataclass(frozen=True, slots=True)
class DeviceSourceChoice:
    """Already dual-authorized source/binding pair; never a grant."""
    source_id: UUID
    id: UUID
    label: str
    allowed_operations: tuple[str, ...] = ('entity.read_state',)

    def __post_init__(self):
        _id(self.source_id); _id(self.id); canonical_text(self.label, 128)
        if (type(self.allowed_operations) is not tuple
                or len(self.allowed_operations) != 1
                or type(self.allowed_operations[0]) is not str
                or self.allowed_operations != ('entity.read_state',)):
            raise ReadSpecError('source_read.invalid_device_choice')

    def to_json(self) -> dict:
        return {'source_id': _id(self.source_id), 'id': _id(self.id), 'label': self.label,
            'allowed_operations': list(self.allowed_operations)}


@dataclass(frozen=True, slots=True)
class DeviceSourceView:
    read_context: UUID
    as_of: datetime
    devices: tuple[DeviceSourceChoice, ...]

    def __post_init__(self):
        _id(self.read_context); _utc(self.as_of)
        if self.as_of.utcoffset().total_seconds() != 0:
            raise ReadSpecError('source_read.invalid_time')
        if (type(self.devices) is not tuple or len(self.devices) > 256
                or any(type(device) is not DeviceSourceChoice for device in self.devices)):
            raise ReadSpecError('source_read.invalid_device_view')
        pairs=tuple((str(device.source_id),str(device.id)) for device in self.devices)
        if len(set(pairs)) != len(pairs) or pairs != tuple(sorted(pairs)):
            raise ReadSpecError('source_read.invalid_device_view')

    def to_json(self) -> dict:
        return {'schema_version': 1, 'read_context': _id(self.read_context), 'as_of': _utc(self.as_of),
            'devices': [device.to_json() for device in self.devices], 'page': {'state': 'complete'}}


@dataclass(frozen=True, slots=True)
class CalendarItem:
    id: UUID
    projection: Projection
    span: AllDaySpan | TimedSpan
    busy: bool
    title: str | None = None
    description: str | None = None
    location: str | None = None
    ordinary: bool = False

    def __post_init__(self):
        _id(self.id)
        if (type(self.projection) is not Projection or type(self.span) not in {AllDaySpan, TimedSpan}
                or type(self.busy) is not bool):
            raise ReadSpecError("source_read.invalid_item")
        for value, limit in ((self.title, 4096), (self.description, 65536), (self.location, 4096)):
            _content(value, limit)
        if (self.projection is Projection.FREEBUSY and any(v is not None for v in (self.title, self.description, self.location))
                or self.projection is Projection.SUMMARY and any(v is not None for v in (self.description, self.location))):
            raise ReadSpecError("source_read.excess_projection")
        if type(self.span) is TimedSpan:
            resolve_calendar_zone(self.span.timezone_name)

    def to_json(self) -> dict:
        span = self.span
        timing = ({"kind": "date", "start": span.start.isoformat(), "end_exclusive": span.end.isoformat()}
                  if type(span) is AllDaySpan else {"kind": "timed", "start": _utc(span.start),
                    "end": _utc(span.end), "event_timezone": span.timezone_name})
        result = {"id": _id(self.id), "projection": self.projection.value, "busy": self.busy, "span": timing}
        if self.projection is not Projection.FREEBUSY:
            result["title"] = self.title
        # Internal broker signal only. Absent means local-only, including on older builds.
        if self.projection is Projection.SUMMARY and self.ordinary is True:
            result["ordinary"] = True
        if self.projection is Projection.DETAILS:
            result.update(description=self.description, location=self.location)
        return result


@dataclass(frozen=True, slots=True)
class CalendarRead:
    source_id: UUID
    read_context: UUID
    as_of: datetime
    calendar_timezone: str
    window: QueryWindow
    items: tuple[CalendarItem, ...]

    def __post_init__(self):
        _id(self.source_id); _id(self.read_context); _utc(self.as_of)
        resolve_calendar_zone(self.calendar_timezone)
        if (type(self.window) is not QueryWindow or type(self.items) is not tuple or len(self.items) > 2000
                or any(type(v) is not CalendarItem for v in self.items)
                or len({v.id for v in self.items}) != len(self.items)):
            raise ReadSpecError("source_read.invalid_calendar")

    def to_json(self) -> dict:
        return {"schema_version": 1, "source_id": _id(self.source_id), "read_context": _id(self.read_context),
            "as_of": _utc(self.as_of), "calendar_timezone": self.calendar_timezone,
            "window": {"start": _utc(self.window.start), "end": _utc(self.window.end)},
            "items": [v.to_json() for v in self.items], "page": {"state": "complete"}}


@dataclass(frozen=True, slots=True)
class DeviceRead:
    binding_id: UUID
    read_context: UUID
    label: str
    as_of: datetime
    state: str
    last_updated: datetime | None = None
    reported_state: str | None = None

    def __post_init__(self):
        _id(self.binding_id); _id(self.read_context); canonical_text(self.label, 128); _utc(self.as_of)
        if type(self.state) is not str or self.state not in {"reported", "unknown", "unavailable"}:
            raise ReadSpecError("source_read.invalid_device_state")
        if self.state == "reported":
            _utc(self.last_updated); canonical_text(self.reported_state, 255)
            if self.last_updated > self.as_of:
                raise ReadSpecError("source_read.invalid_device_state")
        elif self.last_updated is not None or self.reported_state is not None:
            raise ReadSpecError("source_read.invalid_device_state")

    def to_json(self) -> dict:
        return {"schema_version": 1, "binding_id": _id(self.binding_id), "read_context": _id(self.read_context),
            "label": self.label, "as_of": _utc(self.as_of), "state": self.state,
            "last_updated": _utc(self.last_updated) if self.last_updated else None,
            "reported_state": self.reported_state, "allowed_operations": ["entity.read_state"]}


@dataclass(frozen=True, slots=True)
class NavigationEntry:
    """An already-authorized server selection, never evidence of a grant."""
    id: UUID
    label: str
    operations: tuple[str, ...]
    calendar_timezone: str | None = None

    def __post_init__(self):
        _id(self.id); canonical_text(self.label, 128)
        if (type(self.operations) is not tuple or not self.operations
                or any(type(v) is not str for v in self.operations)
                or len(set(self.operations)) != len(self.operations)
                or any(v not in {"calendar.read_freebusy", "calendar.read_summary", "calendar.read_details",
                                  "entity.read_state", "source.read_status", "source.read_guide"} for v in self.operations)):
            raise ReadSpecError("source_read.invalid_operations")
        if self.calendar_timezone is not None:
            resolve_calendar_zone(self.calendar_timezone)

    def to_json(self) -> dict:
        return {"id": _id(self.id), "label": self.label, "allowed_operations": list(self.operations),
                "calendar_timezone": self.calendar_timezone}


@dataclass(frozen=True, slots=True)
class ReadNavigation:
    as_of: datetime
    calendars: tuple[NavigationEntry, ...] = ()
    devices: tuple[NavigationEntry, ...] = ()
    connections: tuple[NavigationEntry, ...] = ()

    def __post_init__(self):
        _utc(self.as_of)
        allowed = ({"calendar.read_freebusy", "calendar.read_summary", "calendar.read_details"},
                   {"entity.read_state"}, {"source.read_status", "source.read_guide"})
        for values, ops in zip((self.calendars, self.devices, self.connections), allowed):
            if (type(values) is not tuple or len(values) > 256 or any(type(v) is not NavigationEntry for v in values)
                    or len({v.id for v in values}) != len(values)
                    or any(set(v.operations) - ops for v in values)):
                raise ReadSpecError("source_read.invalid_navigation")
        if any(v.calendar_timezone is None for v in self.calendars) or any(
                v.calendar_timezone is not None for v in self.devices + self.connections):
            raise ReadSpecError("source_read.invalid_navigation")

    def to_json(self) -> dict:
        groups = {"calendars": self.calendars, "devices": self.devices, "connections": self.connections}
        return {"schema_version": 1, "as_of": _utc(self.as_of),
            "surfaces": [k for k, v in groups.items() if v],
            **{k: [entry.to_json() for entry in v] for k, v in groups.items()}}


@dataclass(frozen=True, slots=True)
class ConnectionStatus:
    source_id: UUID
    label: str
    as_of: datetime
    state: str
    verified_at: datetime | None = None

    def __post_init__(self):
        _id(self.source_id); canonical_text(self.label, 128); _utc(self.as_of)
        if type(self.state) is not str or self.state not in {"configured", "verified", "unavailable"}:
            raise ReadSpecError("source_read.invalid_status")
        if self.state == "verified":
            _utc(self.verified_at)
            if self.verified_at > self.as_of:
                raise ReadSpecError("source_read.invalid_status")
        elif self.verified_at is not None:
            raise ReadSpecError("source_read.invalid_status")

    def to_json(self) -> dict:
        return {"schema_version": 1, "source_id": _id(self.source_id), "label": self.label,
            "as_of": _utc(self.as_of), "state": self.state,
            "verified_at": _utc(self.verified_at) if self.verified_at else None}


@dataclass(frozen=True, slots=True)
class ManualGuide:
    source_id: UUID
    label: str
    as_of: datetime
    steps: tuple[str, ...]

    def __post_init__(self):
        _id(self.source_id); canonical_text(self.label, 128); _utc(self.as_of)
        if type(self.steps) is not tuple or not 1 <= len(self.steps) <= 12:
            raise ReadSpecError("source_read.invalid_guide")
        for step in self.steps:
            canonical_text(step, 1024)

    def to_json(self) -> dict:
        return {"schema_version": 1, "source_id": _id(self.source_id), "label": self.label,
                "as_of": _utc(self.as_of), "steps": list(self.steps)}


@dataclass(frozen=True, slots=True)
class GoogleSourceChoice:
    """Already SOURCE-authorized metadata. Supported ceilings are NOT event grants."""
    id: UUID
    label: str
    calendar_timezone: str
    week_start: int
    today: date
    supported_window_kinds: tuple[str, ...] = ('day', 'week')
    supported_ceilings: tuple[Projection, ...] = (Projection.FREEBUSY, Projection.SUMMARY, Projection.DETAILS)

    def __post_init__(self):
        _id(self.id); canonical_text(self.label, 128); resolve_calendar_zone(self.calendar_timezone)
        if (type(self.week_start) is not int or not 1 <= self.week_start <= 7 or type(self.today) is not date
                or type(self.supported_window_kinds) is not tuple or not self.supported_window_kinds
                or any(type(v) is not str or v not in {'day', 'week'} for v in self.supported_window_kinds)
                or len(set(self.supported_window_kinds)) != len(self.supported_window_kinds)
                or type(self.supported_ceilings) is not tuple or not self.supported_ceilings
                or any(type(v) is not Projection for v in self.supported_ceilings)
                or len(set(self.supported_ceilings)) != len(self.supported_ceilings)):
            raise ReadSpecError('source_read.invalid_source_choice')

    def to_json(self) -> dict:
        return {'id': _id(self.id), 'label': self.label, 'calendar_timezone': self.calendar_timezone,
            'week_start': self.week_start, 'today': self.today.isoformat(),
            'supported_window_kinds': list(self.supported_window_kinds),
            'supported_ceilings': [v.value for v in self.supported_ceilings]}


@dataclass(frozen=True, slots=True)
class GoogleSourceView:
    read_context: UUID
    as_of: datetime
    sources: tuple[GoogleSourceChoice, ...]

    def __post_init__(self):
        _id(self.read_context); _utc(self.as_of)
        if (type(self.sources) is not tuple or len(self.sources) > 64
                or any(type(v) is not GoogleSourceChoice for v in self.sources)
                or len({v.id for v in self.sources}) != len(self.sources)
                or any(v.today != self.as_of.astimezone(resolve_calendar_zone(v.calendar_timezone)).date()
                       for v in self.sources)):
            raise ReadSpecError('source_read.invalid_source_view')

    def to_json(self) -> dict:
        return {'schema_version': 1, 'read_context': _id(self.read_context), 'as_of': _utc(self.as_of),
                'sources': [v.to_json() for v in self.sources]}

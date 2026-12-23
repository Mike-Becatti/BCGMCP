"""Closed source-read wire validation and post-I/O canonical session fence."""
from __future__ import annotations

from datetime import date, datetime
import json
import re
import unicodedata
from typing import Annotated, Literal
from uuid import UUID
from zoneinfo import ZoneInfo

from fastapi import HTTPException, Response
from pydantic import BaseModel, ConfigDict, Field, AfterValidator, model_validator

from .mcp import SourceReadRpcError

MAX_SOURCE_BYTES = 1_048_576
_AUTH_UNAVAILABLE = object()


def _uuid(value: str) -> str:
    identifier = UUID(value)
    if not identifier.int or str(identifier) != value:
        raise ValueError("Invalid opaque ID")
    return value


def _date(value: str) -> str:
    if date.fromisoformat(value).isoformat() != value:
        raise ValueError("Invalid civil date")
    return value


def _utc(value: str) -> str:
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z", value) is None:
        raise ValueError("Invalid UTC time")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if not value.endswith("Z") or parsed.utcoffset() is None or parsed.utcoffset().total_seconds() != 0:
        raise ValueError("Invalid UTC time")
    return value


def _zone(value: str) -> str:
    if not value or len(value) > 128 or value.startswith(("/", ".")) or "\\" in value or ".." in value.split("/"):
        raise ValueError("Invalid calendar timezone")
    ZoneInfo(value)
    return value


ID = Annotated[str, AfterValidator(_uuid)]
CivilDate = Annotated[str, AfterValidator(_date)]
UTC = Annotated[str, AfterValidator(_utc)]
Zone = Annotated[str, AfterValidator(_zone)]
Ceiling = Literal["freebusy", "summary", "details"]


class Closed(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    @model_validator(mode="before")
    @classmethod
    def schema_type(cls, value):
        if type(value) is not dict or ('schema_version' in value and type(value['schema_version']) is not int):
            raise ValueError('Invalid response object')
        return value


class SourceChoice(Closed):
    id: ID
    label: str = Field(min_length=1, max_length=128)
    calendar_timezone: Zone
    week_start: int = Field(ge=1, le=7)
    today: CivilDate
    supported_window_kinds: list[Literal["day", "week"]] = Field(min_length=1, max_length=2)
    supported_ceilings: list[Ceiling] = Field(min_length=1, max_length=3)

    @model_validator(mode="after")
    def unique(self):
        if (len(set(self.supported_window_kinds)) != len(self.supported_window_kinds)
                or len(set(self.supported_ceilings)) != len(self.supported_ceilings)
                or self.label != self.label.strip() or unicodedata.normalize('NFC',self.label) != self.label
                or any(unicodedata.category(char) in {'Cc','Cf','Cs'} for char in self.label)):
            raise ValueError("Duplicate support metadata")
        return self


class SourceView(Closed):
    schema_version: Literal[1]
    read_context: ID
    as_of: UTC
    sources: list[SourceChoice] = Field(max_length=64)

    @model_validator(mode="after")
    def civil_snapshot(self):
        instant = datetime.fromisoformat(self.as_of.replace("Z", "+00:00"))
        if (len({item.id for item in self.sources}) != len(self.sources)
                or any(instant.astimezone(ZoneInfo(item.calendar_timezone)).date().isoformat() != item.today for item in self.sources)):
            raise ValueError("Invalid source snapshot")
        return self


class DateSpan(Closed):
    kind: Literal["date"]
    start: CivilDate
    end_exclusive: CivilDate

    @model_validator(mode="after")
    def ordered(self):
        if self.start >= self.end_exclusive:
            raise ValueError("Invalid date interval")
        return self


class TimedSpan(Closed):
    kind: Literal["timed"]
    start: UTC
    end: UTC
    event_timezone: Zone

    @model_validator(mode="after")
    def ordered(self):
        if datetime.fromisoformat(self.start.replace("Z", "+00:00")) >= datetime.fromisoformat(self.end.replace("Z", "+00:00")):
            raise ValueError("Invalid timed interval")
        return self


Span = Annotated[DateSpan | TimedSpan, Field(discriminator="kind")]


class BusyItem(Closed):
    id: ID
    projection: Literal["freebusy"]
    busy: bool
    span: Span


class SummaryItem(Closed):
    id: ID
    projection: Literal["summary"]
    busy: bool
    span: Span
    title: str | None = Field(max_length=4096)


class DetailsItem(Closed):
    id: ID
    projection: Literal["details"]
    busy: bool
    span: Span
    title: str | None = Field(max_length=4096)
    description: str | None = Field(max_length=65536)
    location: str | None = Field(max_length=4096)


class Window(Closed):
    start: UTC
    end: UTC

    @model_validator(mode="after")
    def ordered(self):
        if datetime.fromisoformat(self.start.replace("Z", "+00:00")) >= datetime.fromisoformat(self.end.replace("Z", "+00:00")):
            raise ValueError("Invalid window")
        return self


class CompletePage(Closed):
    state: Literal["complete"]


def _display_text(value: str) -> str:
    if (value != value.strip() or unicodedata.normalize('NFC', value) != value
            or any(unicodedata.category(char) in {'Cc', 'Cf', 'Cs'} for char in value)):
        raise ValueError('Invalid display text')
    return value


DeviceLabel = Annotated[str, Field(min_length=1, max_length=128), AfterValidator(_display_text)]
ReportedState = Annotated[str, Field(min_length=1, max_length=255), AfterValidator(_display_text)]


class DeviceSourceChoice(Closed):
    source_id: ID
    id: ID
    label: DeviceLabel
    allowed_operations: list[Literal['entity.read_state']] = Field(min_length=1, max_length=1)


class DeviceSourceView(Closed):
    schema_version: Literal[1]
    read_context: ID
    as_of: UTC
    devices: list[DeviceSourceChoice] = Field(max_length=256)
    page: CompletePage

    @model_validator(mode='after')
    def unique_pairs(self):
        pairs = [(item.source_id, item.id) for item in self.devices]
        if len(set(pairs)) != len(pairs) or pairs != sorted(pairs):
            raise ValueError('Invalid device pairs')
        return self


class DeviceRead(Closed):
    schema_version: Literal[1]
    binding_id: ID
    read_context: ID
    label: DeviceLabel
    as_of: UTC
    state: Literal['reported', 'unknown', 'unavailable']
    last_updated: UTC | None
    reported_state: ReportedState | None
    allowed_operations: list[Literal['entity.read_state']] = Field(min_length=1, max_length=1)

    @model_validator(mode='after')
    def reported_fields(self):
        if self.state == 'reported':
            if (self.last_updated is None or self.reported_state is None
                    or datetime.fromisoformat(self.last_updated.replace('Z', '+00:00'))
                    > datetime.fromisoformat(self.as_of.replace('Z', '+00:00'))):
                raise ValueError('Invalid reported state')
        elif self.last_updated is not None or self.reported_state is not None:
            raise ValueError('Invalid unknown state')
        return self


def _prepare_device(reply, *, source_id: str | None, binding_id: str | None) -> bytes | None:
    """Contain rejected reply/validation aliases; no exception leaves this frame."""
    try:
        value = DeviceSourceView.model_validate(reply) if binding_id is None else DeviceRead.model_validate(reply)
        if binding_id is None:
            if source_id is not None and any(item.source_id != source_id for item in value.devices):
                return None
        elif value.binding_id != binding_id:
            return None
        chunks, size = [], 0
        for chunk in json.JSONEncoder(ensure_ascii=False, allow_nan=False, separators=(',', ':')).iterencode(value.model_dump()):
            encoded = chunk.encode('utf-8')
            size += len(encoded)
            if size > MAX_SOURCE_BYTES:
                return None
            chunks.append(encoded)
        return b''.join(chunks)
    except Exception:
        pass
    return None


class CalendarRead(Closed):
    schema_version: Literal[1]
    source_id: ID
    read_context: ID
    as_of: UTC
    calendar_timezone: Zone
    window: Window
    items: list[Annotated[BusyItem | SummaryItem | DetailsItem, Field(discriminator="projection")]] = Field(max_length=2000)
    page: CompletePage


class BrokerSummary(SummaryItem):
    # Only the trusted broker can attest to both series and instance privacy.
    ordinary: bool = False


class BrokerCalendar(CalendarRead):
    items: list[Annotated[BusyItem | BrokerSummary | DetailsItem, Field(discriminator="projection")]] = Field(max_length=2000)


def _prepare(reply, *, source_id: str | None, ceiling: str | None, for_chat=False) -> bytes | None:
    """Validation errors never cross this frame with rejected reply references."""
    try:
        value = SourceView.model_validate(reply) if ceiling is None else BrokerCalendar.model_validate(reply)
        if ceiling is None:
            if source_id is not None and any(item.id != source_id for item in value.sources):
                return None
        else:
            levels = ("freebusy", "summary", "details")
            if (value.source_id != source_id or len({item.id for item in value.items}) != len(value.items)
                    or any(levels.index(item.projection) > levels.index(ceiling) for item in value.items)):
                return None
        if ceiling is not None and not for_chat:
            # Preserve the public Calendar API and omit internal classification.
            value = CalendarRead.model_validate(value.model_dump(exclude={"items": {"__all__": {"ordinary"}}}))
        # Chunked encoding bounds retained bytes before joining; no ToolResult/text duplication.
        chunks, size = [], 0
        for chunk in json.JSONEncoder(ensure_ascii=False, allow_nan=False, separators=(",", ":")).iterencode(value.model_dump()):
            encoded = chunk.encode("utf-8")
            size += len(encoded)
            if size > MAX_SOURCE_BYTES:
                return None
            chunks.append(encoded)
        return b"".join(chunks)
    except Exception:
        pass
    return None


def _authenticate(gateway, request):
    try:
        return gateway.authenticate(request)
    except HTTPException as error:
        if error.status_code == 401:
            return None
    except Exception:
        pass
    return _AUTH_UNAVAILABLE


def _identity(actor):
    if actor is None:
        return None
    try:
        context = actor.request_context
        fields = ("principal_id", "household_id", "membership_id", "session_id", "startup_profile", "role", "policy_version", "authenticated_at", "session_version", "membership_session_version")
        return tuple(getattr(context, name) for name in fields)
    except Exception:
        pass
    return None


class SourceReads:
    def __init__(self, settings, gateway, mcp):
        self.settings, self.gateway, self.mcp = settings, gateway, mcp

    async def read_device(self, request, *, source_id: str | None = None,
                          binding_id: str | None = None) -> Response:
        actor = _authenticate(self.gateway, request)
        if actor is _AUTH_UNAVAILABLE:
            raise HTTPException(503, 'Application session could not be checked.', headers={'Cache-Control':'no-store'})
        identity = _identity(actor)
        if identity is None:
            raise HTTPException(401, 'Application session is required.', headers={'Cache-Control':'no-store'})
        if self.settings.ha_reads != 'read-only':
            raise HTTPException(503, 'Source reads are unavailable.', headers={'Cache-Control':'no-store'})
        arguments = {} if source_id is None else {'source_id': source_id}
        method = 'home/sources/home_assistant/view'
        if binding_id is not None:
            method = 'home/sources/home_assistant/read_state'
            arguments['binding_id'] = binding_id
        error_kind, prepared = 'unavailable', None
        try:
            reply = await self.mcp.source_read_request(method, arguments, actor.context_envelope)
            prepared = _prepare_device(reply, source_id=source_id, binding_id=binding_id)
            del reply
        except SourceReadRpcError as error:
            error_kind = error.kind
        except Exception:
            pass
        current = _authenticate(self.gateway, request)
        if current is _AUTH_UNAVAILABLE:
            prepared = None
            raise HTTPException(503, 'Application session could not be checked.', headers={'Cache-Control':'no-store'})
        if _identity(current) != identity:
            prepared = None
            raise HTTPException(401, 'Application session changed or expired.', headers={'Cache-Control':'no-store'})
        if prepared is None:
            status_code = {'invalid_request':422, 'forbidden':403, 'timeout':504}.get(error_kind, 503)
            raise HTTPException(status_code, 'Source read failed.', headers={'Cache-Control':'no-store'})
        return Response(content=prepared, media_type='application/json', headers={'Cache-Control':'no-store'})

    async def read(self, request, *, source_id: str | None = None, chosen_date: str | None = None,
                   kind: str | None = None, ceiling: str | None = None, expected_actor=None, for_chat=False) -> Response:
        actor = _authenticate(self.gateway, request)
        if actor is _AUTH_UNAVAILABLE:
            raise HTTPException(503, "Application session could not be checked.", headers={"Cache-Control":"no-store"})
        identity = _identity(actor)
        if identity is None:
            raise HTTPException(401, "Application session is required.", headers={"Cache-Control":"no-store"})
        if expected_actor is not None and _identity(expected_actor) != identity:
            raise HTTPException(401, "Application session changed or expired.", headers={"Cache-Control":"no-store"})
        if self.settings.google_reads != "read-only":
            raise HTTPException(503, "Source reads are unavailable.", headers={"Cache-Control":"no-store"})
        arguments = {} if source_id is None else {"source_id": source_id}
        method = "home/sources/google/view"
        if ceiling is not None:
            method = "home/sources/google/read_" + ceiling
            arguments.update(chosen_date=chosen_date, kind=kind)
        error_kind, prepared = "unavailable", None
        try:
            reply = await self.mcp.source_read_request(method, arguments, actor.context_envelope)
            prepared = _prepare(reply, source_id=source_id, ceiling=ceiling, for_chat=for_chat)
            del reply
        except SourceReadRpcError as error:
            error_kind = error.kind
        except Exception:
            pass
        # Fresh canonical authenticate on SAME verified request, on success AND child failure.
        current = _authenticate(self.gateway, request)
        if current is _AUTH_UNAVAILABLE:
            prepared = None
            raise HTTPException(503, "Application session could not be checked.", headers={"Cache-Control":"no-store"})
        if _identity(current) != identity:
            prepared = None
            raise HTTPException(401, "Application session changed or expired.", headers={"Cache-Control":"no-store"})
        if prepared is None:
            status_code = {"invalid_request": 422, "forbidden": 403, "timeout": 504}.get(error_kind, 503)
            raise HTTPException(status_code, "Source read failed.", headers={"Cache-Control":"no-store"})
        return Response(content=prepared, media_type="application/json", headers={"Cache-Control": "no-store"})

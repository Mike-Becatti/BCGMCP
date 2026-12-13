"""Immutable calendar facts. Trusted source bindings classify; they never grant."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from enum import Enum
from typing import Callable
from uuid import UUID, uuid5

from ...security.contracts import SecretReference
from ...security.models import ResourceRef, SharingScope, require_aware


class CalendarError(ValueError):
    """Stable error codes only; never include upstream text or source contents."""


def opaque(value: str, *, maximum: int = 1024) -> str:
    if (not isinstance(value, str) or not value or len(value) > maximum
            or value != value.strip() or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise CalendarError("calendar.invalid_identifier")
    return value


class Provider(str, Enum):
    GOOGLE = "google"
    ICLOUD = "icloud"


@dataclass(frozen=True, slots=True, repr=False)
class CalendarAccount:
    account_id: UUID
    household_id: UUID
    provider: Provider
    credential: SecretReference
    credential_version: int

    def __post_init__(self):
        if (not isinstance(self.account_id, UUID) or not isinstance(self.household_id, UUID)
                or not isinstance(self.provider, Provider)
                or not isinstance(self.credential, SecretReference)
                or self.credential.version != self.credential_version
                or (self.credential.owner_principal_id is None) == (self.credential.service_account_id is None)):
            raise CalendarError("calendar.invalid_account")


@dataclass(frozen=True, slots=True, repr=False)
class CalendarSource:
    source_id: UUID
    account: CalendarAccount
    provider_calendar_id: str
    timezone_name: str
    owner_principal_id: UUID | None
    sharing_scope: SharingScope
    binding_version: int
    provider_can_write: bool = False

    def __post_init__(self):
        opaque(self.provider_calendar_id)
        opaque(self.timezone_name, maximum=128)
        if (not isinstance(self.source_id, UUID) or not isinstance(self.account, CalendarAccount)
                or not isinstance(self.sharing_scope, SharingScope)
                or type(self.binding_version) is not int or self.binding_version < 1
                or type(self.provider_can_write) is not bool
                or self.owner_principal_id is not None and not isinstance(self.owner_principal_id, UUID)):
            raise CalendarError("calendar.invalid_source")

    def resource(self, resource_type: str, resource_id: str) -> ResourceRef:
        return ResourceRef(self.account.household_id, resource_type, resource_id,
                           self.owner_principal_id, sensitivity="calendar",
                           collection_id=str(self.source_id), sharing_scope=self.sharing_scope)


@dataclass(frozen=True, slots=True)
class QueryWindow:
    start: datetime
    end: datetime

    def __post_init__(self):
        for value in (self.start, self.end):
            require_aware(value, "window")
        start, end = self.start.astimezone(timezone.utc), self.end.astimezone(timezone.utc)
        if not start < end or end - start > timedelta(days=366):
            raise CalendarError("calendar.invalid_window")
        object.__setattr__(self, "start", start)
        object.__setattr__(self, "end", end)


@dataclass(frozen=True, slots=True)
class AllDaySpan:
    start: date
    end: date  # exclusive, never a midnight instant

    def __post_init__(self):
        if type(self.start) is not date or type(self.end) is not date or self.end <= self.start:
            raise CalendarError("calendar.invalid_dates")


@dataclass(frozen=True, slots=True)
class TimedSpan:
    start: datetime
    end: datetime
    timezone_name: str

    def __post_init__(self):
        opaque(self.timezone_name, maximum=128)
        for value in (self.start, self.end):
            require_aware(value, "event_time")
        start, end = self.start.astimezone(timezone.utc), self.end.astimezone(timezone.utc)
        if end <= start:
            raise CalendarError("calendar.invalid_times")
        object.__setattr__(self, "start", start)
        object.__setattr__(self, "end", end)


@dataclass(frozen=True, slots=True, repr=False)
class EventIdentity:
    source_id: UUID
    provider_event_id: str
    uid: str | None = None  # correlation hint, never cross-source authority
    series_id: str | None = None
    original_start: date | datetime | None = None

    def __post_init__(self):
        if not isinstance(self.source_id, UUID):
            raise CalendarError("calendar.invalid_identity")
        opaque(self.provider_event_id)
        for value in (self.uid, self.series_id):
            if value is not None:
                opaque(value)
        if (self.series_id is None) != (self.original_start is None):
            raise CalendarError("calendar.invalid_occurrence_identity")
        if isinstance(self.original_start, datetime):
            require_aware(self.original_start, "original_start")
            object.__setattr__(self, "original_start", self.original_start.astimezone(timezone.utc))
        elif self.original_start is not None and type(self.original_start) is not date:
            raise CalendarError("calendar.invalid_occurrence_identity")

    @property
    def event_id(self) -> UUID:
        return uuid5(self.source_id, self.provider_event_id)


@dataclass(frozen=True, slots=True, repr=False)
class EventFacts:
    identity: EventIdentity
    version: str | None
    span: AllDaySpan | TimedSpan | None
    status: str
    title: str | None = None
    description: str | None = None
    location: str | None = None
    recurrence: tuple[str, ...] = ()
    busy: bool = True
    provider_private: bool = False

    def __post_init__(self):
        if self.version is not None:
            opaque(self.version)
        elif self.status != "cancelled":
            raise CalendarError("calendar.missing_version")
        if (not isinstance(self.identity, EventIdentity)
                or self.status not in {"confirmed", "tentative", "cancelled"}
                or self.span is None and self.status != "cancelled"
                or self.span is not None and not isinstance(self.span, (AllDaySpan, TimedSpan))
                or type(self.busy) is not bool or type(self.provider_private) is not bool):
            raise CalendarError("calendar.invalid_event")
        for value in (self.title, self.description, self.location):
            if value is not None and (not isinstance(value, str) or len(value) > 65536):
                raise CalendarError("calendar.invalid_content")
        rules = tuple(self.recurrence)
        if len(rules) > 32 or any(not isinstance(r, str) or len(r) > 4096 for r in rules):
            raise CalendarError("calendar.invalid_recurrence")
        if rules and self.identity.series_id is not None:
            raise CalendarError("calendar.invalid_recurrence")
        object.__setattr__(self, "recurrence", rules)


@dataclass(frozen=True, slots=True, repr=False)
class SyncCursor:
    source_id: UUID
    binding_version: int
    credential_version: int
    query_version: str
    token: str

    def __post_init__(self):
        opaque(self.token, maximum=4096)
        opaque(self.query_version, maximum=128)

    def validate(self, source: CalendarSource, query_version: str) -> None:
        if (self.source_id, self.binding_version, self.credential_version, self.query_version) != (
                source.source_id, source.binding_version, source.account.credential_version, query_version):
            raise CalendarError("calendar.cursor_scope_changed")


@dataclass(frozen=True, slots=True, repr=False)
class SyncBatch:
    source_id: UUID
    events: tuple[EventFacts, ...]
    cursor: SyncCursor
    full_snapshot: bool


# The owner of the shared timezone helper supplies this. No second zone loader.
ZoneResolver = Callable[[str], object]

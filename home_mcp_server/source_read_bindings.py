"""Immutable interpretation facts. These models confer no permission or freshness."""
from __future__ import annotations

from dataclasses import dataclass
import re
import unicodedata
from urllib.parse import urlsplit
from uuid import UUID
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .security.proposals import canonical_task_digest
from .security.source_bindings import SourceBinding, SourceProvider, source_binding_fingerprint
from .integrations.calendar.models import CalendarAccount, CalendarSource, Provider
from .integrations.home_assistant.models import BindingState, EntityBinding, EntityIdentity


MAX_OUTPUT_BYTES = 1_048_576


class ReadSpecError(ValueError):
    """Stable codes only; never echo protected source metadata."""


def canonical_text(value: object, maximum: int = 256) -> str:
    if (type(value) is not str or not value or len(value) > maximum
            or value != value.strip() or unicodedata.normalize("NFC", value) != value
            or any(unicodedata.category(c) in {"Cc", "Cf", "Cs"} for c in value)):
        raise ReadSpecError("source_read.invalid_metadata")
    return value


def resolve_calendar_zone(key: str) -> ZoneInfo:
    canonical_text(key, 128)
    if (key.startswith(("/", ".")) or "\\" in key or ".." in key.split("/")
            or re.fullmatch(r"[A-Za-z0-9_+./-]+", key) is None):
        raise ReadSpecError("source_read.invalid_timezone")
    try:
        return ZoneInfo(key)
    except (ZoneInfoNotFoundError, ValueError):
        try:
            ZoneInfo("UTC")
        except ZoneInfoNotFoundError:
            raise ReadSpecError("source_read.timezone_unavailable") from None
        raise ReadSpecError("source_read.invalid_timezone") from None


@dataclass(frozen=True, slots=True)
class ReadLimits:
    max_gets: int = 8
    max_pages: int = 8
    max_items: int = 2000
    max_total_bytes: int = 8_388_608
    max_page_bytes: int = 1_048_576
    aggregate_seconds: int = 10
    request_seconds: int = 2
    max_output_bytes: int = MAX_OUTPUT_BYTES

    def __post_init__(self):
        bounds = (32, 32, 2000, 8_388_608, 1_048_576, 10, 2, MAX_OUTPUT_BYTES)
        if any(type(v) is not int or not 1 <= v <= b for v, b in zip(self.values(), bounds)):
            raise ReadSpecError("source_read.invalid_limits")
        if self.max_page_bytes > self.max_total_bytes or self.request_seconds > self.aggregate_seconds:
            raise ReadSpecError("source_read.invalid_limits")

    def values(self) -> tuple[int, ...]:
        return (self.max_gets, self.max_pages, self.max_items, self.max_total_bytes,
                self.max_page_bytes, self.aggregate_seconds, self.request_seconds, self.max_output_bytes)


@dataclass(frozen=True, slots=True, repr=False)
class TransportSpec:
    """Exact reviewed transport interpretation, not a transport implementation."""
    profile: str
    endpoints: tuple[str, ...]
    methods: tuple[str, ...] = ("GET",)

    def __post_init__(self):
        canonical_text(self.profile, 128)
        if (type(self.endpoints) is not tuple or not 1 <= len(self.endpoints) <= 8
                or any(type(v) is not str for v in self.endpoints)
                or len(set(self.endpoints)) != len(self.endpoints)
                or type(self.methods) is not tuple or not self.methods
                or any(type(v) is not str for v in self.methods)
                or len(set(self.methods)) != len(self.methods)
                or any(v not in {"GET", "PROPFIND", "REPORT", "WEBSOCKET_READ"} for v in self.methods)):
            raise ReadSpecError("source_read.invalid_transport")
        for endpoint in self.endpoints:
            canonical_text(endpoint, 4096)
            try:
                p = urlsplit(endpoint)
                if (p.scheme != "https" or not p.hostname or p.username is not None
                        or p.password is not None or p.query or p.fragment or "\\" in endpoint
                        or p.port is not None and not 1 <= p.port <= 65535):
                    raise ValueError
            except ValueError:
                raise ReadSpecError("source_read.invalid_transport") from None

    @property
    def fingerprint(self) -> str:
        return canonical_task_digest({"schema_version": 1, "purpose": "source-read-transport-v1",
            "profile": self.profile, "endpoints": self.endpoints, "methods": self.methods})


@dataclass(frozen=True, slots=True, repr=False)
class DeviceInterpretation:
    binding: EntityBinding
    label: str

    def __post_init__(self):
        canonical_text(self.label, 128)
        if (type(self.binding) is not EntityBinding or self.binding.status is not BindingState.APPROVED
                or type(self.binding.operations) is not tuple
                or any(type(op) is not str for op in self.binding.operations)
                or len(set(self.binding.operations)) != len(self.binding.operations)
                or "entity.read_state" not in self.binding.operations
                or any(type(v) is not UUID or not v.int for v in (
                    self.binding.id, self.binding.household_id, self.binding.instance_id))
                or type(self.binding.identity) is not EntityIdentity):
            raise ReadSpecError("source_read.invalid_device")
        identity = self.binding.identity
        for value in (identity.registry_id, identity.entity_id, identity.platform, identity.unique_id):
            canonical_text(value, 512)
        if identity.device_id is not None:
            canonical_text(identity.device_id, 512)

    def fingerprint_payload(self) -> dict:
        b, i = self.binding, self.binding.identity
        return {"binding_id": str(b.id), "household_id": str(b.household_id),
            "instance_id": str(b.instance_id), "status": b.status.value,
            "operations": b.operations, "label": self.label,
            "identity": {"registry_id": i.registry_id, "entity_id": i.entity_id,
                "platform": i.platform, "unique_id": i.unique_id, "device_id": i.device_id}}


@dataclass(frozen=True, slots=True, repr=False)
class SourceInterpretation:
    provider: SourceProvider
    label: str
    parser_profile: str
    query_profile: str
    limits: ReadLimits = ReadLimits()
    calendar_timezone: str | None = None
    week_start: int | None = None  # ISO weekday, 1=Monday
    devices: tuple[DeviceInterpretation, ...] = ()

    def __post_init__(self):
        canonical_text(self.label, 128)
        canonical_text(self.parser_profile, 128)
        canonical_text(self.query_profile, 128)
        if (type(self.provider) is not SourceProvider or type(self.limits) is not ReadLimits
                or type(self.devices) is not tuple or len(self.devices) > 256
                or any(type(d) is not DeviceInterpretation for d in self.devices)):
            raise ReadSpecError("source_read.invalid_interpretation")
        if self.provider is SourceProvider.HOME_ASSISTANT:
            if (self.calendar_timezone is not None or self.week_start is not None
                    or not self.devices or len({d.binding.id for d in self.devices}) != len(self.devices)
                    or len({d.binding.identity.registry_id for d in self.devices}) != len(self.devices)
                    or len({d.binding.identity.entity_id for d in self.devices}) != len(self.devices)):
                raise ReadSpecError("source_read.invalid_interpretation")
        else:
            if self.devices or type(self.week_start) is not int or not 1 <= self.week_start <= 7:
                raise ReadSpecError("source_read.invalid_interpretation")
            resolve_calendar_zone(self.calendar_timezone)

    @property
    def fingerprint(self) -> str:
        return canonical_task_digest({"schema_version": 1, "purpose": "source-read-interpretation-v1",
            "provider": self.provider.value, "label": self.label,
            "parser_profile": self.parser_profile, "query_profile": self.query_profile,
            "calendar_timezone": self.calendar_timezone, "week_start": self.week_start,
            "limits": self.limits.values(), "devices": tuple(d.fingerprint_payload() for d in self.devices)})


@dataclass(frozen=True, slots=True, repr=False)
class ReadSpec:
    binding: SourceBinding
    transport: TransportSpec
    interpretation: SourceInterpretation

    def __post_init__(self):
        if (type(self.binding) is not SourceBinding or type(self.transport) is not TransportSpec
                or type(self.interpretation) is not SourceInterpretation):
            raise ReadSpecError("source_read.invalid_spec")
        b, i = self.binding, self.interpretation
        if (b.account.provider_kind is not i.provider or b.transport_fingerprint != self.transport.fingerprint
                or b.interpretation_fingerprint != i.fingerprint
                or any(d.binding.household_id != b.account.household_id
                       or d.binding.instance_id != b.source_id for d in i.devices)):
            raise ReadSpecError("source_read.binding_mismatch")

    @property
    def fingerprint(self) -> str:
        return source_binding_fingerprint(self.binding)

    def calendar_source(self) -> CalendarSource:
        """Derive one domain source; no second settings object or provider write flag."""
        b, a, i = self.binding, self.binding.account, self.interpretation
        if i.provider is SourceProvider.HOME_ASSISTANT:
            raise ReadSpecError("source_read.not_calendar")
        account = CalendarAccount(a.account_id, a.household_id, Provider(i.provider.value),
                                  a.credential, a.credential.version)
        return CalendarSource(b.source_id, account, b.provider_source_key, i.calendar_timezone,
            b.resource.owner_principal_id, b.resource.sharing_scope, b.binding_version,
            provider_can_write=False)

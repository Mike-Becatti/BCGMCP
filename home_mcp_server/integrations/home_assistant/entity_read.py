"""Private exact-entity read candidates; no wire, policy or control authority."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import sys
import time
from uuid import UUID

from .client import ReadClient
from .models import BindingState, EntityBinding, EntityState, HAError, entity_id
from .registry_models import EntityRegistryObservation, finite_number
from .registry_read import BeforeRead, FixedEntityRegistryReader, _gate


def _utc(value):
    return isinstance(value, datetime) and value.utcoffset() == timedelta(0)


def _reported_text(value):
    return (type(value) is str and len(value) <= 255
            and not any(ord(char) < 32 or 127 <= ord(char) <= 159 for char in value))


@dataclass(frozen=True, slots=True, repr=False)
class EntityStateCandidate:
    """Internal evidence with conservative earliest possible observation time.

    Registry proof and this candidate are neither current SourceSpec/policy nor
    publication authority. The future canonical consumer must recheck those.
    """
    binding: EntityBinding
    source_connection_id: UUID
    reported_state: str
    provider_last_updated: datetime
    observed_at: datetime
    observed_monotonic: float
    read_completed_at: datetime
    read_completed_monotonic: float
    registry_before: EntityRegistryObservation
    registry_after: EntityRegistryObservation

    def __post_init__(self):
        if (not isinstance(self.binding, EntityBinding) or not isinstance(self.source_connection_id, UUID)
                or not _reported_text(self.reported_state)
                or not isinstance(self.provider_last_updated, datetime)
                or self.provider_last_updated.utcoffset() is None
                or not _utc(self.observed_at) or not _utc(self.read_completed_at)
                or not finite_number(self.observed_monotonic) or not finite_number(self.read_completed_monotonic)
                or self.read_completed_monotonic < self.observed_monotonic
                or self.read_completed_at < self.observed_at
                or type(self.registry_before) is not EntityRegistryObservation
                or type(self.registry_after) is not EntityRegistryObservation):
            raise HAError("ha.invalid_state_candidate")
        if (self.registry_before.observed_monotonic > self.observed_monotonic
                or self.registry_after.observed_monotonic < self.read_completed_monotonic
                or self.registry_before.facts_sha256 != self.registry_after.facts_sha256):
            raise HAError("ha.state_registry_changed")
        for observation in (self.registry_before, self.registry_after):
            if observation.binding != self.binding or observation.source_connection_id != self.source_connection_id:
                raise HAError("ha.state_registry_changed")

    @property
    def id(self):
        return self.binding.id

    def require_fresh(self, binding, source_connection_id, *, now_monotonic):
        if (binding != self.binding or source_connection_id != self.source_connection_id
                or not finite_number(now_monotonic)
                or not 0 <= now_monotonic - self.observed_monotonic <= 2
                or now_monotonic < self.read_completed_monotonic):
            raise HAError("ha.state_candidate_stale")
        for observation in (self.registry_before, self.registry_after):
            observation.require_fresh(binding, source_connection_id, now_monotonic=now_monotonic)
        return self


class ExactEntityStateReader:
    def __init__(self, approved_binding: EntityBinding, source_connection_id: UUID,
                 registry_reader: FixedEntityRegistryReader, state_client: ReadClient,
                 before_read: BeforeRead, *, enabled=False, monotonic=time.monotonic,
                 utcnow=lambda: datetime.now(timezone.utc)):
        self.binding, self.source = approved_binding, source_connection_id
        self.registry, self.client, self.before_read = registry_reader, state_client, before_read
        self.enabled, self._monotonic, self._utcnow = enabled, monotonic, utcnow

    def _clock(self):
        value = self._monotonic()
        if not finite_number(value):
            raise HAError("ha.entity_clock_invalid")
        return value

    def _fresh(self, value, binding):
        if type(value) is not EntityRegistryObservation:
            raise HAError("ha.entity_registry_invalid")
        return value.require_fresh(binding, self.source, now_monotonic=self._clock())

    def _state(self, identifier):
        failed = False
        try:
            result = self.client.state(identifier)
            if (type(result) is not EntityState or result.entity_id != identifier
                    or not _reported_text(result.state) or not isinstance(result.last_updated, datetime)
                    or result.last_updated.utcoffset() is None):
                raise ValueError
        except Exception:
            failed = True
        if failed:
            raise HAError("ha.entity_state_unavailable")
        return result

    def read_candidate(self) -> EntityStateCandidate:
        if self.enabled is not True:
            raise HAError("ha.entity_read_disabled")
        if sys.version_info[:2] < (3, 11):
            raise HAError("ha.entity_runtime_unsupported")
        binding = self.binding
        if (not isinstance(binding, EntityBinding) or binding.status is not BindingState.APPROVED
                or "entity.read_state" not in binding.operations or not isinstance(self.source, UUID)
                or binding.identity.platform == "group" or binding.identity.entity_id.startswith("group.")
                or not isinstance(self.registry, FixedEntityRegistryReader)
                or self.registry.binding != binding or self.registry.source != self.source
                or not isinstance(self.client, ReadClient)):
            raise HAError("ha.entity_read_scope_denied")
        entity_id(binding.identity.entity_id)
        # Each trusted SOURCE + ENTITY gate is outside provider-availability
        # handling. Registry reader retains its own three repeated network gates.
        _gate(self.before_read, binding, "registry_before")
        before = self._fresh(self.registry.read_current(), binding)
        _gate(self.before_read, binding, "state")
        self._fresh(before, binding)
        # Existing ReadClient has no exact receipt timestamp. The read interval
        # begins BEFORE I/O; later decoding/registry reads never rejuvenate it.
        started_at, started = self._utcnow(), self._clock()
        if not _utc(started_at):
            raise HAError("ha.entity_clock_invalid")
        state = self._state(binding.identity.entity_id)
        completed, completed_at = self._clock(), self._utcnow()
        if not _utc(started_at) or not _utc(completed_at) or completed < started or completed_at < started_at:
            raise HAError("ha.entity_clock_invalid")
        if not 0 <= completed - started <= 2:
            raise HAError("ha.state_candidate_stale")
        self._fresh(before, binding)
        _gate(self.before_read, binding, "registry_after")
        self._fresh(before, binding)
        after = self._fresh(self.registry.read_current(), binding)
        candidate = EntityStateCandidate(binding, self.source, state.state, state.last_updated,
            started_at, started, completed_at, completed, before, after)
        return candidate.require_fresh(binding, self.source, now_monotonic=self._clock())

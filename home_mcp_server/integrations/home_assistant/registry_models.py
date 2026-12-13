"""Immutable one-shot observations, not permissions or remote compare-and-swap."""
from dataclasses import dataclass
from datetime import datetime, timedelta
import hashlib
import json
import math
from uuid import UUID

from .models import EntityBinding, EntityIdentity, HAError


def finite_number(value):
    try:
        return type(value) in (int, float) and math.isfinite(value)
    except OverflowError:
        return False


@dataclass(frozen=True, slots=True, repr=False)
class EntityRegistryObservation:
    binding: EntityBinding
    source_connection_id: UUID
    identity: EntityIdentity
    modified_at: int | float
    observed_at: datetime
    observed_monotonic: float
    provider_version: str
    request_id: int = 1

    def __post_init__(self):
        if (not isinstance(self.binding, EntityBinding) or self.identity != self.binding.identity
                or not isinstance(self.source_connection_id, UUID)
                or not finite_number(self.modified_at) or not finite_number(self.observed_monotonic)
                or not isinstance(self.observed_at, datetime) or self.observed_at.utcoffset() != timedelta(0)
                or self.provider_version != "2026.12.2" or type(self.request_id) is not int or self.request_id != 1):
            raise HAError("ha.invalid_registry_observation")

    def require_fresh(self, binding: EntityBinding, source_connection_id: UUID, *, now_monotonic: float):
        if (binding != self.binding or source_connection_id != self.source_connection_id
                or not finite_number(now_monotonic)):
            raise HAError("ha.registry_observation_stale")
        age = now_monotonic - self.observed_monotonic
        if not math.isfinite(age) or not 0 <= age <= 2:
            raise HAError("ha.registry_observation_stale")
        return self

    @property
    def facts_sha256(self):
        value = {"binding_id": str(self.binding.id), "source": str(self.source_connection_id),
                 "registry_id": self.identity.registry_id, "entity_id": self.identity.entity_id,
                 "platform": self.identity.platform, "unique_id": self.identity.unique_id,
                 "device_id": self.identity.device_id, "modified_at": self.modified_at,
                 "disabled_by": None, "hidden_by": None, "provider_version": self.provider_version}
        return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()

"""Connector facts and maximum scope; canonical security owns all user grants."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
import re
from uuid import UUID

from ...security.models import ResourceRef, SharingScope, require_aware


class HAError(ValueError):
    """Stable codes only: never include upstream data or credentials."""


def _identifier(value: str) -> None:
    if not isinstance(value, str) or not value.strip() or len(value) > 512 or any(ord(c) < 32 for c in value):
        raise HAError("ha.invalid_fact_identity")


def entity_id(value: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[a-z_]+\.[a-z0-9_]+", value) is None or len(value) > 255:
        raise HAError("ha.invalid_entity_id")
    return value


class BindingState(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    QUARANTINED = "quarantined"


@dataclass(frozen=True, slots=True)
class EntityIdentity:
    registry_id: str
    entity_id: str
    platform: str
    unique_id: str
    device_id: str | None

    def __post_init__(self):
        entity_id(self.entity_id)
        if any(not isinstance(v, str) or not v.strip() or len(v) > 512
               for v in (self.registry_id, self.platform, self.unique_id)):
            raise HAError("ha.invalid_registry_identity")
        if self.device_id is not None and (not isinstance(self.device_id, str) or not self.device_id):
            raise HAError("ha.invalid_device_identity")


@dataclass(frozen=True, slots=True)
class EntityState:
    entity_id: str
    state: str
    last_updated: datetime

    def __post_init__(self):
        entity_id(self.entity_id)
        require_aware(self.last_updated, "last_updated")
        if not isinstance(self.state, str) or len(self.state) > 255:
            raise HAError("ha.invalid_state")


@dataclass(frozen=True, slots=True)
class DeviceFact:
    id: str
    area_id: str | None

    def __post_init__(self):
        _identifier(self.id)
        if self.area_id is not None:
            _identifier(self.area_id)


@dataclass(frozen=True, slots=True)
class AreaFact:
    id: str

    def __post_init__(self):
        _identifier(self.id)


@dataclass(frozen=True, slots=True)
class ServiceFact:
    domain: str
    service: str

    def __post_init__(self):
        entity_id(self.domain + "." + self.service)


@dataclass(frozen=True, slots=True)
class DiscoverySnapshot:
    instance_id: UUID
    entities: tuple[EntityIdentity, ...]
    devices: tuple[DeviceFact, ...] = ()
    areas: tuple[AreaFact, ...] = ()
    services: tuple[ServiceFact, ...] = ()

    def __post_init__(self):
        if not isinstance(self.instance_id, UUID):
            raise HAError("ha.invalid_inventory")
        for name in ("entities", "devices", "areas", "services"):
            object.__setattr__(self, name, tuple(getattr(self, name)))
        for values, expected in ((self.entities, EntityIdentity), (self.devices, DeviceFact),
                                 (self.areas, AreaFact), (self.services, ServiceFact)):
            if len(values) > 10000 or any(not isinstance(v, expected) for v in values):
                raise HAError("ha.invalid_inventory")
        if len(self.entities) > 10000 or len({e.registry_id for e in self.entities}) != len(self.entities):
            raise HAError("ha.invalid_inventory")
        if len({e.entity_id for e in self.entities}) != len(self.entities):
            raise HAError("ha.duplicate_entity_id")
        for identifiers in ([d.id for d in self.devices], [a.id for a in self.areas],
                            [(s.domain, s.service) for s in self.services],
                            [(e.entity_id.split('.')[0], e.platform, e.unique_id) for e in self.entities]):
            if len(set(identifiers)) != len(identifiers):
                raise HAError("ha.duplicate_inventory_identity")


@dataclass(frozen=True, slots=True)
class EntityBinding:
    id: UUID
    household_id: UUID
    instance_id: UUID
    identity: EntityIdentity
    status: BindingState = BindingState.PENDING
    operations: tuple[str, ...] = ()

    def __post_init__(self):
        if any(not isinstance(v, UUID) for v in (self.id, self.household_id, self.instance_id)) or not isinstance(self.identity, EntityIdentity):
            raise HAError("ha.invalid_binding_scope")
        object.__setattr__(self, "operations", tuple(self.operations))
        domain = self.identity.entity_id.split(".")[0]
        allowed = {"entity.read_state"}
        if domain in {"light", "switch"} and self.identity.platform != "group":
            allowed |= {f"{domain}.turn_on", f"{domain}.turn_off"}
        if not isinstance(self.status, BindingState) or set(self.operations) - allowed:
            raise HAError("ha.invalid_binding_scope")

    def resource(self) -> ResourceRef:
        return ResourceRef(self.household_id, "home_assistant.entity", str(self.id),
                           collection_id=str(self.instance_id), sharing_scope=SharingScope.HOUSEHOLD)


@dataclass(frozen=True, slots=True)
class BindingManifest:
    bindings: tuple[EntityBinding, ...] = ()

    def __post_init__(self):
        object.__setattr__(self, "bindings", tuple(self.bindings))
        keys = [(b.instance_id, b.identity.registry_id) for b in self.bindings]
        targets = [(b.instance_id, b.identity.entity_id) for b in self.bindings]
        if len({b.id for b in self.bindings}) != len(self.bindings) or len(set(keys)) != len(keys) or len(set(targets)) != len(targets):
            raise HAError("ha.duplicate_binding")

    def require(self, identifier: UUID, operation: str) -> EntityBinding:
        for binding in self.bindings:
            if binding.id == identifier and binding.status is BindingState.APPROVED and operation in binding.operations:
                return binding
        raise HAError("ha.target_unavailable")

    def verify_identity(self, binding: EntityBinding, snapshot: DiscoverySnapshot) -> None:
        matches = [e for e in snapshot.entities if e.registry_id == binding.identity.registry_id]
        if snapshot.instance_id != binding.instance_id or matches != [binding.identity]:
            raise HAError("ha.identity_changed")

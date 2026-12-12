"""Immutable, versioned connector identity metadata, never access grants."""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Iterable, Mapping
from uuid import UUID

from .models import SharingScope


def _id(value: Any) -> str:
    if not isinstance(value, str) or not value or value != value.strip() or len(value) > 256 or any(ord(c) < 32 for c in value):
        raise ValueError("Connector directory identifier is invalid.")
    return value


@dataclass(frozen=True, slots=True)
class ConnectorResourceDirectory:
    connector_audience: str
    collection_id: str
    person_by_member_id: Mapping[str, UUID | None]
    person_by_label_id: Mapping[str, UUID | None]
    visibility_by_label_id: Mapping[str, SharingScope]
    category_by_label_id: Mapping[str, str]

    def __post_init__(self) -> None:
        _id(self.connector_audience)
        _id(self.collection_id)
        for name in ("person_by_member_id", "person_by_label_id", "visibility_by_label_id", "category_by_label_id"):
            values = dict(getattr(self, name))
            for key, value in values.items():
                _id(key)
                if name.startswith("person_") and value is not None and not isinstance(value, UUID):
                    raise ValueError("Connector person binding must be a UUID or null.")
                if name == "visibility_by_label_id" and not isinstance(value, SharingScope):
                    raise ValueError("Connector visibility binding must use SharingScope.")
                if name == "category_by_label_id":
                    _id(value)
            object.__setattr__(self, name, MappingProxyType(values))
        label_sets = [set(self.person_by_label_id), set(self.visibility_by_label_id), set(self.category_by_label_id)]
        if sum(map(len, label_sets)) != len(set().union(*label_sets)):
            raise ValueError("Connector label roles must be disjoint.")

    def to_json(self) -> dict[str, Any]:
        return {
            "connector_audience": self.connector_audience,
            "collection_id": self.collection_id,
            "people": [
                {"kind": kind, "external_id": key, "principal_id": str(owner) if owner else None}
                for kind, values in (("member", self.person_by_member_id), ("assignment_label", self.person_by_label_id))
                for key, owner in sorted(values.items())
            ],
            "visibility": [{"external_id": key, "scope": scope.value} for key, scope in sorted(self.visibility_by_label_id.items())],
            "categories": [{"external_id": key, "category_key": value} for key, value in sorted(self.category_by_label_id.items())],
        }


@dataclass(frozen=True, slots=True, init=False)
class ConnectorDirectoryRegistry:
    _directories: Mapping[tuple[str, str], ConnectorResourceDirectory]

    def __init__(self, directories: Iterable[ConnectorResourceDirectory] = ()) -> None:
        result = {}
        for directory in directories:
            key = (directory.connector_audience, directory.collection_id)
            if key in result:
                raise ValueError("Duplicate connector collection directory.")
            result[key] = directory
        object.__setattr__(self, "_directories", MappingProxyType(result))

    def for_collection(self, connector_audience: str, collection_id: str) -> ConnectorResourceDirectory | None:
        return self._directories.get((connector_audience, collection_id))

    def to_json(self) -> list[dict[str, Any]]:
        return [directory.to_json() for _, directory in sorted(self._directories.items())]


def parse_connector_directories(value: Any, known_principals: set[UUID]) -> ConnectorDirectoryRegistry:
    if not isinstance(value, list):
        raise ValueError("connector_directories must be a list.")
    directories = []
    for record in value:
        if not isinstance(record, dict) or set(record) - {"connector_audience", "collection_id", "people", "visibility", "categories"}:
            raise ValueError("Invalid connector directory record.")
        maps: dict[str, dict] = {"member": {}, "assignment_label": {}, "visibility": {}, "category": {}}
        for field in ("people", "visibility", "categories"):
            entries = record.get(field, [])
            if not isinstance(entries, list):
                raise ValueError("Connector directory entries must be lists.")
            for entry in entries:
                if not isinstance(entry, dict):
                    raise ValueError("Invalid connector directory entry.")
                identifier = _id(entry.get("external_id"))
                if field == "people":
                    kind = entry.get("kind")
                    if kind not in {"member", "assignment_label"} or set(entry) != {"kind", "external_id", "principal_id"}:
                        raise ValueError("Invalid connector person binding.")
                    owner = UUID(str(entry["principal_id"])) if entry["principal_id"] is not None else None
                    if owner is not None and owner not in known_principals:
                        raise ValueError("Unknown connector principal binding.")
                elif field == "visibility":
                    if set(entry) != {"external_id", "scope"}:
                        raise ValueError("Invalid visibility binding.")
                    kind, owner = "visibility", SharingScope(entry["scope"])
                else:
                    if set(entry) != {"external_id", "category_key"}:
                        raise ValueError("Invalid category binding.")
                    kind, owner = "category", _id(entry["category_key"])
                if identifier in maps[kind]:
                    raise ValueError("Duplicate connector identifier.")
                maps[kind][identifier] = owner
        directories.append(ConnectorResourceDirectory(
            _id(record.get("connector_audience")), _id(record.get("collection_id")),
            maps["member"], maps["assignment_label"], maps["visibility"], maps["category"],
        ))
    return ConnectorDirectoryRegistry(directories)

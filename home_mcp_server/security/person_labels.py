"""Immutable canonical person metadata; never an authorization grant."""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Iterable, Mapping
import unicodedata
from uuid import UUID


def normalize_person_label(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("Person label must be text.")
    result = unicodedata.normalize("NFC", value.strip()).casefold()
    if not result or len(result) > 256 or any(ord(char) < 32 for char in result):
        raise ValueError("Person label is invalid.")
    return result


@dataclass(frozen=True, slots=True, init=False)
class PersonLabelDirectory:
    owner_by_label: Mapping[str, UUID | None]

    def __init__(self, entries: Iterable[tuple[str, UUID | None]] = ()) -> None:
        owners: dict[str, UUID | None] = {}
        principals: set[UUID] = set()
        for label, principal in entries:
            normalized = normalize_person_label(label)
            if normalized in owners:
                raise ValueError("Person labels must be unique after normalization.")
            if principal is not None:
                if not isinstance(principal, UUID) or principal in principals:
                    raise ValueError("Person-label principal bindings must be unique UUIDs.")
                principals.add(principal)
            owners[normalized] = principal
        object.__setattr__(self, "owner_by_label", MappingProxyType(owners))

    @property
    def known_labels(self) -> frozenset[str]:
        return frozenset(self.owner_by_label)

    def label_for_principal(self, principal_id: UUID) -> str | None:
        return next(
            (label for label, owner in self.owner_by_label.items() if owner == principal_id),
            None,
        )

    def owner_for_person_labels(self, labels: Iterable[str]) -> UUID | None:
        """Resolve domain-classified person facts; missing/mixed/unknown deny."""
        if isinstance(labels, (str, bytes)):
            return None
        try:
            normalized = {normalize_person_label(label) for label in labels}
        except (TypeError, ValueError):
            return None
        if len(normalized) != 1:
            return None
        return self.owner_by_label.get(next(iter(normalized)))

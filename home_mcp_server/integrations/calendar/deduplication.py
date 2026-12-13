"""Conservative correlation of already authorized projections, never write targets."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timezone
from typing import Iterable
from uuid import UUID

from .models import CalendarError, EventIdentity


@dataclass(frozen=True, slots=True, repr=False)
class CorrelationCandidate:
    identity: EventIdentity
    # Organizer is a stable provider-derived, trusted cross-source identity hint.
    # It is not mapped to a household principal and never grants access.
    organizer_key: str | None


@dataclass(frozen=True, slots=True)
class DuplicateGroup:
    event_ids: tuple[UUID, ...]


def duplicate_groups(candidates: Iterable[CorrelationCandidate]) -> tuple[DuplicateGroup, ...]:
    """Call only after authorization; emit opaque IDs, no content or hidden counts.

    Same UID + original occurrence + organizer on different sources is a possible
    duplicate. Conflicting same-source copies prevent grouping. Similar titles or
    starts are never used. Groups neither choose a winner nor collapse storage.
    """
    groups, seen = {}, set()
    for index, candidate in enumerate(candidates):
        if index >= 2000:
            raise CalendarError("calendar.deduplication_budget_exhausted")
        identity = candidate.identity
        if identity.event_id in seen:
            raise CalendarError("calendar.duplicate_provider_identity")
        seen.add(identity.event_id)
        if identity.uid is None or not candidate.organizer_key:
            continue
        original = identity.original_start
        if isinstance(original, datetime):
            occurrence = ("time", original.astimezone(timezone.utc).isoformat())
        elif type(original) is date:
            occurrence = ("date", original.isoformat())
        else:
            occurrence = ("master", None)
        key = (identity.uid, occurrence, candidate.organizer_key)
        groups.setdefault(key, []).append(identity)
    result = []
    for values in groups.values():
        sources = {value.source_id for value in values}
        if len(values) > 1 and len(values) == len(sources):
            result.append(DuplicateGroup(tuple(sorted((v.event_id for v in values), key=str))))
    return tuple(sorted(result, key=lambda group: tuple(map(str, group.event_ids))))

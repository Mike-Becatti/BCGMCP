"""Privacy projection consumes canonical decisions; this module defines no grants."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from typing import Mapping

from ...security.kernel import PolicySecurityKernel
from ...security.models import Action, RequestContext, SharingScope
from .models import AllDaySpan, CalendarError, CalendarSource, EventFacts


def project_events(kernel: PolicySecurityKernel, context: RequestContext,
                   source: CalendarSource, events: tuple[EventFacts, ...], *,
                   tools: Mapping[str, str], now: datetime) -> tuple[dict, ...]:
    """Identity must supply registered VIEW descriptors for all three projections.

    Candidate cache reads require a separate authorized source preflight. This
    final per-event filter never substitutes for that ingress/credential gate.
    Provider-private records narrow trusted source sharing to PRIVATE.
    """
    if set(tools) != {"free_busy", "summary", "details"} or len(set(tools.values())) != 3:
        raise CalendarError("calendar.invalid_projection_contract")
    if len(events) > 2000:
        raise CalendarError("calendar.projection_budget_exhausted")
    resources = []
    for event in events:
        if event.identity.source_id != source.source_id:
            raise CalendarError("calendar.source_mismatch")
        resource = source.resource("calendar.event", str(event.identity.event_id))
        if event.provider_private:
            resource = replace(resource, sharing_scope=SharingScope.PRIVATE)
        resources.append(resource)
    decisions = {}
    for level, tool_name in tools.items():
        descriptor = kernel.registry.get(tool_name)
        if (descriptor is None or descriptor.action is not Action.VIEW
                or descriptor.resource_type != "calendar.event"
                or descriptor.connector_audience != "calendar"
                or descriptor.operation != "calendar.read." + level):
            raise CalendarError("calendar.invalid_projection_contract")
        decisions[level] = kernel.batch_authorize(context, tool_name, tuple(resources), now)
    result = []
    for index, event in enumerate(events):
        level = next((name for name in ("details", "summary", "free_busy")
                      if decisions[name][index].allowed), None)
        if level is None or event.status == "cancelled" or event.span is None:
            continue
        all_day = isinstance(event.span, AllDaySpan)
        row = {"event_id": str(event.identity.event_id), "source_id": str(source.source_id),
               "projection": level, "all_day": all_day, "start": event.span.start.isoformat(),
               "end": event.span.end.isoformat(), "busy": event.busy}
        if not all_day:
            row["timezone"] = event.span.timezone_name
        if level in {"summary", "details"}:
            row["title"] = event.title
        if level == "details":
            row.update(description=event.description, location=event.location)
        result.append(row)
    return tuple(result)

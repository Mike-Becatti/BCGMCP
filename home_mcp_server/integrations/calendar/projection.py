"""Privacy projection consumes canonical decisions; this module defines no grants."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from enum import Enum
from typing import Mapping

from ...security.kernel import PolicySecurityKernel
from ...security.models import Action, RequestContext, ResourceRef, SharingScope
from .models import AllDaySpan, CalendarError, CalendarSource, EventFacts


class CalendarProjection(str,Enum):
    FREE_BUSY = "free_busy"
    SUMMARY = "summary"
    DETAILS = "details"


def classify_event_resource(source: CalendarSource,event: EventFacts) -> ResourceRef:
    """Trusted domain classification only. Does not authenticate or grant access."""
    if not isinstance(source,CalendarSource) or not isinstance(event,EventFacts):
        raise CalendarError("calendar.invalid_classification")
    if event.identity.source_id != source.source_id:
        raise CalendarError("calendar.source_mismatch")
    resource = source.resource("calendar.event",str(event.identity.event_id))
    if event.provider_private:
        resource = replace(resource,sharing_scope=SharingScope.PRIVATE)
    return resource


def project_event(event: EventFacts,authorized_projection: CalendarProjection) -> dict | None:
    """Pure content whitelist AFTER a fresh canonical durable decision.

    Enum possession is not authority; Core must derive it from its own authorized
    batch decision. No source/provider/event IDs, UID, version or attendees escape
    this helper. Core owns any external handle/DTO mapping.
    """
    if not isinstance(event,EventFacts) or not isinstance(authorized_projection,CalendarProjection):
        raise CalendarError("calendar.invalid_projection_contract")
    if event.status == "cancelled" or event.span is None:
        return None
    all_day = isinstance(event.span,AllDaySpan)
    row = {"projection":authorized_projection.value,"all_day":all_day,
           "start":event.span.start.isoformat(),"end":event.span.end.isoformat(),"busy":event.busy}
    if not all_day:
        row["timezone"] = event.span.timezone_name
    if authorized_projection in {CalendarProjection.SUMMARY,CalendarProjection.DETAILS}:
        row["title"] = event.title
    if authorized_projection is CalendarProjection.DETAILS:
        row.update(description=event.description,location=event.location)
    return row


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
    resources = [classify_event_resource(source,event) for event in events]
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
        if level is None:
            continue
        row = project_event(event,CalendarProjection(level))
        if row is not None:
            # Legacy parity only. New Core wire DTOs must use the pure helper
            # plus their approved handle projection, not this prototype wrapper.
            result.append({"event_id":str(event.identity.event_id),"source_id":str(source.source_id),**row})
    return tuple(result)

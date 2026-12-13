"""Inert prepared-edit construction and one-effect provider contract.

Core must supply canonical preflight, lease claim, fresh fact resolution and the
final pre-effect gate. No network writer, approval store or retry loop lives here.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import json
from typing import Mapping, Protocol

from ...security.models import Action, SharingScope, ToolSecurityDescriptor
from ...security.mutation_plans import CanonicalPreparedMutation, TargetFacts
from ...security.proposals import arguments_digest, canonical_arguments
from .google import normalize_event
from .models import CalendarError, CalendarSource, Provider, ZoneResolver


@dataclass(frozen=True, slots=True, repr=False)
class ProviderEffectResult:
    # Canonical coordinator records this; unknown effects are never retried.
    state: str
    provider_event_id: str | None = None
    provider_version: str | None = None

    def __post_init__(self):
        if self.state not in {"succeeded", "failed_before_effect", "ambiguous_after_dispatch"}:
            raise CalendarError("calendar.invalid_effect_state")


class OneEffectCalendarWriter(Protocol):
    def apply_once(self, plan: CanonicalPreparedMutation, *, validate_before_effect) -> ProviderEffectResult:
        """Resolve fresh facts, invoke Core's gate, send one conditional request.

        The gate must be invoked after all reads and immediately before IO. It is
        Core's validate_before_effect(context, lease, freshly_rebuilt_plan, now),
        not a boolean supplied by a client. The writer cannot claim a proposal.
        Never retry, follow redirects or send multiple effects. The coordinator
        records the result even if caller/session is revoked during the request.
        This protocol alone grants no authority; no implementation is activated.
        """
        ...


def prepare_google_existing(
    *, source: CalendarSource, descriptor: ToolSecurityDescriptor,
    raw_event: Mapping, intent: Mapping, resolve_zone: ZoneResolver, observed_at: datetime,
) -> CanonicalPreparedMutation:
    """Build trusted facts after authorized source preflight; not a wire API.

    Only title/description/location updates and explicit deletes are initially
    planned. Time/recurrence/attendee changes require later provider-specific
    review. Unknown provider fields are preserved in a full-update payload.
    Identity/Core must review new descriptor registration and preflight wiring.
    """
    if (source.account.provider is not Provider.GOOGLE or not source.provider_can_write
            or descriptor.connector_audience != "calendar"
            or descriptor.resource_type != "calendar.event"
            or not descriptor.requires_prepared_mutation
            or descriptor.action not in {Action.UPDATE, Action.DELETE}
            or descriptor.operation != "calendar." + descriptor.action.value):
        raise CalendarError("calendar.invalid_mutation_contract")
    # Reuse canonical JSON validation/freezing/commitments. Never log this data.
    try:
        raw = json.loads(canonical_arguments(raw_event))
        original_intent = json.loads(canonical_arguments(intent))
    except Exception:
        raise CalendarError("calendar.invalid_mutation_payload") from None
    if (set(original_intent) != {"event_id", "scope", "changes", "notification_mode"}
            or original_intent["notification_mode"] not in {"all", "externalOnly", "none"}
            or not isinstance(original_intent["changes"], dict)):
        raise CalendarError("calendar.invalid_mutation_intent")
    facts = normalize_event(source, raw, resolve_zone)
    if facts.status == "cancelled" or facts.version is None or raw.get("locked") is True:
        raise CalendarError("calendar.event_not_editable")
    if original_intent["event_id"] != str(facts.identity.event_id):
        raise CalendarError("calendar.provider_identity_mismatch")
    expected_scope = "instance" if facts.identity.series_id is not None else "series" if facts.recurrence else "single"
    if original_intent["scope"] != expected_scope:
        raise CalendarError("calendar.recurrence_scope_changed")
    changes = original_intent["changes"]
    if descriptor.action is Action.DELETE:
        if changes:
            raise CalendarError("calendar.invalid_mutation_intent")
        payload = {}
    else:
        if not changes or set(changes) - {"summary", "description", "location"}:
            raise CalendarError("calendar.unsupported_mutation_fields")
        if any(not isinstance(value, str) or len(value) > 4096 for value in changes.values()):
            raise CalendarError("calendar.invalid_mutation_intent")
        payload = {**raw, **changes}
    resource = source.resource("calendar.event", str(facts.identity.event_id))
    if facts.provider_private:
        from dataclasses import replace
        resource = replace(resource, sharing_scope=SharingScope.PRIVATE)
    binding = {"schema_version": 1, "purpose": "calendar_google_existing",
               "source_id": str(source.source_id), "binding_version": source.binding_version,
               "account_id": str(source.account.account_id), "credential_version": source.account.credential_version,
               "provider_calendar_id": source.provider_calendar_id,
               "snapshot": raw, "scope": expected_scope}
    revision = arguments_digest(binding)
    effective = {"provider": "google", "calendar_id": source.provider_calendar_id,
                 "event_id": facts.identity.provider_event_id, "if_match": facts.version,
                 "method": "DELETE" if descriptor.action is Action.DELETE else "PUT",
                 "send_updates": original_intent["notification_mode"], "event": payload}
    summary = {"schema_version": 1,
               "summary": "Delete calendar event" if descriptor.action is Action.DELETE else "Update calendar event",
               "changes": {"title": facts.title, "scope": expected_scope,
                           "fields": changes, "notification_mode": original_intent["notification_mode"],
                           "attendee_count": len(raw.get("attendees", []))}}
    return CanonicalPreparedMutation(descriptor.tool_name, descriptor.operation, original_intent,
                                     effective, TargetFacts(resource, facts.version, revision), (),
                                     summary, revision, observed_at)

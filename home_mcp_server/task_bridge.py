"""Core translation of trusted Domain facts into canonical security records."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping

from .integrations.tasks.domain import PreparedTaskMutation, TaskResourceFacts
from .security.models import RequestContext, ResourceRef, ToolSecurityDescriptor
from .security.mutation_plans import CanonicalPreparedMutation, TargetFacts, make_planned_create_target
from .security.proposals import arguments_digest


def prepare_security_record(
    context: RequestContext,
    descriptor: ToolSecurityDescriptor,
    prepared: PreparedTaskMutation,
    *,
    original_intent: Mapping[str, Any],
    collection_id: str,
    now: datetime,
) -> CanonicalPreparedMutation:
    """Translate trusted plans; never authorizes or accepts wire target facts."""
    if not isinstance(prepared, PreparedTaskMutation) or (
        prepared.tool_name != descriptor.tool_name
        or prepared.operation != descriptor.operation
        or arguments_digest(prepared.intent_arguments) != arguments_digest(original_intent)
    ):
        raise ValueError("Prepared intent does not match the registered operation.")
    def resource(facts: TaskResourceFacts) -> ResourceRef:
        if (
            not isinstance(facts, TaskResourceFacts)
            or facts.provider != descriptor.connector_audience
            or facts.resource_type != descriptor.resource_type
            or facts.collection_id != collection_id
        ):
            raise ValueError("Prepared target does not match the registered collection and type.")
        if facts.resource_id is None:
            if (
                facts != prepared.targets.primary
                or descriptor.tool_name not in {"trello_create_home_card", "todoist_create_daily_routine"}
            ):
                raise ValueError("Only top-level creation may use a planned target.")
            return make_planned_create_target(
                context, descriptor, intent_arguments=original_intent,
                effective_payload=prepared.effective_payload,
                owner_principal_id=facts.owner_principal_id, sharing_scope=facts.sharing,
                collection_id=collection_id,
                destination_facts_sha256=prepared.revision_digest,
                initial_facts_sha256=prepared.targets.revision_digest,
            )
        if not facts.resource_id or facts.resource_id.startswith(("new:", "collection:")):
            raise ValueError("Reserved target namespaces are not actual provider IDs.")
        return ResourceRef(
            context.household_id, facts.resource_type, facts.resource_id,
            owner_principal_id=facts.owner_principal_id,
            collection_id=collection_id, sharing_scope=facts.sharing,
        )

    primary = TargetFacts(resource(prepared.targets.primary), None, prepared.targets.revision_digest)
    affected: list[TargetFacts] = []
    seen = {primary.resource}
    for item in prepared.targets.affected:
        selected = resource(item)
        if selected not in seen:
            affected.append(TargetFacts(selected, None, prepared.targets.revision_digest))
            seen.add(selected)
    return CanonicalPreparedMutation(
        descriptor.tool_name, descriptor.operation,
        original_intent, prepared.effective_payload, primary, tuple(affected),
        prepared.confirmation_summary, prepared.revision_digest, now,
    )

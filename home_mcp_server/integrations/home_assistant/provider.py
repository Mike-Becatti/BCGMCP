"""In-process adapter seams; no RPC, tool registration, policy, or identity store."""
from __future__ import annotations

from datetime import datetime
import inspect
from typing import Protocol
from uuid import UUID

from ...security.models import Action, AuthorizedToolCall, RequestContext, ResourceRef, SharingScope
from ...security.mutation_plans import CanonicalPreparedMutation, TargetFacts
from ...security.proposals import ConnectorEffect, canonical_task_digest
from .client import ReadClient
from .models import BindingManifest, DiscoverySnapshot, HAError


class Authorization(Protocol):
    def __call__(self, context: RequestContext, action: Action, operation: str,
                 resource: ResourceRef) -> AuthorizedToolCall: ...


class RegistryFacts(Protocol):
    def __call__(self) -> DiscoverySnapshot: ...


class OneEffectTransport(Protocol):
    def set_power(self, domain: str, entity_id: str, desired: str) -> None: ...


class FinalGate(Protocol):
    # The broker closes over the canonical claimed lease and calls
    # PreparedMutationService.validate_before_effect with this fresh plan.
    def __call__(self, prepared: CanonicalPreparedMutation) -> None: ...


class Provider:
    def __init__(self, client: ReadClient, manifest: BindingManifest, authorize: Authorization,
                 registry: RegistryFacts, *, enabled: bool = False):
        self.client, self.manifest, self.authorize, self.registry = client, manifest, authorize, registry
        self.enabled = enabled

    def _authorize(self, context, action, operation, resource):
        if self.enabled is not True:
            raise HAError("ha.disabled")
        call = self.authorize(context, action, operation, resource)
        if (not isinstance(call, AuthorizedToolCall) or call.context != context or call.resource != resource
                or call.descriptor.action is not action or call.descriptor.operation != operation
                or call.descriptor.connector_audience != "home_assistant"
                or resource.household_id != context.household_id):
            raise HAError("ha.authorization_binding_invalid")
        return call

    def _binding(self, context, identifier, operation):
        if self.enabled is not True:
            raise HAError("ha.disabled")
        binding = self.manifest.require(identifier, operation)
        if binding.household_id != context.household_id:
            raise HAError("ha.target_unavailable")
        return binding

    def state(self, context: RequestContext, identifier: UUID):
        binding = self._binding(context, identifier, "entity.read_state")
        self._authorize(context, Action.VIEW, "entity.read_state", binding.resource())
        self.manifest.verify_identity(binding, self.registry())
        value = self.client.state(binding.identity.entity_id)
        # No attributes, location, friendly names, HA user/context IDs, or tokens.
        return {"id": str(binding.id), "state": value.state, "last_updated": value.last_updated.isoformat()}

    def discover(self, context: RequestContext, instance_id: UUID):
        resource = ResourceRef(context.household_id, "home_assistant.instance", str(instance_id),
                               collection_id=str(instance_id), sharing_scope=SharingScope.HOUSEHOLD)
        self._authorize(context, Action.ADMINISTER, "inventory.discover", resource)
        snapshot = self.registry()
        if snapshot.instance_id != instance_id:
            raise HAError("ha.instance_mismatch")
        return snapshot, self.client.discovery_states(), self.client.discovery_services()

    def plan_power(self, context: RequestContext, identifier: UUID, desired: str, *, now: datetime):
        if desired not in {"on", "off"}:
            raise HAError("ha.invalid_power_intent")
        # Manifest lookup cannot authorize: canonical callback must also allow.
        binding = self._binding(context, identifier, "entity.read_state")
        self._authorize(context, Action.VIEW, "entity.read_state", binding.resource())
        domain = binding.identity.entity_id.split(".")[0]
        operation = f"{domain}.turn_{desired}"
        self.manifest.require(identifier, operation)
        call = self._authorize(context, Action.CONTROL, operation, binding.resource())
        if not call.descriptor.requires_prepared_mutation:
            raise HAError("ha.prepared_mutation_required")
        snapshot = self.registry()
        self.manifest.verify_identity(binding, snapshot)
        if not any(s.domain == domain and s.service == f"turn_{desired}" for s in snapshot.services):
            raise HAError("ha.capability_unavailable")
        state = self.client.state(binding.identity.entity_id)
        if state.state not in {"on", "off"}:
            raise HAError("ha.state_unavailable")
        commitment = canonical_task_digest({"schema_version": 1, "purpose": "ha.power_facts",
            "binding": str(binding.id), "instance": str(binding.instance_id),
            "registry": binding.identity.registry_id, "entity": binding.identity.entity_id,
            "platform": binding.identity.platform, "unique_id": binding.identity.unique_id,
            "device": binding.identity.device_id, "operation": operation,
            "state": state.state, "updated": state.last_updated.isoformat()})
        target = TargetFacts(binding.resource(), state.last_updated.isoformat(), commitment)
        return CanonicalPreparedMutation(call.descriptor.tool_name, operation,
            {"id": str(identifier), "desired": desired},
            {"domain": domain, "entity_id": binding.identity.entity_id, "desired": desired},
            target, (), {"schema_version": 1, "summary": f"Set approved {domain} power {desired}",
                         "changes": {"id": str(identifier), "power": {"from": state.state, "to": desired}}},
            commitment, now)

    def execute_power(self, context, prepared, transport: OneEffectTransport, final_gate: FinalGate,
                      *, now: datetime, controls_enabled: bool = False) -> ConnectorEffect:
        """A broker-owned confirmed lease is mandatory via final_gate. No retries.

        This method has no production write transport. A matching HA state is an
        observed software postcondition, never proof of physical actuation.
        """
        if self.enabled is not True:
            raise HAError("ha.disabled")
        if controls_enabled is not True:
            raise HAError("ha.controls_disabled")
        if not callable(final_gate) or inspect.iscoroutinefunction(final_gate):
            raise HAError("ha.invalid_final_gate")
        if not isinstance(prepared, CanonicalPreparedMutation):
            raise HAError("ha.invalid_plan")
        fresh = self.plan_power(context, UUID(prepared.intent_arguments["id"]),
                                prepared.intent_arguments["desired"], now=now)
        if fresh.to_json(include_resolution_time=False) != prepared.to_json(include_resolution_time=False):
            raise HAError("ha.plan_changed")
        # The canonical gate is synchronous and signals success only by returning
        # None. In particular, an unawaited async gate has not authorized anything.
        gate_result = final_gate(fresh)
        if inspect.isawaitable(gate_result):
            if inspect.iscoroutine(gate_result):
                gate_result.close()
            raise HAError("ha.invalid_final_gate")
        if gate_result is not None:
            raise HAError("ha.invalid_final_gate")
        try:
            payload = fresh.effective_payload
            transport.set_power(payload["domain"], payload["entity_id"], payload["desired"])
            result = self.client.state(payload["entity_id"])
            return ConnectorEffect.SUCCEEDED if result.state == payload["desired"] else ConnectorEffect.UNKNOWN
        except Exception:
            return ConnectorEffect.UNKNOWN

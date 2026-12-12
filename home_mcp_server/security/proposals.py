from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from enum import Enum
import hashlib
import hmac
import json
import math
import secrets
import threading
import unicodedata
from typing import Any, Mapping
from uuid import UUID, uuid4

from .models import (
    Action,
    AuthorizationDecision,
    RequestContext,
    ResourceRef,
    StartupProfile,
    ToolSecurityDescriptor,
    require_aware,
)
from .kernel import PolicySecurityKernel


NORMALIZATION_VERSION = "bcgmcp-json-v1"


class MutationState(str, Enum):
    PROPOSED = "proposed"
    CONFIRMED = "confirmed"
    CLAIMED = "claimed"
    EXECUTING = "executing"
    SUCCEEDED = "succeeded"
    FAILED_BEFORE_EFFECT = "failed_before_effect"
    AMBIGUOUS_AFTER_DISPATCH = "ambiguous_after_dispatch"
    REJECTED = "rejected"
    EXPIRED = "expired"


class ConnectorEffect(str, Enum):
    SUCCEEDED = "succeeded"
    NO_EFFECT = "no_effect"
    UNKNOWN = "unknown"


class ProposalError(ValueError):
    def __init__(self, reason_code: str) -> None:
        self.reason_code = reason_code
        super().__init__(reason_code)


def _normalize(value: Any) -> Any:
    if value is None or isinstance(value, bool) or isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("Non-finite numbers are not valid proposal arguments.")
        return value
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, (list, tuple)):
        return [_normalize(item) for item in value]
    if isinstance(value, Mapping):
        normalized: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("Proposal argument object keys must be strings.")
            normalized_key = unicodedata.normalize("NFC", key)
            if normalized_key in normalized:
                raise ValueError("Proposal arguments contain duplicate normalized keys.")
            normalized[normalized_key] = _normalize(item)
        return normalized
    raise ValueError(f"Unsupported proposal argument type: {type(value).__name__}")


def canonical_arguments(arguments: Mapping[str, Any]) -> bytes:
    normalized = _normalize(arguments)
    return json.dumps(
        normalized,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def arguments_digest(arguments: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_arguments(arguments)).hexdigest()


def canonical_task_digest(value: Mapping[str, Any]) -> str:
    if not isinstance(value, Mapping):
        raise ValueError("Task digest input must be a JSON object.")
    return hashlib.sha256(b"bcgmcp-task-mutation-facts-v1\0" + canonical_arguments(value)).hexdigest()


@dataclass(frozen=True, slots=True)
class ProposalBinding:
    proposal_id: UUID
    nonce_sha256: str
    normalization_version: str
    startup_profile: StartupProfile
    principal_id: UUID
    session_id: UUID
    descriptor_id: str
    descriptor_version: int
    tool_name: str
    action: Action
    operation: str
    risk_class: str
    resource: ResourceRef
    normalized_arguments_sha256: str
    policy_version: int
    issued_at: datetime
    expires_at: datetime

    def __post_init__(self) -> None:
        require_aware(self.issued_at, "issued_at")
        require_aware(self.expires_at, "expires_at")
        if self.expires_at <= self.issued_at:
            raise ValueError("Proposal expiry must follow issuance.")


@dataclass(frozen=True, slots=True)
class ProposalHandle:
    proposal_id: UUID
    nonce: str


@dataclass(frozen=True, slots=True)
class ProposalRecord:
    binding: ProposalBinding
    state: MutationState
    updated_at: datetime
    version: int = 1


class InMemoryProposalStore:
    """Test/reference store demonstrating atomic, single-use proposal claims."""

    def __init__(self) -> None:
        self._records: dict[UUID, ProposalRecord] = {}
        self._lock = threading.RLock()

    def propose(
        self,
        context: RequestContext,
        descriptor: ToolSecurityDescriptor,
        resource: ResourceRef,
        arguments: Mapping[str, Any],
        *,
        now: datetime,
        lifetime: timedelta,
    ) -> ProposalHandle:
        require_aware(now, "now")
        if lifetime <= timedelta(0):
            raise ValueError("Proposal lifetime must be positive.")
        if context.household_id != resource.household_id:
            raise ProposalError("resource.cross_household")
        nonce = secrets.token_urlsafe(32)
        binding = ProposalBinding(
            proposal_id=uuid4(),
            nonce_sha256=hashlib.sha256(nonce.encode("utf-8")).hexdigest(),
            normalization_version=NORMALIZATION_VERSION,
            startup_profile=context.startup_profile,
            principal_id=context.principal_id,
            session_id=context.session_id,
            descriptor_id=descriptor.descriptor_id,
            descriptor_version=descriptor.descriptor_version,
            tool_name=descriptor.tool_name,
            action=descriptor.action,
            operation=descriptor.operation,
            risk_class=descriptor.risk_class,
            resource=resource,
            normalized_arguments_sha256=arguments_digest(arguments),
            policy_version=context.policy_version,
            issued_at=now,
            expires_at=now + lifetime,
        )
        record = ProposalRecord(binding, MutationState.PROPOSED, now)
        with self._lock:
            self._records[binding.proposal_id] = record
        return ProposalHandle(binding.proposal_id, nonce)

    def get(self, proposal_id: UUID) -> ProposalRecord | None:
        with self._lock:
            return self._records.get(proposal_id)

    def claim(
        self,
        handle: ProposalHandle,
        context: RequestContext,
        descriptor: ToolSecurityDescriptor,
        resource: ResourceRef,
        arguments: Mapping[str, Any],
        decision: AuthorizationDecision,
        *,
        now: datetime,
    ) -> ProposalRecord:
        require_aware(now, "now")
        with self._lock:
            record = self._records.get(handle.proposal_id)
            if record is None:
                raise ProposalError("proposal.not_found")
            if record.state is not MutationState.PROPOSED:
                raise ProposalError("proposal.not_claimable")
            binding = record.binding
            if now >= binding.expires_at:
                expired = self._transition(record, MutationState.EXPIRED, now)
                self._records[handle.proposal_id] = expired
                raise ProposalError("proposal.expired")
            actual_nonce = hashlib.sha256(handle.nonce.encode("utf-8")).hexdigest()
            if not hmac.compare_digest(binding.nonce_sha256, actual_nonce):
                raise ProposalError("proposal.nonce_invalid")
            self._verify_binding(binding, context, descriptor, resource, arguments)
            if not decision.allowed:
                raise ProposalError("proposal.authorization_denied")
            if decision.policy_version != binding.policy_version:
                raise ProposalError("proposal.policy_changed")
            claimed = self._transition(record, MutationState.CLAIMED, now)
            self._records[handle.proposal_id] = claimed
            return claimed

    def mark_executing(self, proposal_id: UUID, *, now: datetime) -> ProposalRecord:
        return self._change(proposal_id, MutationState.CLAIMED, MutationState.EXECUTING, now)

    def mark_succeeded(self, proposal_id: UUID, *, now: datetime) -> ProposalRecord:
        return self._change(proposal_id, MutationState.EXECUTING, MutationState.SUCCEEDED, now)

    def mark_failed_before_effect(self, proposal_id: UUID, *, now: datetime) -> ProposalRecord:
        return self._change_from(
            proposal_id,
            (MutationState.CLAIMED, MutationState.EXECUTING),
            MutationState.FAILED_BEFORE_EFFECT,
            now,
        )

    def mark_ambiguous_after_dispatch(self, proposal_id: UUID, *, now: datetime) -> ProposalRecord:
        return self._change(
            proposal_id,
            MutationState.EXECUTING,
            MutationState.AMBIGUOUS_AFTER_DISPATCH,
            now,
        )

    def reject(self, proposal_id: UUID, *, now: datetime) -> ProposalRecord:
        return self._change(proposal_id, MutationState.PROPOSED, MutationState.REJECTED, now)

    def expire(self, proposal_id: UUID, *, now: datetime) -> ProposalRecord:
        return self._change(proposal_id, MutationState.PROPOSED, MutationState.EXPIRED, now)

    def record_connector_result(
        self,
        proposal_id: UUID,
        *,
        is_error: bool,
        now: datetime,
        effect: ConnectorEffect | None = None,
    ) -> ProposalRecord:
        """Classify a dispatched result conservatively.

        An upstream isError response does not prove that no external effect occurred.
        Without an explicit connector assertion, it is ambiguous.
        """
        if effect is None:
            effect = ConnectorEffect.UNKNOWN if is_error else ConnectorEffect.SUCCEEDED
        if is_error:
            if effect is ConnectorEffect.NO_EFFECT:
                return self.mark_failed_before_effect(proposal_id, now=now)
            return self.mark_ambiguous_after_dispatch(proposal_id, now=now)
        if effect is ConnectorEffect.SUCCEEDED:
            return self.mark_succeeded(proposal_id, now=now)
        if effect is ConnectorEffect.NO_EFFECT:
            return self.mark_failed_before_effect(proposal_id, now=now)
        return self.mark_ambiguous_after_dispatch(proposal_id, now=now)

    def _change(
        self,
        proposal_id: UUID,
        expected: MutationState,
        target: MutationState,
        now: datetime,
    ) -> ProposalRecord:
        require_aware(now, "now")
        with self._lock:
            record = self._records.get(proposal_id)
            if record is None:
                raise ProposalError("proposal.not_found")
            if record.state is not expected:
                raise ProposalError("proposal.invalid_transition")
            changed = self._transition(record, target, now)
            self._records[proposal_id] = changed
            return changed

    def _change_from(
        self,
        proposal_id: UUID,
        expected: tuple[MutationState, ...],
        target: MutationState,
        now: datetime,
    ) -> ProposalRecord:
        require_aware(now, "now")
        with self._lock:
            record = self._records.get(proposal_id)
            if record is None:
                raise ProposalError("proposal.not_found")
            if record.state not in expected:
                raise ProposalError("proposal.invalid_transition")
            changed = self._transition(record, target, now)
            self._records[proposal_id] = changed
            return changed

    @staticmethod
    def _transition(record: ProposalRecord, target: MutationState, now: datetime) -> ProposalRecord:
        return replace(record, state=target, updated_at=now, version=record.version + 1)

    @staticmethod
    def _verify_binding(
        binding: ProposalBinding,
        context: RequestContext,
        descriptor: ToolSecurityDescriptor,
        resource: ResourceRef,
        arguments: Mapping[str, Any],
    ) -> None:
        if context.startup_profile is not binding.startup_profile:
            raise ProposalError("proposal.profile_changed")
        if context.principal_id != binding.principal_id:
            raise ProposalError("proposal.principal_changed")
        if context.session_id != binding.session_id:
            raise ProposalError("proposal.session_changed")
        if context.policy_version != binding.policy_version:
            raise ProposalError("proposal.policy_changed")
        descriptor_binding = (
            descriptor.descriptor_id,
            descriptor.descriptor_version,
            descriptor.tool_name,
            descriptor.action,
            descriptor.operation,
            descriptor.risk_class,
        )
        expected_descriptor = (
            binding.descriptor_id,
            binding.descriptor_version,
            binding.tool_name,
            binding.action,
            binding.operation,
            binding.risk_class,
        )
        if descriptor_binding != expected_descriptor:
            raise ProposalError("proposal.descriptor_changed")
        if resource != binding.resource:
            raise ProposalError("proposal.resource_changed")
        if arguments_digest(arguments) != binding.normalized_arguments_sha256:
            raise ProposalError("proposal.arguments_changed")


class ProposalService:
    """Canonical proposal API that authorizes both creation and atomic claim."""

    def __init__(self, store: InMemoryProposalStore, kernel: PolicySecurityKernel) -> None:
        self.store = store
        self.kernel = kernel

    def propose(
        self,
        context: RequestContext,
        tool_name: str,
        arguments: Mapping[str, Any],
        *,
        now: datetime,
        lifetime: timedelta,
    ) -> ProposalHandle:
        result = self.kernel.authorize_tool(context, tool_name, arguments, now)
        if not result.decision.allowed or result.authorized_call is None:
            raise ProposalError("proposal.authorization_denied")
        call = result.authorized_call
        return self.store.propose(
            call.context,
            call.descriptor,
            call.resource,
            call.arguments,
            now=now,
            lifetime=lifetime,
        )

    def claim(
        self,
        handle: ProposalHandle,
        context: RequestContext,
        tool_name: str,
        arguments: Mapping[str, Any],
        *,
        now: datetime,
    ) -> ProposalRecord:
        result = self.kernel.authorize_tool(context, tool_name, arguments, now)
        if not result.decision.allowed or result.authorized_call is None:
            raise ProposalError("proposal.authorization_denied")
        call = result.authorized_call
        return self.store.claim(
            handle,
            call.context,
            call.descriptor,
            call.resource,
            call.arguments,
            call.decision,
            now=now,
        )

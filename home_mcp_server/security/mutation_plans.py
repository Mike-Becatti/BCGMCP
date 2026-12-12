"""Frozen in-process mutation contracts. These objects are never wire authority."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import json
import re
from typing import Any, Mapping
from uuid import UUID

from .models import (
    Action, AuthorizedToolCall, RequestContext, ResourceRef, ResourceTargetKind,
    SharingScope, ToolSecurityDescriptor, freeze_json, require_aware,
    validate_target_resource_id,
)
from .proposals import arguments_digest, canonical_arguments, canonical_task_digest


def _sha(value: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ValueError("Invalid canonical SHA256 commitment.")
    return value


def resource_json(resource: ResourceRef) -> dict[str, Any]:
    return {
        "household_id": str(resource.household_id), "resource_type": resource.resource_type,
        "resource_id": resource.resource_id,
        "owner_principal_id": str(resource.owner_principal_id) if resource.owner_principal_id else None,
        "sensitivity": resource.sensitivity, "collection_id": resource.collection_id,
        "sharing_scope": resource.sharing_scope.value, "target_kind": resource.target_kind.value,
    }


def resource_from_json(value: Mapping[str, Any]) -> ResourceRef:
    return ResourceRef(
        UUID(value["household_id"]), value["resource_type"], value["resource_id"],
        UUID(value["owner_principal_id"]) if value["owner_principal_id"] else None,
        value["sensitivity"], value["collection_id"], SharingScope(value["sharing_scope"]),
        ResourceTargetKind(value["target_kind"]),
    )


@dataclass(frozen=True, slots=True)
class TargetFacts:
    resource: ResourceRef
    revision: str | None
    facts_sha256: str

    def __post_init__(self) -> None:
        _sha(self.facts_sha256)
        if not isinstance(self.resource, ResourceRef) or (self.revision is not None and not isinstance(self.revision, str)):
            raise ValueError("Invalid trusted target facts.")

    def to_json(self) -> dict[str, Any]:
        return {"resource": resource_json(self.resource), "revision": self.revision, "facts_sha256": self.facts_sha256}


@dataclass(frozen=True, slots=True, repr=False)
class CanonicalPreparedMutation:
    tool_name: str
    operation: str
    intent_arguments: Mapping[str, Any]
    effective_payload: Mapping[str, Any]
    primary: TargetFacts
    affected: tuple[TargetFacts, ...]
    confirmation_summary: Mapping[str, Any]
    revision_digest: str
    resolved_at: datetime

    def __post_init__(self) -> None:
        require_aware(self.resolved_at, "resolved_at")
        _sha(self.revision_digest)
        if not self.tool_name or not self.operation or not isinstance(self.primary, TargetFacts):
            raise ValueError("Invalid prepared mutation.")
        summary = self.confirmation_summary
        if (not isinstance(summary, Mapping)
            or set(summary) != {"schema_version", "summary", "changes"}
            or type(summary["schema_version"]) is not int or summary["schema_version"] != 1
            or not isinstance(summary["summary"], str) or not summary["summary"].strip()
            or not isinstance(summary["changes"], Mapping)):
            raise ValueError("Confirmation summary must use canonical schema_version 1 and a changes object.")
        for name in ("intent_arguments", "effective_payload", "confirmation_summary"):
            value = getattr(self, name)
            if not isinstance(value, Mapping):
                raise ValueError("Prepared mutation objects must be JSON mappings.")
            # Normalize before freezing: no string coercion, unsupported values,
            # duplicate normalized keys or mutable caller references survive.
            object.__setattr__(self, name, freeze_json(json.loads(canonical_arguments(value))))
        if (len(canonical_arguments(self.intent_arguments)) > 32768
            or len(canonical_arguments(self.effective_payload)) > 65536
            or len(canonical_arguments(self.confirmation_summary)) > 16384):
            raise ValueError("Prepared mutation payload exceeds its bound.")
        affected = tuple(self.affected)
        if any(not isinstance(item, TargetFacts) for item in affected) or len(affected) > 32:
            raise ValueError("Invalid affected targets.")
        object.__setattr__(self, "affected", affected)

    def to_json(self, *, include_resolution_time: bool = True) -> dict[str, Any]:
        result = {
            "tool_name": self.tool_name, "operation": self.operation,
            "intent_arguments": self.intent_arguments, "effective_payload": self.effective_payload,
            "primary": self.primary.to_json(), "affected": [item.to_json() for item in self.affected],
            "confirmation_summary": self.confirmation_summary, "revision_digest": self.revision_digest,
        }
        if include_resolution_time:
            result["resolved_at"] = self.resolved_at.isoformat()
        return result

    @classmethod
    def _from_stored_json(cls, value: Mapping[str, Any]) -> "CanonicalPreparedMutation":
        def facts(item: Mapping[str, Any]) -> TargetFacts:
            return TargetFacts(resource_from_json(item["resource"]), item["revision"], item["facts_sha256"])
        return cls(value["tool_name"], value["operation"], value["intent_arguments"],
                   value["effective_payload"], facts(value["primary"]),
                   tuple(facts(item) for item in value["affected"]), value["confirmation_summary"],
                   value["revision_digest"], datetime.fromisoformat(value["resolved_at"]))


def make_planned_create_target(
    context: RequestContext, descriptor: ToolSecurityDescriptor, *,
    intent_arguments: Mapping[str, Any], effective_payload: Mapping[str, Any],
    owner_principal_id: UUID | None, sharing_scope: SharingScope, collection_id: str,
    destination_facts_sha256: str, initial_facts_sha256: str,
) -> ResourceRef:
    if descriptor.action is not Action.CREATE or not collection_id or not isinstance(sharing_scope, SharingScope):
        raise ValueError("Planned creation requires CREATE and an exact collection.")
    digest = canonical_task_digest({
        "schema_version": 1, "purpose": "planned_create_target", "household_id": str(context.household_id),
        "descriptor_id": descriptor.descriptor_id, "descriptor_version": descriptor.descriptor_version,
        "tool_name": descriptor.tool_name, "operation": descriptor.operation, "resource_type": descriptor.resource_type,
        "intent_sha256": arguments_digest(intent_arguments),
        "effective_payload_sha256": canonical_task_digest({"schema_version": 1, "purpose": "effective_payload", "payload": effective_payload}),
        "owner_principal_id": str(owner_principal_id) if owner_principal_id else None,
        "sharing_scope": sharing_scope.value, "collection_id": collection_id,
        "destination_facts_sha256": _sha(destination_facts_sha256), "initial_facts_sha256": _sha(initial_facts_sha256),
    })
    return ResourceRef(context.household_id, descriptor.resource_type, f"new:{descriptor.operation}:{digest}",
                       owner_principal_id, collection_id=collection_id, sharing_scope=sharing_scope,
                       target_kind=ResourceTargetKind.PLANNED_CREATE)


@dataclass(frozen=True, slots=True)
class CreatedResourceReceipt:
    resource_type: str
    resource_id: str
    collection_id: str
    parent_resource_id: str | None
    owner_principal_id: UUID | None
    sharing_scope: SharingScope
    verified_facts_sha256: str

    def __post_init__(self) -> None:
        _sha(self.verified_facts_sha256)
        if not self.resource_type or not self.resource_id or self.resource_id.startswith("new:") or not self.collection_id:
            raise ValueError("Invalid created-resource receipt.")
        if not isinstance(self.sharing_scope, SharingScope):
            raise ValueError("Invalid receipt sharing scope.")

    def to_json(self) -> dict[str, Any]:
        return {"resource_type": self.resource_type, "resource_id": self.resource_id,
                "collection_id": self.collection_id, "parent_resource_id": self.parent_resource_id,
                "owner_principal_id": str(self.owner_principal_id) if self.owner_principal_id else None,
                "sharing_scope": self.sharing_scope.value, "verified_facts_sha256": self.verified_facts_sha256}


@dataclass(frozen=True, slots=True, repr=False)
class PreflightAuthorization:
    token: str
    tool_name: str
    operation: str
    collection_ids: tuple[str, ...]
    expires_at: datetime


@dataclass(frozen=True, slots=True, repr=False)
class PreparedAuthorization:
    context: RequestContext
    prepared: CanonicalPreparedMutation
    calls: tuple[AuthorizedToolCall, ...]


@dataclass(frozen=True, slots=True, repr=False)
class ProposalPreview:
    proposal_id: str
    tool_name: str
    action: str
    operation: str
    state: str
    expires_at: str
    binding_sha256: str
    arguments_sha256: str
    preview: Mapping[str, Any]

    @property
    def id(self) -> str:
        return self.proposal_id

    def to_json(self) -> dict[str, Any]:
        return {"proposal_id": self.proposal_id, "tool_name": self.tool_name, "action": self.action,
                "operation": self.operation, "state": self.state, "expires_at": self.expires_at,
                "binding_sha256": self.binding_sha256, "arguments_sha256": self.arguments_sha256,
                "preview": json.loads(canonical_arguments(self.preview))}


@dataclass(frozen=True, slots=True, repr=False)
class ProposalConfirmation:
    id: str
    tool_name: str
    action: str
    arguments_sha256: str
    binding_sha256: str
    evidence: str

    def to_json(self) -> dict[str, Any]:
        return {"id": self.id, "tool_name": self.tool_name, "action": self.action,
                "arguments_sha256": self.arguments_sha256, "binding_sha256": self.binding_sha256,
                "evidence": self.evidence}


@dataclass(frozen=True, slots=True)
class CreatedResourceSummary:
    resource_type: str
    resource_id: str
    parent_resource_id: str | None

    def to_json(self) -> dict[str, Any]:
        return {"resource_type": self.resource_type, "resource_id": self.resource_id,
                "parent_resource_id": self.parent_resource_id}


@dataclass(frozen=True, slots=True)
class ProposalStatus:
    proposal_id: str
    state: str
    updated_at: str
    expires_at: str
    retry_allowed: bool = False
    created_resources: tuple[CreatedResourceSummary, ...] = ()

    def to_json(self) -> dict[str, Any]:
        return {"proposal_id": self.proposal_id, "state": self.state, "updated_at": self.updated_at,
                "expires_at": self.expires_at, "retry_allowed": False,
                "created_resources": [item.to_json() for item in self.created_resources]}


@dataclass(frozen=True, slots=True, repr=False)
class PreparedProposalLease:
    proposal_id: UUID
    call: AuthorizedToolCall
    prepared: CanonicalPreparedMutation
    binding_sha256: str
    execution_token: str

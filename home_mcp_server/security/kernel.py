from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping

from .models import (
    AuthorizationDecision,
    AuthorizedToolCall,
    RequestContext,
    ResourceRef,
    ToolAuthorizationResult,
)
from .policy import DescriptorRegistry, PolicyEngine
from .person_labels import PersonLabelDirectory
from .connector_directory import ConnectorDirectoryRegistry


class PolicySecurityKernel:
    """Connector-independent tool authorization with fail-closed resolution."""

    def __init__(
        self,
        registry: DescriptorRegistry,
        policy: PolicyEngine,
        *,
        person_labels: PersonLabelDirectory | None = None,
        connector_directories: ConnectorDirectoryRegistry | None = None,
    ) -> None:
        self.registry = registry
        self.policy = policy
        self.person_labels = person_labels if person_labels is not None else PersonLabelDirectory()
        self.connector_directories = connector_directories if connector_directories is not None else ConnectorDirectoryRegistry()

    def authorize_tool(
        self,
        context: RequestContext | None,
        tool_name: str,
        arguments: Mapping[str, Any],
        now: datetime,
    ) -> ToolAuthorizationResult:
        if context is None:
            return self._denied("authentication.required")
        descriptor = self.registry.get(tool_name)
        if descriptor is None:
            return self._denied("tool.descriptor_missing")
        if not isinstance(arguments, Mapping):
            return self._denied("tool.arguments_invalid")
        try:
            resource = descriptor.target_resolver(context, arguments)
        except Exception:
            return self._denied("tool.target_invalid")
        decision = self.policy.authorize(context, descriptor, resource, now)
        if not decision.allowed:
            return ToolAuthorizationResult(decision)
        return ToolAuthorizationResult(
            decision,
            AuthorizedToolCall(context, descriptor, resource, arguments, decision),
        )

    def _denied(self, reason_code: str) -> ToolAuthorizationResult:
        return ToolAuthorizationResult(
            AuthorizationDecision(False, reason_code, self.policy.snapshot.version)
        )

    def batch_authorize(
        self,
        context: RequestContext | None,
        tool_name: str,
        resources: tuple[ResourceRef, ...],
        now: datetime,
    ) -> tuple[AuthorizationDecision, ...]:
        if context is None:
            denied = self._denied("authentication.required").decision
            return tuple(denied for _ in resources)
        descriptor = self.registry.get(tool_name)
        if descriptor is None:
            denied = self._denied("tool.descriptor_missing").decision
            return tuple(denied for _ in resources)
        return self.policy.batch_authorize(context, descriptor, resources, now)

    def list_authorized_resources(
        self,
        context: RequestContext | None,
        tool_name: str,
        resources: tuple[ResourceRef, ...],
        now: datetime,
    ) -> tuple[ResourceRef, ...]:
        decisions = self.batch_authorize(context, tool_name, resources, now)
        return tuple(resource for resource, decision in zip(resources, decisions) if decision.allowed)

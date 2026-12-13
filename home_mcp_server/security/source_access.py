"""In-process source-read composition; no loader, transport, or secret disclosure."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import inspect
import re
from types import MappingProxyType
from typing import Callable, Mapping, Protocol
from uuid import UUID

from .contracts import SecretStore, SecretValue
from .models import (
    Action, AuthorizationDecision, AuthorizedToolCall, RequestContext, ResourceRef,
    StartupProfile, ToolSecurityDescriptor, require_aware,
)
from .source_bindings import SourceBinding, SourceBindingRegistry, source_binding_fingerprint


_READ_CONTRACTS = MappingProxyType({
    "calendar": ("calendar.source.read", "calendar.source"),
    "home_assistant": ("instance.read", "home_assistant.instance"),
})


class SourceAccessError(PermissionError):
    """Stable source-access code, never a credential or upstream error."""


class ResourceAuthorizer(Protocol):
    def authorize_resource(self, context: RequestContext, tool_name: str, resource: ResourceRef,
                           *, now: datetime) -> AuthorizedToolCall: ...


def _fingerprint(value: object) -> None:
    if type(value) is not str or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise SourceAccessError("source.invalid_fingerprint")


def _close_coroutine(value: object) -> None:
    if inspect.iscoroutine(value):
        value.close()


@dataclass(frozen=True, slots=True, repr=False)
class SourceReadAccess:
    """An observation, not a portable proof accepted for credential selection."""
    binding: SourceBinding
    fingerprint: str
    call: AuthorizedToolCall

    def __post_init__(self) -> None:
        _fingerprint(self.fingerprint)
        if (type(self.binding) is not SourceBinding or type(self.call) is not AuthorizedToolCall
                or self.fingerprint != source_binding_fingerprint(self.binding)):
            raise SourceAccessError("source.invalid_access")


class SourceReadAuthority:
    def __init__(self, coordinator: ResourceAuthorizer, registry: SourceBindingRegistry, secrets: SecretStore,
                 *, read_tools: Mapping[str, str], clock: Callable[[], datetime]):
        if not isinstance(read_tools, Mapping):
            raise SourceAccessError("source.invalid_read_tools")
        tools = dict(read_tools)
        if (any(type(key) is not str or key not in _READ_CONTRACTS for key in tools)
                or any(type(value) is not str or re.fullmatch(r"[A-Za-z0-9_.:-]{1,256}", value) is None
                       for value in tools.values())
                or len(set(tools.values())) != len(tools)):
            raise SourceAccessError("source.invalid_read_tools")
        for port in (getattr(coordinator, "authorize_resource", None),
                     getattr(registry, "resolve_current", None), getattr(secrets, "resolve", None), clock):
            if not callable(port) or inspect.iscoroutinefunction(port):
                raise SourceAccessError("source.invalid_port")
        self._coordinator, self._registry, self._secrets = coordinator, registry, secrets
        self._read_tools, self._clock = MappingProxyType(tools), clock

    def _now(self) -> datetime:
        now = self._clock()
        if type(now) is not datetime:
            _close_coroutine(now)
            raise SourceAccessError("source.invalid_clock")
        try:
            require_aware(now, "now")
        except ValueError:
            raise SourceAccessError("source.invalid_clock") from None
        return now

    def authorize_source_read(self, context: RequestContext, connector_audience: str, source_id: UUID,
                              *, expected_fingerprint: str | None = None) -> SourceReadAccess:
        if (type(context) is not RequestContext or context.startup_profile is not StartupProfile.FAMILY
                or type(connector_audience) is not str or connector_audience not in self._read_tools
                or type(source_id) is not UUID or source_id.int == 0):
            raise SourceAccessError("source.access_denied")
        if expected_fingerprint is not None:
            _fingerprint(expected_fingerprint)
        # Registry and canonical errors intentionally propagate. They must not
        # become provider availability or a projection-level denial.
        binding = self._registry.resolve_current(context.household_id, connector_audience, source_id, now=self._now())
        if (type(binding) is not SourceBinding or binding.source_id != source_id
                or binding.account.household_id != context.household_id
                or binding.account.connector_audience != connector_audience
                or binding.resource.household_id != context.household_id
                or binding.active is not True or binding.account.active is not True):
            _close_coroutine(binding)
            raise SourceAccessError("source.invalid_binding")
        fingerprint = source_binding_fingerprint(binding)
        if expected_fingerprint is not None and fingerprint != expected_fingerprint:
            raise SourceAccessError("source.binding_changed")
        tool = self._read_tools[connector_audience]
        call = self._coordinator.authorize_resource(context, tool, binding.resource, now=self._now())
        operation, resource_type = _READ_CONTRACTS[connector_audience]
        if (type(call) is not AuthorizedToolCall or type(call.descriptor) is not ToolSecurityDescriptor
                or type(call.decision) is not AuthorizationDecision
                or type(call.context) is not RequestContext or type(call.resource) is not ResourceRef
                or call.context != context or call.resource != binding.resource
                or call.descriptor.tool_name != tool or call.descriptor.action is not Action.VIEW
                or call.descriptor.operation != operation or call.descriptor.resource_type != resource_type
                or call.descriptor.connector_audience != connector_audience
                or call.descriptor.requires_prepared_mutation is not False
                or call.decision.allowed is not True or type(call.decision.policy_version) is not int
                or call.decision.policy_version != context.policy_version
                or call.decision.operation != operation or call.decision.risk_class != call.descriptor.risk_class
                or not isinstance(call.arguments, Mapping) or call.arguments):
            _close_coroutine(call)
            raise SourceAccessError("source.authorization_binding_invalid")
        return SourceReadAccess(binding, fingerprint, call)

    def resolve_read_credential(self, context: RequestContext, connector_audience: str, source_id: UUID,
                                *, expected_fingerprint: str) -> SecretValue:
        _fingerprint(expected_fingerprint)
        before = self.authorize_source_read(context, connector_audience, source_id,
                                             expected_fingerprint=expected_fingerprint)
        # Only this secret-port call is redacted. Canonical authorization/audit
        # and registry failures before/after it remain outside this catch.
        try:
            value = self._secrets.resolve(before.binding.account.credential)
        except Exception:
            raise SourceAccessError("source.credential_unavailable") from None
        if type(value) is not SecretValue:
            _close_coroutine(value)
            raise SourceAccessError("source.credential_unavailable")
        self.authorize_source_read(context, connector_audience, source_id,
                                   expected_fingerprint=expected_fingerprint)
        # No reveal/serialization. Only a future trusted Core read-transport
        # factory may consume this exact reference's value; never a wire caller.
        return value

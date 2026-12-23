"""Internal dormant Google reads; canonical durable gates own all permissions."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime, timezone
import inspect
import time
from typing import Callable
from uuid import UUID, uuid4

from .runtime import FamilySecurityDependencies
from .security.contracts import SecretStore
from .security.factories import SqliteProposalCoordinator
from .security.kernel import PolicySecurityKernel
from .security.models import Action, RequestContext, StartupProfile, ToolAuthorizationResult, ToolSecurityDescriptor
from .security.source_access import SourceReadAuthority
from .security.source_bindings import SourceProvider
from .source_read_bindings import ReadSpec, resolve_calendar_zone
from .source_read_registry import ProtectedReadSpecRegistry
from .source_read_schemas import (
    CalendarItem, CalendarRead, Projection, GoogleSourceChoice, GoogleSourceView, encode_read_response,
)
from .integrations.calendar.https_read import GoogleHttpsReadTransport
from .integrations.calendar.projection import CalendarProjection, classify_event_resource, project_event
from .integrations.calendar.time_windows import WindowKind, civil_query_window
from .integrations.calendar.window_read import GoogleWindowReadAdapter, WindowReadBudget, WindowReadLimits


class SourceReadError(PermissionError):
    """Stable generic broker codes; no raw data in exceptions."""


MAX_FORMATTED_RESPONSE_BYTES = 8_388_608  # Whole single JSON-RPC frame INCLUDING LF.


def _projection_levels(maximum_projection: Projection) -> tuple[str, ...]:
    if type(maximum_projection) is not Projection:
        raise SourceReadError('source_read.invalid_projection_ceiling')
    levels = ('details', 'summary', 'free_busy')
    return levels[(Projection.DETAILS, Projection.SUMMARY, Projection.FREEBUSY).index(maximum_projection):]


def _check_formatter(formatter: Callable[[bytes], bytes] | None) -> None:
    if formatter is not None and (not callable(formatter)
            or inspect.iscoroutinefunction(formatter) or inspect.isasyncgenfunction(formatter)
            or inspect.iscoroutinefunction(getattr(formatter, '__call__', None))
            or inspect.isasyncgenfunction(getattr(formatter, '__call__', None))):
        raise SourceReadError('source_read.invalid_response_encoder')


def _format_response(body: bytes, formatter: Callable[[bytes], bytes] | None) -> bytes:
    if formatter is None:
        return body
    result = formatter(body)  # Trusted pure NONPUBLISHING serialization, never a grant or gate.
    if inspect.isawaitable(result):
        close = getattr(result, 'close', None)
        if not callable(close):
            close = getattr(result, 'cancel', None)
        if callable(close):
            cleanup = close()
            if inspect.iscoroutine(cleanup):
                cleanup.close()
        raise SourceReadError('source_read.invalid_response_encoder')
    if type(result) is not bytes:
        raise SourceReadError('source_read.invalid_response_encoder')
    if len(result) > MAX_FORMATTED_RESPONSE_BYTES:
        raise SourceReadError('source_read.formatted_response_limit')
    if not result.endswith(b'\n') or result.count(b'\n') != 1:
        raise SourceReadError('source_read.invalid_response_frame')
    return result


@dataclass(frozen=True, slots=True)
class GoogleReadTools:
    source: str
    details: str
    summary: str
    free_busy: str


class GoogleReadBroker:
    """Not registered/activated. A callable/port is never an authorization permit."""

    def __init__(self, security: FamilySecurityDependencies, registry: ProtectedReadSpecRegistry,
                 secrets: SecretStore, tools: GoogleReadTools, *, enabled: bool = False,
                 clock=lambda: datetime.now(timezone.utc), monotonic=time.monotonic):
        if (type(security) is not FamilySecurityDependencies or type(security.kernel) is not PolicySecurityKernel
                or type(security.proposals) is not SqliteProposalCoordinator
                or type(registry) is not ProtectedReadSpecRegistry or type(tools) is not GoogleReadTools
                or type(enabled) is not bool or not callable(clock) or not callable(monotonic)
                or inspect.iscoroutinefunction(clock) or inspect.iscoroutinefunction(monotonic)):
            raise SourceReadError('source_read.invalid_dependencies')
        self._security, self._registry, self._tools = security, registry, tools
        self._enabled, self._clock, self._monotonic = enabled, clock, monotonic
        self._check_tools()
        self._authority = SourceReadAuthority(security.proposals, registry, secrets,
            read_tools={'calendar': tools.source}, clock=clock)

    def _check_tools(self):
        names = (self._tools.source, self._tools.details, self._tools.summary, self._tools.free_busy)
        if any(type(n) is not str for n in names) or len(set(names)) != 4:
            raise SourceReadError('source_read.invalid_tools')
        for name, operation, kind in zip(names,
                ('calendar.source.read', 'calendar.read.details', 'calendar.read.summary', 'calendar.read.free_busy'),
                ('calendar.source', 'calendar.event', 'calendar.event', 'calendar.event')):
            d = self._security.kernel.registry.get(name)
            if (type(d) is not ToolSecurityDescriptor or d.action is not Action.VIEW or d.operation != operation
                    or d.resource_type != kind or d.connector_audience != 'calendar'
                    or d.requires_prepared_mutation is not False):
                raise SourceReadError('source_read.invalid_tools')

    def _now(self):
        value = self._clock()
        if type(value) is not datetime or value.tzinfo is None or value.utcoffset() is None:
            if inspect.iscoroutine(value):
                value.close()
            raise SourceReadError('source_read.invalid_clock')
        return value

    def _global(self, context, maximum_projection):
        self._check_tools()
        # EMPTY is deliberately durable even when there will be no candidate rows.
        for tool in (self._tools.source, *(getattr(self._tools, level) for level in _projection_levels(maximum_projection))):
            self._security.proposals.authorize_resources(context, tool, (), now=self._now())

    @staticmethod
    def _supported(spec: ReadSpec):
        b, t, i = spec.binding, spec.transport, spec.interpretation
        if (i.provider is not SourceProvider.GOOGLE or b.endpoint_policy_id != 'google-calendar-read-v1'
                or b.endpoint_policy_version != 1 or t.profile != 'google-https-expanded-window-v1'
                or t.endpoints != ('https://www.googleapis.com',) or t.methods != ('GET',)
                or i.parser_profile != 'google-event-v1' or i.query_profile != 'google-expanded-window-v1'
                or i.limits.max_gets > 8 or i.limits.max_pages > 8):
            raise SourceReadError('source_read.unsupported_profile')

    def _source_gate(self, context, spec):
        access = self._authority.authorize_source_read(context, 'calendar', spec.binding.source_id,
                                                       expected_fingerprint=spec.fingerprint)
        call = access.call
        descriptor = self._security.kernel.registry.require(self._tools.source)
        if (call.descriptor is not descriptor or call.context is not context
                or call.resource != spec.binding.resource or call.arguments
                or call.descriptor.action is not Action.VIEW or call.descriptor.connector_audience != 'calendar'
                or call.descriptor.operation != 'calendar.source.read' or call.descriptor.resource_type != 'calendar.source'
                or call.decision.allowed is not True or call.decision.operation != descriptor.operation
                or call.decision.risk_class != descriptor.risk_class):
            raise SourceReadError('source_read.authorization_changed')

    def _levels(self, context, resources, maximum_projection):
        decisions = {}
        levels = _projection_levels(maximum_projection)
        for level in levels:
            tool = getattr(self._tools, level)
            results = []
            for offset in range(0, max(1, len(resources)), 256):
                subset = resources[offset:offset + 256]
                result = self._security.proposals.authorize_resources(context, tool, subset, now=self._now())
                if type(result) is not tuple or len(result) != len(subset):
                    raise SourceReadError('source_read.invalid_authorization')
                for resource, item in zip(subset, result):
                    if type(item) is not ToolAuthorizationResult:
                        raise SourceReadError('source_read.invalid_authorization')
                    if item.decision.allowed and (item.authorized_call.context is not context
                            or item.authorized_call.resource is not resource
                            or item.authorized_call.descriptor is not self._security.kernel.registry.require(tool)
                            or item.authorized_call.arguments
                            or item.authorized_call.descriptor.action is not Action.VIEW
                            or item.authorized_call.descriptor.connector_audience != 'calendar'
                            or item.authorized_call.descriptor.resource_type != 'calendar.event'
                            or item.authorized_call.descriptor.operation != 'calendar.read.' + level
                            or item.decision.operation != item.authorized_call.descriptor.operation
                            or item.decision.risk_class != item.authorized_call.descriptor.risk_class):
                        raise SourceReadError('source_read.invalid_authorization')
                results.extend(result)
            decisions[level] = results
        return tuple(next((level for level in levels
                           if decisions[level][index].decision.allowed), None) for index in range(len(resources)))

    def _current_google_sources(self, context):
        return tuple(spec for spec in self._registry.enumerate_specs_current(
            context.household_id, 'calendar', now=self._now())
            if spec.binding.account.provider_kind is SourceProvider.GOOGLE)

    def _authorized_sources(self, context, specs):
        resources = tuple(spec.binding.resource for spec in specs)
        descriptor = self._security.kernel.registry.require(self._tools.source)
        results = self._security.proposals.authorize_resources(context, self._tools.source,
                                                               resources, now=self._now())
        if type(results) is not tuple or len(results) != len(resources):
            raise SourceReadError('source_read.invalid_authorization')
        allowed = []
        for spec, resource, result in zip(specs, resources, results):
            if type(result) is not ToolAuthorizationResult:
                raise SourceReadError('source_read.invalid_authorization')
            if not result.decision.allowed:
                continue
            call = result.authorized_call
            if (call.context is not context or call.resource is not resource or call.descriptor is not descriptor
                    or call.arguments or descriptor.action is not Action.VIEW
                    or descriptor.operation != 'calendar.source.read' or descriptor.resource_type != 'calendar.source'
                    or descriptor.connector_audience != 'calendar' or descriptor.requires_prepared_mutation is not False
                    or result.decision.allowed is not True or type(result.decision.policy_version) is not int
                    or result.decision.policy_version != context.policy_version
                    or result.decision.operation != descriptor.operation or result.decision.risk_class != descriptor.risk_class):
                raise SourceReadError('source_read.invalid_authorization')
            allowed.append(spec)
        return tuple(allowed)

    @staticmethod
    def _source_signature(specs):
        return tuple((spec.binding.source_id, spec.fingerprint) for spec in specs)

    def view_sources(self, context: RequestContext, source_id: UUID | None = None, *,
                     encode_response: Callable[[bytes], bytes] | None = None) -> bytes:
        if self._enabled is not True:
            raise SourceReadError('source_read.disabled')
        if (type(context) is not RequestContext or context.startup_profile is not StartupProfile.FAMILY
                or source_id is not None and (type(source_id) is not UUID or not source_id.int)):
            raise SourceReadError('source_read.invalid_request')
        _check_formatter(encode_response)
        self._check_tools()
        budget = WindowReadBudget(clock=self._monotonic)  # Starts before config/auth IO; no GET is claimed.
        coordinator = self._security.proposals
        coordinator.authorize_resources(context, self._tools.source, (), now=self._now())
        kernel = self._security.kernel
        identity = (kernel.registry, kernel.policy, kernel.policy.snapshot)
        candidates = self._current_google_sources(context)
        # Authorize the same bounded real candidate set before optional selection.
        # Unknown/inactive/denied selectors do not choose a different audit path.
        allowed = self._authorized_sources(context, candidates)
        visible = tuple(s for s in allowed if source_id is None or s.binding.source_id == source_id)
        # Support validation after ordinary source denials avoids denied-source existence leaks.
        for spec in visible:
            self._supported(spec)
        output_cap = min((s.interpretation.limits.max_output_bytes for s in visible), default=1_048_576)
        seconds = min((s.interpretation.limits.aggregate_seconds for s in visible), default=10)
        as_of = self._now()
        zones = tuple(resolve_calendar_zone(s.interpretation.calendar_timezone) for s in visible)
        choices = tuple(GoogleSourceChoice(s.binding.source_id, s.interpretation.label,
            s.interpretation.calendar_timezone, s.interpretation.week_start,
            as_of.astimezone(zone).date()) for s, zone in zip(visible, zones))
        body = encode_read_response(GoogleSourceView(uuid4(), as_of, choices), max_output_bytes=output_cap)
        encoded = _format_response(body, encode_response)

        # Fresh whole-file read and source decisions AFTER all formatting, even for zero visible sources.
        current_candidates = self._current_google_sources(context)
        allowed = self._authorized_sources(context, current_candidates)
        current = tuple(s for s in allowed if source_id is None or s.binding.source_id == source_id)
        if self._source_signature(current) != self._source_signature(visible):
            raise SourceReadError('source_read.authorization_changed')
        # The last actual source batch can itself cross midnight; sample the clock afterward.
        allowed = self._authorized_sources(context, current_candidates)
        final = tuple(s for s in allowed if source_id is None or s.binding.source_id == source_id)
        if (self._source_signature(final) != self._source_signature(visible)
                or kernel.registry is not identity[0] or kernel.policy is not identity[1]
                or kernel.policy.snapshot is not identity[2]):
            raise SourceReadError('source_read.authorization_changed')
        remaining = budget.check_deadline()
        final_now = self._now()
        for choice, zone in zip(choices, zones):
            if choice.today != final_now.astimezone(zone).date():
                raise SourceReadError('source_read.civil_day_changed')
        if 10 - remaining >= seconds or final_now >= context.session_expires_at:
            raise SourceReadError('source_read.metadata_deadline')
        return encoded

    def read_calendar(self, context: RequestContext, source_id: UUID, *,
                      chosen_date: date, kind: WindowKind,
                      maximum_projection: Projection = Projection.DETAILS,
                      encode_response: Callable[[bytes], bytes] | None = None) -> bytes:
        if self._enabled is not True:
            raise SourceReadError('source_read.disabled')
        if (type(context) is not RequestContext or context.startup_profile is not StartupProfile.FAMILY
                or type(source_id) is not UUID or not source_id.int
                or type(chosen_date) is not date or type(kind) is not WindowKind):
            raise SourceReadError('source_read.invalid_request')
        _projection_levels(maximum_projection)
        _check_formatter(encode_response)  # Invalid async/caller ports never reach configuration/keys/IO.
        self._global(context, maximum_projection)  # Before protected configuration or secret/provider acquisition.
        kernel = self._security.kernel
        identity = (kernel.registry, kernel.policy, kernel.policy.snapshot)
        spec = self._registry.resolve_spec_current(context.household_id, 'calendar', source_id, now=self._now())
        self._supported(spec)
        limits = spec.interpretation.limits
        budget = WindowReadBudget(WindowReadLimits(max_gets=limits.max_gets, max_pages=limits.max_pages,
            max_events=limits.max_items, max_bytes=limits.max_total_bytes, max_page_bytes=limits.max_page_bytes,
            page_size=min(250, limits.max_items), total_seconds=limits.aggregate_seconds,
            request_timeout_seconds=limits.request_seconds), clock=self._monotonic)
        window = civil_query_window(chosen_date=chosen_date, kind=kind,
            timezone_name=spec.interpretation.calendar_timezone,
            week_start=spec.interpretation.week_start - 1, resolve_zone=resolve_calendar_zone)
        source = spec.calendar_source()
        self._source_gate(context, spec)  # Object-identity check precedes ANY secret-port lookup.
        credential = self._authority.resolve_read_credential(context, 'calendar', source_id,
                                                             expected_fingerprint=spec.fingerprint)
        budget.check_deadline()
        transport = GoogleHttpsReadTransport(source, credential, enabled=True, clock=self._monotonic)
        adapter = GoogleWindowReadAdapter(source, transport, resolve_calendar_zone)

        def before_read():
            self._source_gate(context, spec)  # Outside Domain provider-availability catch.

        batch = adapter.read_window(window, budget=budget, before_read=before_read,
                                    protect_family=True)
        resources = tuple(classify_event_resource(source, event) for event in batch.events)
        levels = self._levels(context, resources, maximum_projection)
        items = []
        mapping = {'details': Projection.DETAILS, 'summary': Projection.SUMMARY, 'free_busy': Projection.FREEBUSY}
        for event, level in zip(batch.events, levels):
            if level is None:
                continue
            row = project_event(event, CalendarProjection(level))
            if row is not None:
                items.append(CalendarItem(event.identity.event_id, mapping[level], event.span, row['busy'],
                    row.get('title'), row.get('description'), row.get('location'),
                    ordinary=level == 'summary' and event.provider_private is False))
        result = CalendarRead(source_id, uuid4(), self._now(), spec.interpretation.calendar_timezone,
                              window, tuple(items))
        body = encode_read_response(result, max_output_bytes=limits.max_output_bytes)
        encoded = _format_response(body, encode_response)
        # ALL provider IO, inner encoding AND optional complete-frame formatting precede the final gate.
        if self._levels(context, resources, maximum_projection) != levels:
            raise SourceReadError('source_read.authorization_changed')
        self._source_gate(context, spec)
        if (kernel.registry is not identity[0] or kernel.policy is not identity[1]
                or kernel.policy.snapshot is not identity[2]):
            raise SourceReadError('source_read.authorization_changed')
        budget.check_deadline()
        if self._now() >= context.session_expires_at:
            raise SourceReadError('source_read.expired')
        return encoded

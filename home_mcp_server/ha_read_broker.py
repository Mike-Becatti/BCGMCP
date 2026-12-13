"""Dormant exact-device reads; canonical durable authorization owns every gate."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import importlib
from importlib.metadata import version
import inspect
import math
import sys
import time
from collections.abc import Mapping
from collections import Counter
from uuid import UUID, uuid4

from .runtime import FamilySecurityDependencies
from .security.factories import SqliteProposalCoordinator
from .security.kernel import PolicySecurityKernel
from .security.models import (Action, AuthorizationDecision, AuthorizedToolCall, RequestContext,
    ResourceRef, StartupProfile, ToolAuthorizationResult, ToolSecurityDescriptor)
from .security.source_access import SourceReadAuthority
from .security.source_bindings import SourceProvider
from .source_read_registry import ProtectedReadSpecRegistry
from .source_read_schemas import DeviceRead, DeviceSourceChoice, DeviceSourceView, encode_read_response
from .integrations.home_assistant.client import Settings, HttpsReadTransport, ReadClient
from .integrations.home_assistant.models import BindingState
from .integrations.home_assistant.registry_read import FixedEntityRegistryReader
from .integrations.home_assistant.entity_read import ExactEntityStateReader


class HaReadError(PermissionError):
    """Generic broker failure; never a provider payload or portable permit."""


@dataclass(frozen=True, slots=True)
class HaReadTools:
    source: str = 'home_ha_instance_view'
    entity: str = 'home_ha_entity_read_state'


class HomeAssistantReadBroker:
    """Trusted canonical-factory composition is a prerequisite, not a type proof."""

    def __init__(self, security, registry, secrets, tools=HaReadTools(), *, enabled=False,
                 clock=lambda: datetime.now(timezone.utc), monotonic=time.monotonic):
        if (type(security) is not FamilySecurityDependencies
                or type(security.kernel) is not PolicySecurityKernel
                or type(security.proposals) is not SqliteProposalCoordinator
                or type(registry) is not ProtectedReadSpecRegistry
                or type(tools) is not HaReadTools or tools != HaReadTools()
                or type(enabled) is not bool or not callable(clock) or not callable(monotonic)
                or inspect.iscoroutinefunction(clock) or inspect.iscoroutinefunction(monotonic)):
            raise HaReadError('ha_read.invalid_dependencies')
        self.security, self.registry, self.tools = security, registry, tools
        self.enabled, self.clock, self.monotonic = enabled, clock, monotonic
        self._descriptors()
        self.authority = SourceReadAuthority(security.proposals, registry, secrets,
            read_tools={'home_assistant': tools.source}, clock=clock)

    def _descriptors(self):
        for tool, operation, kind in ((self.tools.source, 'instance.read', 'home_assistant.instance'),
                                     (self.tools.entity, 'entity.read_state', 'home_assistant.entity')):
            descriptor = self.security.kernel.registry.require(tool)
            if (type(descriptor) is not ToolSecurityDescriptor or descriptor.action is not Action.VIEW
                    or descriptor.operation != operation or descriptor.resource_type != kind
                    or descriptor.connector_audience != 'home_assistant'
                    or descriptor.requires_prepared_mutation is not False):
                raise HaReadError('ha_read.invalid_descriptor')

    def _now(self):
        value = self.clock()
        if type(value) is not datetime or value.tzinfo is None or value.utcoffset() is None:
            if inspect.iscoroutine(value): value.close()
            raise HaReadError('ha_read.invalid_clock')
        return value.astimezone(timezone.utc)

    def _tick(self):
        value = self.monotonic()
        if type(value) not in (int, float) or not math.isfinite(value):
            if inspect.iscoroutine(value): value.close()
            raise HaReadError('ha_read.invalid_clock')
        return value

    def _receipt(self, context, tool, resource, call):
        descriptor = self.security.kernel.registry.require(tool)
        if (type(call) is not AuthorizedToolCall or call.descriptor is not descriptor
                or call.context is not context or type(call.resource) is not ResourceRef
                or call.resource != resource or not isinstance(call.arguments, Mapping) or call.arguments
                or type(call.decision) is not AuthorizationDecision
                or call.decision.allowed is not True or type(call.decision.policy_version) is not int
                or call.decision.policy_version != context.policy_version
                or call.decision.operation != descriptor.operation
                or call.decision.risk_class != descriptor.risk_class):
            raise HaReadError('ha_read.invalid_authorization')

    @staticmethod
    def _profile(spec, device):
        b, t, i = spec.binding, spec.transport, spec.interpretation
        limits = i.limits
        # Seven bounded JSON responses: six registry frames and one state object.
        if (b.account.provider_kind is not SourceProvider.HOME_ASSISTANT
                or i.provider is not SourceProvider.HOME_ASSISTANT
                or b.endpoint_policy_id != 'ha-private-exact-read-v1' or b.endpoint_policy_version != 1
                or t.profile != 'ha-private-exact-state-v1' or len(t.endpoints) != 1
                or t.methods != ('GET', 'WEBSOCKET_READ')
                or i.parser_profile != 'ha-entity-state-v1' or i.query_profile != 'ha-exact-entity-v1'
                or device.binding.status is not BindingState.APPROVED
                or 'entity.read_state' not in device.binding.operations
                or device.binding.identity.platform == 'group'
                or device.binding.identity.entity_id.startswith('group.')
                or limits.max_gets < 3 or limits.max_pages < 7 or limits.max_items < 7
                or limits.max_page_bytes < 65_536 or limits.max_total_bytes < 6 * 65_536 + 129):
            raise HaReadError('ha_read.unsupported_profile')
        return Settings(t.endpoints[0], enabled=True,
            timeout_seconds=min(limits.request_seconds, 2),
            # HttpsReadTransport reads B+1 bytes to detect overflow, including failed pages.
            max_response_bytes=min(limits.max_page_bytes - 1,
                limits.max_total_bytes - 6 * 65_536 - 1, 4_194_304))

    @staticmethod
    def _formatter(formatter):
        if formatter is not None and (not callable(formatter)
                or inspect.iscoroutinefunction(formatter) or inspect.isasyncgenfunction(formatter)
                or inspect.iscoroutinefunction(getattr(formatter, '__call__', None))
                or inspect.isasyncgenfunction(getattr(formatter, '__call__', None))):
            raise HaReadError('ha_read.invalid_encoder')

    def read_device(self, context, source_id, binding_id, *, encode_response=None):
        if self.enabled is not True:
            raise HaReadError('ha_read.disabled')
        if (type(context) is not RequestContext or context.startup_profile is not StartupProfile.FAMILY
                or any(type(value) is not UUID or not value.int for value in (source_id, binding_id))):
            raise HaReadError('ha_read.invalid_request')
        self._formatter(encode_response)
        self._descriptors()
        start, wall = self._tick(), self._now()
        last_tick, last_wall = start, wall
        coordinator = self.security.proposals
        for tool in (self.tools.source, self.tools.entity):
            coordinator.authorize_resources(context, tool, (), now=self._now())
        if sys.version_info[:2] < (3, 11) or version('websockets') != '17.4':
            raise HaReadError('ha_read.runtime_unavailable')
        importlib.import_module('websockets.sync.client')  # Readiness before credential acquisition.
        spec = self.registry.resolve_spec_current(context.household_id, 'home_assistant', source_id, now=self._now())
        device = next((d for d in spec.interpretation.devices if d.binding.id == binding_id), None)
        if device is None:
            raise HaReadError('ha_read.unavailable')
        settings = self._profile(spec, device)

        def deadline():
            nonlocal last_tick, last_wall
            tick, now = self._tick(), self._now()
            if (tick < last_tick or now < last_wall
                    or tick - start >= spec.interpretation.limits.aggregate_seconds
                    or (now - wall).total_seconds() >= spec.interpretation.limits.aggregate_seconds
                    or now >= context.session_expires_at):
                raise HaReadError('ha_read.deadline')
            last_tick, last_wall = tick, now
            return tick

        def gate(target, *, stage):
            if target != device.binding or stage not in {'initial', 'after_secret', 'registry_before', 'state',
                    'registry_after', 'open', 'auth', 'command', 'publication'}:
                raise HaReadError('ha_read.invalid_stage')
            deadline()
            current = self.registry.resolve_spec_current(context.household_id, 'home_assistant', source_id, now=self._now())
            if current.fingerprint != spec.fingerprint or current != spec:
                raise HaReadError('ha_read.binding_changed')
            access = self.authority.authorize_source_read(context, 'home_assistant', source_id,
                expected_fingerprint=spec.fingerprint)
            self._receipt(context, self.tools.source, spec.binding.resource, access.call)
            resource = device.binding.resource()
            call = coordinator.authorize_resource(context, self.tools.entity, resource, now=self._now())
            self._receipt(context, self.tools.entity, resource, call)
            deadline()

        gate(device.binding, stage='initial')
        secret = self.authority.resolve_read_credential(context, 'home_assistant', source_id,
            expected_fingerprint=spec.fingerprint)
        gate(device.binding, stage='after_secret')
        # Fixed factory: one Settings and one resolved SecretValue; no caller clients/selector callbacks.
        supplier = lambda: secret
        registry_reader = FixedEntityRegistryReader(settings, device.binding, source_id, supplier, gate,
            enabled=True, monotonic=self.monotonic, utcnow=self._now)
        state_client = ReadClient(HttpsReadTransport(settings, supplier))
        reader = ExactEntityStateReader(device.binding, source_id, registry_reader, state_client, gate,
            enabled=True, monotonic=self.monotonic, utcnow=self._now)
        candidate = reader.read_candidate()  # All domain failures abort; no error-to-state fallback.
        # As-of is the original REST completion, not a timestamp renewed by final audits.
        sentinel = candidate.reported_state in {'unknown', 'unavailable'}
        dto = DeviceRead(binding_id, uuid4(), device.label, candidate.read_completed_at,
            candidate.reported_state if sentinel else 'reported',
            None if sentinel else candidate.provider_last_updated,
            None if sentinel else candidate.reported_state)
        encoded = encode_read_response(dto, max_output_bytes=spec.interpretation.limits.max_output_bytes)
        if encode_response is not None:
            encoded = encode_response(encoded)
            if inspect.isawaitable(encoded):
                close = getattr(encoded, 'close', None) or getattr(encoded, 'cancel', None)
                if callable(close):
                    cleanup = close()
                    if inspect.iscoroutine(cleanup): cleanup.close()
                raise HaReadError('ha_read.invalid_encoder')
            if type(encoded) is not bytes or len(encoded) > 8_388_608:
                raise HaReadError('ha_read.invalid_frame')
            if not encoded.endswith(b'\n') or encoded.count(b'\n') != 1 or b'\r' in encoded:
                raise HaReadError('ha_read.invalid_frame')
        gate(device.binding, stage='publication')
        candidate.require_fresh(device.binding, source_id, now_monotonic=deadline())
        return encoded

    def _view_batch(self, context, tool, resources, deadline):
        allowed=[]
        for offset in range(0,max(1,len(resources)),256):
            subset=resources[offset:offset+256]
            deadline()
            results=self.security.proposals.authorize_resources(context,tool,subset,now=self._now())
            deadline()
            if type(results) is not tuple or len(results)!=len(subset):
                raise HaReadError('ha_read.invalid_authorization')
            descriptor=self.security.kernel.registry.require(tool)
            for resource,result in zip(subset,results):
                if (type(result) is not ToolAuthorizationResult
                        or type(result.decision) is not AuthorizationDecision
                        or type(result.decision.allowed) is not bool
                        or type(result.decision.policy_version) is not int
                        or result.decision.policy_version!=context.policy_version
                        or result.decision.operation!=descriptor.operation
                        or result.decision.risk_class!=descriptor.risk_class):
                    raise HaReadError('ha_read.invalid_authorization')
                if result.decision.allowed:
                    self._receipt(context,tool,resource,result.authorized_call)
                elif result.authorized_call is not None:
                    raise HaReadError('ha_read.invalid_authorization')
                allowed.append(result.decision.allowed)
        return tuple(allowed)

    def _visible_devices(self, context, source_id, deadline):
        deadline()
        specs=self.registry.enumerate_specs_current(context.household_id,'home_assistant',now=self._now())
        deadline()
        if type(specs) is not tuple or len(specs)>64:
            raise HaReadError('ha_read.invalid_registry')
        source_allowed=self._view_batch(context,self.tools.source,tuple(spec.binding.resource for spec in specs),deadline)
        candidates=[]
        for spec,allowed in zip(specs,source_allowed):
            if not allowed:continue
            for device in spec.interpretation.devices:
                b=device.binding
                if (b.status is BindingState.APPROVED and 'entity.read_state' in b.operations
                        and b.identity.platform!='group' and not b.identity.entity_id.startswith('group.')):
                    candidates.append((spec,device))
        entity_allowed=self._view_batch(context,self.tools.entity,
            tuple(device.binding.resource() for _,device in candidates),deadline)
        visible=tuple((spec,device) for (spec,device),allowed in zip(candidates,entity_allowed)
            if allowed and (source_id is None or spec.binding.source_id==source_id))
        return tuple(sorted(visible,key=lambda pair:(str(pair[0].binding.source_id),str(pair[1].binding.id))))

    @staticmethod
    def _metadata_profile(spec):
        b,t,i=spec.binding,spec.transport,spec.interpretation
        if (b.account.provider_kind is not SourceProvider.HOME_ASSISTANT
                or i.provider is not SourceProvider.HOME_ASSISTANT
                or b.endpoint_policy_id!='ha-private-exact-read-v1' or b.endpoint_policy_version!=1
                or t.profile!='ha-private-exact-state-v1' or len(t.endpoints)!=1
                or t.methods!=('GET','WEBSOCKET_READ')
                or i.parser_profile!='ha-entity-state-v1' or i.query_profile!='ha-exact-entity-v1'):
            raise HaReadError('ha_read.unsupported_profile')
        # Pure endpoint syntax validation only: no client, optional dependency, key or network.
        Settings(t.endpoints[0],enabled=True,timeout_seconds=min(i.limits.request_seconds,2),max_response_bytes=128)

    def view_devices(self, context, source_id=None, *, encode_response=None):
        if self.enabled is not True:
            raise HaReadError('ha_read.disabled')
        if (type(context) is not RequestContext or context.startup_profile is not StartupProfile.FAMILY
                or source_id is not None and (type(source_id) is not UUID or not source_id.int)):
            raise HaReadError('ha_read.invalid_request')
        self._formatter(encode_response)
        self._descriptors()
        start,wall=self._tick(),self._now()
        last_tick,last_wall=start,wall
        seconds=10
        def deadline():
            nonlocal last_tick,last_wall
            tick,now=self._tick(),self._now()
            if (tick<last_tick or now<last_wall or tick-start>=seconds
                    or (now-wall).total_seconds()>=seconds or now>=context.session_expires_at):
                raise HaReadError('ha_read.deadline')
            last_tick,last_wall=tick,now
        def globals_gate():
            self._descriptors()
            for tool in (self.tools.source,self.tools.entity):
                self.security.proposals.authorize_resources(context,tool,(),now=self._now())
            deadline()
        globals_gate()  # Durable even when configuration or the final view will be empty.
        visible=self._visible_devices(context,source_id,deadline)
        if len(visible)>256:
            raise HaReadError('ha_read.view_limit')
        counts=Counter(spec.binding.source_id for spec,_ in visible)
        for spec,_ in visible:
            self._metadata_profile(spec)
            if counts[spec.binding.source_id]>spec.interpretation.limits.max_items:
                raise HaReadError('ha_read.view_limit')
        seconds=min((spec.interpretation.limits.aggregate_seconds for spec,_ in visible),default=10)
        output_cap=min((spec.interpretation.limits.max_output_bytes for spec,_ in visible),default=1_048_576)
        deadline()
        choices=tuple(DeviceSourceChoice(spec.binding.source_id,device.binding.id,device.label)
            for spec,device in visible)
        encoded=encode_read_response(DeviceSourceView(uuid4(),self._now(),choices),max_output_bytes=output_cap)
        if encode_response is not None:
            encoded=encode_response(encoded)
            if inspect.isawaitable(encoded):
                close=getattr(encoded,'close',None) or getattr(encoded,'cancel',None)
                if callable(close):
                    cleanup=close()
                    if inspect.iscoroutine(cleanup):cleanup.close()
                raise HaReadError('ha_read.invalid_encoder')
            if (type(encoded) is not bytes or len(encoded)>8_388_608
                    or not encoded.endswith(b'\n') or encoded.count(b'\n')!=1 or b'\r' in encoded):
                raise HaReadError('ha_read.invalid_frame')
        globals_gate()
        current=self._visible_devices(context,source_id,deadline)
        signature=lambda rows:tuple((spec.binding.source_id,device.binding.id,spec.fingerprint) for spec,device in rows)
        if signature(current)!=signature(visible):
            raise HaReadError('ha_read.binding_changed')
        deadline()  # AFTER last canonical source/entity audit; no I/O or encoding afterward.
        return encoded

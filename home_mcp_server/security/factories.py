"""Production canonical security factories for the family PWA and MCP runtime."""
from __future__ import annotations

import copy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
from typing import Any, Mapping
from uuid import UUID

from .envelope import HmacContextEnvelopeCodec
from .delivery_store import SqliteEmailDeliveryStore, load_delivery_key
from .email_codes import (
    EmailDeliveryState,
    LoginChallengeReceipt,
    LoginSession,
)
from .factory_config import SecurityFactoryConfig, load_factory_config
from .kernel import PolicySecurityKernel
from .ingress import (
    IngressAssertionError,
    IngressRequestVerifier,
    VerifiedIngressIdentity,
    create_pwa_ingress_verifier,
    load_ingress_key_ring,
    request_binding,
)
from .models import (
    Action,
    AuthorizedToolCall,
    RequestContext,
    ResourceRef,
    StartupProfile,
    ToolAuthorizationResult,
    ToolSecurityDescriptor,
)
from .policy import DescriptorRegistry, PolicyEngine
from .proposals import MutationState, ProposalError
from .sqlite_store import SqliteSecurityStore
from .resource_resolution import reject_single_target_resolution
from .mutation_plans import (
    CanonicalPreparedMutation, CreatedResourceReceipt, PreflightAuthorization,
    PreparedAuthorization, PreparedProposalLease, ProposalPreview,
    ProposalConfirmation as PreparedConfirmation, ProposalStatus,
)


DISPATCHER_AUDIENCE = "home-mcp-dispatcher"
SESSION_COOKIE_NAME = "home_mcp_session"
DEFAULT_CONTEXT_TTL = timedelta(minutes=5)
DEFAULT_SESSION_LIFETIME = timedelta(days=30)
DEFAULT_IDLE_LIFETIME = timedelta(days=7)


class DurableContextVerifier:
    def __init__(self, codec: HmacContextEnvelopeCodec, store: SqliteSecurityStore) -> None:
        self._codec = codec
        self._store = store

    def verify(
        self,
        envelope: str,
        *,
        expected_profile: StartupProfile,
        audience: str,
        now: datetime,
    ) -> RequestContext:
        if audience != DISPATCHER_AUDIENCE:
            raise PermissionError("context.invalid_audience")
        context = self._codec.verify(
            envelope,
            expected_profile=expected_profile,
            audience=audience,
            now=now,
        )
        self._store.validate_context(context, now=now)
        return context


class SqliteAuditAdapter:
    def __init__(
        self,
        store: SqliteSecurityStore,
        registry: DescriptorRegistry | None = None,
    ) -> None:
        self._store = store
        self._registry = registry

    def record_authorization(
        self,
        context: RequestContext,
        tool_name: str,
        result: ToolAuthorizationResult,
        *,
        now: datetime,
    ) -> None:
        call = result.authorized_call
        descriptor = (
            call.descriptor
            if call
            else self._registry.get(tool_name) if self._registry is not None else None
        )
        self._store.append_audit(
            context,
            "authorization",
            tool_name=tool_name,
            descriptor=descriptor,
            resource=call.resource if call else None,
            decision_code=result.decision.reason_code,
            now=now,
        )

    def record_outcome(
        self,
        call: AuthorizedToolCall,
        result: Mapping[str, Any] | None,
        outcome: str,
        *,
        now: datetime,
    ) -> None:
        del result
        self._store.append_audit(
            call.context,
            "tool_outcome",
            tool_name=call.descriptor.tool_name,
            descriptor=call.descriptor,
            resource=call.resource,
            decision_code=call.decision.reason_code,
            outcome=outcome,
            now=now,
        )


@dataclass(frozen=True, slots=True)
class ProposalLease:
    proposal_id: UUID
    call: AuthorizedToolCall


class SqliteProposalCoordinator:
    def __init__(self, store: SqliteSecurityStore, kernel: PolicySecurityKernel | None = None) -> None:
        self._store = store
        self._kernel = kernel or PolicySecurityKernel(
            store.config.descriptors, PolicyEngine(store.config.policy),
            person_labels=store.config.person_labels, connector_directories=store.config.connector_directories,
        )

    def _prepared(self):
        from .prepared_store import PreparedMutationService
        return PreparedMutationService(self._store, self._kernel)

    def _prepared_call(self, method: str, *args, **kwargs):
        try:
            return getattr(self._prepared(), method)(*args, **kwargs)
        except (ProposalError, PermissionError):
            context = args[0].call.context if isinstance(args[0], PreparedProposalLease) else args[0]
            principal_id = None
            if isinstance(context, RequestContext):
                try:
                    self._store.validate_context(context, now=kwargs["now"])
                    principal_id = context.principal_id
                except PermissionError:
                    pass
            # Service transaction has rolled back. Persist a generic denied event
            # independently, never the requested ID, payload, token or exception.
            self._store.append_auth_audit(
                "proposal.denied", principal_id=principal_id,
                decision_code="proposal.denied", now=kwargs["now"],
            )
            raise

    def authorize_preflight(self, context: RequestContext, tool_name: str, intent_arguments: Mapping[str, Any], *, now: datetime) -> PreflightAuthorization:
        return self._prepared().authorize_preflight(context, tool_name, intent_arguments, now=now)

    def authorize_resource(self, context: RequestContext, tool_name: str, resource: ResourceRef,
                           *, now: datetime) -> AuthorizedToolCall:
        """Authorize a trusted actual resource; never a dispatch or secret permit."""
        return self._prepared().authorize_resource(context, tool_name, resource, now=now)

    def authorize_resources(self, context: RequestContext, tool_name: str, resources: tuple[ResourceRef, ...],
                            *, now: datetime) -> tuple[ToolAuthorizationResult, ...]:
        """Audited current VIEW batch; global failures return no decisions."""
        return self._prepared().authorize_resources(context, tool_name, resources, now=now)

    def validate_preflight(self, context: RequestContext, token: str, tool_name: str, intent_arguments: Mapping[str, Any], *, now: datetime) -> PreflightAuthorization:
        return self._prepared().validate_preflight(context, token, tool_name, intent_arguments, now=now)

    def authorize_prepared(self, context: RequestContext, prepared: CanonicalPreparedMutation, *, now: datetime) -> PreparedAuthorization:
        return self._prepared_call("authorize_prepared", context, prepared, now=now)

    def create_prepared(self, context: RequestContext, prepared: CanonicalPreparedMutation, *, now: datetime, lifetime: timedelta = timedelta(minutes=5)) -> ProposalPreview:
        return self._prepared_call("create_prepared", context, prepared, now=now, lifetime=lifetime)

    def get_preview(self, context: RequestContext, proposal_id: UUID | str, *, now: datetime) -> ProposalPreview:
        return self._prepared_call("get_preview", context, UUID(str(proposal_id)), now=now)

    def confirm_prepared(self, context: RequestContext, proposal_id: UUID | str, expected_binding_sha256: str, *, now: datetime) -> PreparedConfirmation:
        return self._prepared_call("confirm_prepared", context, UUID(str(proposal_id)), expected_binding_sha256, now=now)

    def get_status(self, context: RequestContext, proposal_id: UUID | str, *, now: datetime) -> ProposalStatus:
        return self._prepared_call("get_status", context, UUID(str(proposal_id)), now=now)

    def cancel_prepared(self, context: RequestContext, proposal_id: UUID | str, *, now: datetime) -> ProposalStatus:
        return self._prepared_call("cancel_prepared", context, UUID(str(proposal_id)), now=now)

    def load_prepared_for_dispatch(self, context: RequestContext, evidence: str, tool_name: str, intent_arguments: Mapping[str, Any], *, now: datetime) -> CanonicalPreparedMutation:
        return self._prepared_call("load_prepared_for_dispatch", context, evidence, tool_name, intent_arguments, now=now)

    def claim_prepared(self, context: RequestContext, evidence: str, current_prepared: CanonicalPreparedMutation, *, now: datetime) -> PreparedProposalLease:
        return self._prepared_call("claim_prepared", context, evidence, current_prepared, now=now)

    def validate_before_effect(self, context: RequestContext, lease: PreparedProposalLease,
                               current_prepared: CanonicalPreparedMutation, *, now: datetime) -> None:
        return self._prepared_call("validate_before_effect", context, lease, current_prepared, now=now)

    def record_prepared_outcome(self, lease: PreparedProposalLease, state: MutationState, *, now: datetime, created_resources: tuple[CreatedResourceReceipt, ...] = ()) -> str:
        return self._prepared_call("record_prepared_outcome", lease, state, now=now, created_resources=created_resources)

    def claim(self, evidence: str, call: AuthorizedToolCall, *, now: datetime) -> ProposalLease:
        proposal_id = self._store.claim_for_dispatch(
            evidence,
            call.context,
            call.descriptor,
            call.resource,
            call.arguments,
            call.decision,
            now=now,
        )
        self._audit(ProposalLease(proposal_id, call), MutationState.CLAIMED, now)
        return ProposalLease(proposal_id, call)

    def mark_executing(self, lease: object, *, now: datetime, current_prepared=None) -> None:
        from .mutation_plans import PreparedProposalLease
        if isinstance(lease, PreparedProposalLease):
            return self._prepared_call("mark_executing", lease, now=now, current_prepared=current_prepared)
        selected = _lease(lease)
        self._store.mark_executing(selected.proposal_id, now=now)
        self._audit(selected, MutationState.EXECUTING, now)

    def record_result(
        self,
        lease: object,
        result: Mapping[str, Any],
        *,
        now: datetime,
    ) -> str:
        from .mutation_plans import PreparedProposalLease
        if isinstance(lease, PreparedProposalLease):
            raise ProposalError("proposal.prepared_outcome_required")
        selected = _lease(lease)
        state = (
            MutationState.AMBIGUOUS_AFTER_DISPATCH
            if result.get("isError") is True
            else MutationState.SUCCEEDED
        )
        self._store.finish_proposal(selected.proposal_id, state, now=now)
        self._audit(selected, state, now)
        return state.value

    def mark_failed_before_effect(self, lease: object, *, now: datetime) -> None:
        from .mutation_plans import PreparedProposalLease
        if isinstance(lease, PreparedProposalLease):
            self.record_prepared_outcome(lease, MutationState.FAILED_BEFORE_EFFECT, now=now)
            return
        selected = _lease(lease)
        self._store.fail_before_effect(selected.proposal_id, now=now)
        self._audit(selected, MutationState.FAILED_BEFORE_EFFECT, now)

    def mark_ambiguous_after_dispatch(self, lease: object, *, now: datetime) -> None:
        from .mutation_plans import PreparedProposalLease
        if isinstance(lease, PreparedProposalLease):
            self.record_prepared_outcome(lease, MutationState.AMBIGUOUS_AFTER_DISPATCH, now=now)
            return
        selected = _lease(lease)
        self._store.finish_proposal(
            selected.proposal_id, MutationState.AMBIGUOUS_AFTER_DISPATCH, now=now
        )
        self._audit(selected, MutationState.AMBIGUOUS_AFTER_DISPATCH, now)

    def _audit(
        self,
        lease: ProposalLease,
        state: MutationState,
        now: datetime,
    ) -> None:
        call = lease.call
        self._store.append_audit(
            call.context,
            "proposal_state",
            tool_name=call.descriptor.tool_name,
            descriptor=call.descriptor,
            resource=call.resource,
            decision_code=call.decision.reason_code,
            proposal_id=str(lease.proposal_id),
            mutation_state=state.value,
            now=now,
        )


class CanonicalPwaSecurityGateway:
    """PWA adapter backed by the same canonical policy and SQLite state as MCP."""

    def __init__(
        self,
        config: SecurityFactoryConfig,
        store: SqliteSecurityStore,
        codec: HmacContextEnvelopeCodec,
        kernel: PolicySecurityKernel,
        delivery_store: SqliteEmailDeliveryStore,
        ingress_verifier: IngressRequestVerifier,
        *,
        context_ttl: timedelta,
    ) -> None:
        self._config = config
        self._store = store
        self._codec = codec
        self._kernel = kernel
        self._delivery_store = delivery_store
        self._ingress_verifier = ingress_verifier
        self._ingress_cache_marker = object()
        self._context_ttl = context_ttl
        self._proposals = SqliteProposalCoordinator(store, kernel)

    async def preview_prepared(self, actor, proposal_id: str):
        return self._proposals.get_preview(self._actor_context(actor), proposal_id, now=datetime.now(timezone.utc))

    async def status_prepared(self, actor, proposal_id: str):
        return self._proposals.get_status(self._actor_context(actor), proposal_id, now=datetime.now(timezone.utc))

    async def confirm_prepared(self, actor, proposal_id: str, expected_binding_sha256: str):
        return self._proposals.confirm_prepared(self._actor_context(actor), proposal_id, expected_binding_sha256, now=datetime.now(timezone.utc))

    async def cancel_prepared(self, actor, proposal_id: str):
        return self._proposals.cancel_prepared(self._actor_context(actor), proposal_id, now=datetime.now(timezone.utc))

    def verify_ingress(self, request: Any) -> VerifiedIngressIdentity:
        now = datetime.now(timezone.utc)
        cached = getattr(request, "_bcgmcp_verified_ingress", None)
        if (
            isinstance(cached, tuple)
            and len(cached) == 2
            and cached[0] is self._ingress_cache_marker
            and isinstance(cached[1], VerifiedIngressIdentity)
        ):
            current = request_binding(request)
            if now < cached[1].expires_at and current == (
                cached[1].method,
                cached[1].path,
                cached[1].raw_query,
                cached[1].host,
            ):
                return cached[1]
        try:
            claims, subject_hash = self._ingress_verifier.verify_request(
                request, now=now
            )
            member = self._config.member_for_tailscale(
                claims.tailscale_subject,
                claims.tailscale_login,
            )
            if member is None:
                raise IngressAssertionError("identity_unmapped")
            verified = VerifiedIngressIdentity(
                member.principal_id,
                member.login,
                claims.tailscale_subject,
                claims.tailscale_login,
                claims.tailscale_name,
                subject_hash,
                claims.request_id,
                claims.method,
                claims.path,
                claims.raw_query,
                claims.host,
                claims.expires_at,
            )
        except IngressAssertionError as exc:
            try:
                self._store.append_auth_audit(
                    "security.ingress_denied",
                    principal_id=None,
                    decision_code=f"security.ingress.{exc.reason}",
                    now=now,
                )
            except Exception:
                pass
            self._http_error(401, "Trusted ingress assertion is invalid or expired.")
        setattr(
            request,
            "_bcgmcp_verified_ingress",
            (self._ingress_cache_marker, verified),
        )
        return verified

    def authenticate(self, request: Any) -> Any:
        ingress = self.verify_ingress(request)
        token = request.cookies.get(SESSION_COOKIE_NAME)
        if not isinstance(token, str) or not token.strip():
            self._http_error(401, "Application session is required.")
        now = datetime.now(timezone.utc)
        try:
            context = self._store.context_for_session_token(
                token,
                ingress_subject_hash=ingress.subject_hash,
                now=now,
            )
        except PermissionError:
            self._http_error(401, "Application session is invalid or expired.")
        member = next(
            (
                item
                for item in self._config.members
                if item.principal_id == context.principal_id
            ),
            None,
        )
        assert member is not None
        envelope = self._codec.mint(
            context,
            audience=DISPATCHER_AUDIENCE,
            now=now,
            lifetime=self._context_ttl,
        )
        Actor, _, _, _ = _pwa_types()
        return Actor(
            context,
            envelope,
            str(member.principal_id),
            member.login,
            member.display_name,
            context.role.value,
        )

    async def begin_login(self, request: Any, email: str) -> LoginChallengeReceipt:
        ingress = self.verify_ingress(request)
        now = datetime.now(timezone.utc)
        self._reconcile_delivery_outcomes(now)
        challenge_id, expires_at, _, recipient = self._store.begin_email_challenge(
            email,
            ingress.subject_hash.hex(),
            now=now,
            code_factory=self._delivery_store.code_for,
            ingress_principal_id=ingress.principal_id,
            ingress_subject_hash=ingress.subject_hash,
        )
        if recipient is not None:
            try:
                self._delivery_store.enqueue(
                    challenge_id,
                    recipient,
                    expires_at=expires_at,
                    now=now,
                )
            except Exception:
                # The public receipt remains generic. A cross-database crash or
                # queue failure can only remove authority: the challenge is
                # invalidated and no session can be created from it.
                self._store.invalidate_email_challenge(challenge_id, now=now)
                self._store.append_auth_audit(
                    "authentication.delivery_enqueue_failed",
                    principal_id=None,
                    decision_code="authentication.delivery_enqueue_failed",
                    now=now,
                )
        return LoginChallengeReceipt(str(challenge_id), expires_at)

    async def complete_login(
        self,
        request: Any,
        challenge_id: str,
        code: str,
    ) -> LoginSession:
        ingress = self.verify_ingress(request)
        now = datetime.now(timezone.utc)
        try:
            selected_challenge = UUID(challenge_id)
            self._reconcile_delivery_outcomes(now)
            delivery_state = self._delivery_store.state_for_challenge(
                selected_challenge
            )
            if delivery_state is None:
                self._store.invalidate_email_challenge(selected_challenge, now=now)
                raise PermissionError("authentication.failed")
            token, context = self._store.complete_email_challenge(
                selected_challenge,
                code,
                delivery_state=delivery_state,
                ingress_subject_hash=ingress.subject_hash,
                now=now,
            )
        except (ValueError, PermissionError) as exc:
            self._store.append_auth_audit(
                "authentication.failed",
                principal_id=None,
                decision_code="authentication.failed",
                now=now,
            )
            raise PermissionError("Email code is invalid or expired.") from exc
        self._store.append_audit(
            context,
            "authentication.succeeded",
            decision_code="authentication.succeeded",
            now=now,
        )
        return LoginSession(token, context.session_expires_at)

    def _reconcile_delivery_outcomes(self, now: datetime) -> int:
        reconciled = 0
        for outcome in self._delivery_store.unacknowledged_outcomes(limit=100):
            self._store.record_email_delivery_outcome(
                outcome.delivery_id,
                outcome.challenge_id,
                outcome.state,
                now=now,
            )
            self._delivery_store.acknowledge_outcome(outcome, now=now)
            reconciled += 1
        return reconciled

    @staticmethod
    def write_session_cookie(response: Any, session: LoginSession) -> None:
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=session.token,
            expires=session.expires_at,
            secure=True,
            httponly=True,
            samesite="strict",
            path="/",
        )

    async def logout(self, request: Any, response: Any) -> None:
        ingress = self.verify_ingress(request)
        token = request.cookies.get(SESSION_COOKIE_NAME)
        found = False
        if isinstance(token, str) and token.strip():
            found = self._store.revoke_session_token(
                token,
                ingress_subject_hash=ingress.subject_hash,
                now=datetime.now(timezone.utc),
                reason="user_logout",
            )
        if not found:
            self._store.append_auth_audit(
                "authentication.logout",
                principal_id=None,
                decision_code="authentication.logout",
                now=datetime.now(timezone.utc),
            )
        response.delete_cookie(
            SESSION_COOKIE_NAME,
            path="/",
            secure=True,
            httponly=True,
            samesite="strict",
        )

    def icloud_enabled(self) -> bool:
        kernel = getattr(self, "_kernel", None)
        return kernel is not None and kernel.registry.get("home_icloud_list_shared_events") is not None

    def can_manage_icloud(self, actor: Any) -> bool:
        # Presentation hint only. The server rechecks both ownership and policy on every action.
        try:
            if self._kernel.registry.get("home_icloud_list_my_events") is None:
                return False
            from ..icloud_broker import OPERATIONS
            context = self._actor_context(actor)
            allowed = {self._proposals.authorize_preflight(context, name, {}, now=datetime.now(timezone.utc))
                       .collection_ids for name in OPERATIONS}
            return len(allowed) == 1
        except Exception:
            return False

    def secure_catalog(self, actor: Any, tools: list[dict[str, Any]]) -> list[Any]:
        context = self._actor_context(actor)
        now = datetime.now(timezone.utc)
        _, SecuredTool, _, _ = _pwa_types()
        secured: list[Any] = []
        for tool in tools:
            name = tool.get("name")
            # Calendar data and pending edits belong outside the general task chat history.
            if not isinstance(name, str) or name.startswith(("ynab_", "home_icloud_")):
                continue
            descriptor = self._kernel.registry.get(name)
            if descriptor is None:
                continue
            if descriptor.requires_prepared_mutation:
                # Discovery is only permission to resolve bounded facts. It is
                # never an AuthorizedToolCall or evidence for a write.
                try:
                    self._proposals.authorize_preflight(context, name, {}, now=now)
                except (PermissionError, ProposalError, KeyError):
                    continue
                secured.append(SecuredTool(tool=copy.deepcopy(tool), action=descriptor.action.value, descriptor=descriptor))
                continue
            result = self._kernel.authorize_tool(context, name, {}, now)
            self._audit_authorization(context, name, result, now)
            if result.decision.allowed:
                secured.append(
                    SecuredTool(
                        tool=copy.deepcopy(tool),
                        action=descriptor.action.value,
                        descriptor=descriptor,
                    )
                )
        return secured

    def authorize_tool(
        self,
        actor: Any,
        secured_tool: Any,
        arguments: dict[str, Any],
    ) -> None:
        context = self._actor_context(actor)
        name = secured_tool.name
        descriptor = self._kernel.registry.get(name)
        if descriptor is None or secured_tool.descriptor is not descriptor:
            raise PermissionError("Tool descriptor is missing or stale.")
        if descriptor.requires_prepared_mutation:
            raise ProposalError("proposal.prepared_required")
        result = self._kernel.authorize_tool(
            context, name, arguments, datetime.now(timezone.utc)
        )
        if not result.decision.allowed or result.authorized_call is None:
            raise PermissionError("Tool is not authorized for this user.")

    async def propose_action(
        self,
        actor: Any,
        secured_tool: Any,
        arguments: dict[str, Any],
        *,
        expires_at: str,
    ) -> Any:
        context = self._actor_context(actor)
        now = datetime.now(timezone.utc)
        descriptor = self._kernel.registry.require(secured_tool.name)
        if descriptor.requires_prepared_mutation:
            raise ProposalError("proposal.prepared_required")
        result = self._kernel.authorize_tool(context, secured_tool.name, arguments, now)
        if not result.decision.allowed or result.authorized_call is None:
            raise PermissionError("Proposal is not authorized.")
        call = result.authorized_call
        if call.descriptor.action is Action.VIEW:
            raise ProposalError("proposal.view_not_allowed")
        expiry = datetime.fromisoformat(expires_at)
        proposal_id, digest = self._store.create_proposal(
            context,
            call.descriptor,
            call.resource,
            call.arguments,
            expires_at=expiry,
            now=now,
        )
        self._store.append_audit(
            context,
            "proposal_created",
            tool_name=call.descriptor.tool_name,
            descriptor=call.descriptor,
            resource=call.resource,
            decision_code=call.decision.reason_code,
            proposal_id=proposal_id,
            mutation_state=MutationState.PROPOSED.value,
            metadata={"arguments_sha256": digest},
            now=now,
        )
        _, _, ProposalReference, _ = _pwa_types()
        return ProposalReference(proposal_id, expiry.isoformat(), digest)

    async def confirm_proposal(self, actor: Any, proposal_id: str) -> Any:
        context = self._actor_context(actor)
        now = datetime.now(timezone.utc)
        evidence, tool_name, action, digest = self._store.confirm_proposal(
            UUID(proposal_id), context, now=now
        )
        descriptor = self._kernel.registry.require(tool_name)
        self._store.append_audit(
            context,
            "proposal_confirmed",
            tool_name=tool_name,
            descriptor=descriptor,
            proposal_id=proposal_id,
            mutation_state=MutationState.CONFIRMED.value,
            metadata={"arguments_sha256": digest},
            now=now,
        )
        _, _, _, ProposalConfirmation = _pwa_types()
        return ProposalConfirmation(proposal_id, tool_name, action, digest, evidence)

    async def cancel_proposal(self, actor: Any, proposal_id: str, outcome: str) -> None:
        state = {
            "rejected": MutationState.REJECTED,
            "expired": MutationState.EXPIRED,
        }.get(outcome)
        if state is None:
            raise ValueError("Invalid canonical proposal cancellation.")
        self._store.cancel_proposal(
            UUID(proposal_id),
            self._actor_context(actor),
            state,
            now=datetime.now(timezone.utc),
        )

    async def audit(
        self,
        actor: Any,
        event_type: str,
        subject_id: str | None,
        details: dict[str, Any],
    ) -> None:
        context = self._actor_context(actor)
        del subject_id
        self._store.append_audit(
            context,
            f"pwa.{event_type}",
            metadata=details,
            now=datetime.now(timezone.utc),
        )

    @staticmethod
    def _actor_context(actor: Any) -> RequestContext:
        context = actor.request_context
        if not isinstance(context, RequestContext):
            raise PermissionError("Canonical request context is invalid.")
        return context

    def _audit_authorization(
        self,
        context: RequestContext,
        tool_name: str,
        result: ToolAuthorizationResult,
        now: datetime,
    ) -> None:
        SqliteAuditAdapter(self._store, self._kernel.registry).record_authorization(
            context, tool_name, result, now=now
        )

    @staticmethod
    def _http_error(status_code: int, detail: str) -> None:
        try:
            from fastapi import HTTPException
        except ImportError as exc:
            raise PermissionError(detail) from exc
        raise HTTPException(status_code=status_code, detail=detail)

    @staticmethod
    def _request_source(request: Any) -> str:
        client = getattr(request, "client", None)
        host = getattr(client, "host", None)
        return host if isinstance(host, str) and host.strip() else "unknown"


def create_mcp_security_runtime(
    *,
    expected_profile: StartupProfile,
    registry: DescriptorRegistry,
    database_path: Path,
) -> Any:
    """Factory for HOME_MCP_SECURITY_FACTORY."""
    if expected_profile is not StartupProfile.FAMILY:
        raise ValueError("The canonical shared security factory is family-only.")
    config, key, context_ttl, session_lifetime, idle_lifetime = _factory_inputs()
    _validate_registry(config.descriptors, registry)
    runtime_config = SecurityFactoryConfig(
        config.household_id,
        config.household_name,
        config.policy,
        config.members,
        registry,
        config.person_labels,
        config.connector_directories,
    )
    store = SqliteSecurityStore(
        database_path,
        runtime_config,
        key,
        session_lifetime=session_lifetime,
        idle_lifetime=idle_lifetime,
    )
    codec = HmacContextEnvelopeCodec(key)
    kernel = PolicySecurityKernel(
        registry, PolicyEngine(config.policy), person_labels=config.person_labels,
        connector_directories=config.connector_directories,
    )
    from home_mcp_server.runtime import FamilySecurityDependencies

    return FamilySecurityDependencies(
        DurableContextVerifier(codec, store),
        kernel,
        SqliteAuditAdapter(store, registry),
        SqliteProposalCoordinator(store, kernel),
    )


def create_pwa_security_gateway(settings: Any) -> CanonicalPwaSecurityGateway:
    """Factory for HOME_PWA_SECURITY_FACTORY."""
    database_path = getattr(settings, "security_database", None)
    if not isinstance(database_path, Path) or not database_path.is_absolute():
        raise ValueError("HOME_MCP_SECURITY_DATABASE must be an absolute path.")
    config, key, context_ttl, session_lifetime, idle_lifetime = _factory_inputs()
    _validate_pwa_ingress_mappings(config)
    delivery_path, delivery_key = _delivery_inputs()
    if delivery_path.resolve() == database_path.resolve():
        raise ValueError("Canonical and delivery databases must be separate files.")
    if delivery_key == key:
        raise ValueError("Canonical context and delivery keys must be distinct.")
    ingress_keyring_value = os.getenv(
        "HOME_MCP_SECURITY_INGRESS_KEYRING_FILE", ""
    ).strip()
    if not ingress_keyring_value:
        raise ValueError("HOME_MCP_SECURITY_INGRESS_KEYRING_FILE is required.")
    ingress_key_ring = load_ingress_key_ring(Path(ingress_keyring_value))
    if any(
        candidate in {key, delivery_key}
        for candidate in (
            ingress_key_ring.binding_key,
            *ingress_key_ring.signing_keys.values(),
        )
    ):
        raise ValueError("Ingress, context, and delivery keys must be distinct.")
    store = SqliteSecurityStore(
        database_path,
        config,
        key,
        session_lifetime=session_lifetime,
        idle_lifetime=idle_lifetime,
    )
    codec = HmacContextEnvelopeCodec(key)
    kernel = PolicySecurityKernel(
        config.descriptors, PolicyEngine(config.policy), person_labels=config.person_labels,
        connector_directories=config.connector_directories,
    )
    delivery_store = SqliteEmailDeliveryStore(delivery_path, delivery_key)
    ingress_verifier = create_pwa_ingress_verifier(
        settings,
        database_path=database_path,
    )
    return CanonicalPwaSecurityGateway(
        config,
        store,
        codec,
        kernel,
        delivery_store,
        ingress_verifier,
        context_ttl=context_ttl,
    )


def _delivery_inputs() -> tuple[Path, bytes]:
    database_value = os.getenv("HOME_MCP_SECURITY_DELIVERY_DATABASE", "").strip()
    key_value = os.getenv("HOME_MCP_SECURITY_DELIVERY_KEY_FILE", "").strip()
    if not database_value or not key_value:
        raise ValueError(
            "PWA authentication requires HOME_MCP_SECURITY_DELIVERY_DATABASE and "
            "HOME_MCP_SECURITY_DELIVERY_KEY_FILE."
        )
    database_path = Path(database_value)
    key_path = Path(key_value)
    if not database_path.is_absolute():
        raise ValueError("HOME_MCP_SECURITY_DELIVERY_DATABASE must be absolute.")
    return database_path, load_delivery_key(key_path)


def _validate_pwa_ingress_mappings(config: SecurityFactoryConfig) -> None:
    if any(
        not member.tailscale_subject or not member.tailscale_login
        for member in config.members
    ):
        raise ValueError(
            "PWA production authentication requires explicit Tailscale subject/login mappings."
        )
    subjects = [member.tailscale_subject for member in config.members]
    logins = [member.tailscale_login for member in config.members]
    if len(set(subjects)) != len(subjects) or len(set(logins)) != len(logins):
        raise ValueError("PWA Tailscale identity mappings must be unique.")


def _factory_inputs(
) -> tuple[SecurityFactoryConfig, bytes, timedelta, timedelta, timedelta]:
    policy_value = os.getenv("HOME_MCP_SECURITY_POLICY_FILE")
    key_value = os.getenv("HOME_MCP_SECURITY_CONTEXT_KEY_FILE")
    if not policy_value or not key_value:
        raise ValueError(
            "Canonical security requires HOME_MCP_SECURITY_POLICY_FILE and "
            "HOME_MCP_SECURITY_CONTEXT_KEY_FILE."
        )
    policy_path = Path(policy_value)
    key_path = Path(key_value)
    if not policy_path.is_absolute() or not key_path.is_absolute():
        raise ValueError("Canonical security policy and key paths must be absolute.")
    try:
        key = key_path.read_bytes().strip()
    except OSError as exc:
        raise ValueError("Canonical security key file is unavailable.") from exc
    if len(key) < 32:
        raise ValueError("Canonical security key file must contain at least 32 bytes.")
    context_ttl = timedelta(
        seconds=_bounded_int("HOME_MCP_SECURITY_CONTEXT_TTL_SECONDS", 300, 30, 900)
    )
    session_lifetime = timedelta(
        days=_bounded_int("HOME_MCP_SECURITY_SESSION_DAYS", 30, 1, 90)
    )
    idle_lifetime = timedelta(
        days=_bounded_int("HOME_MCP_SECURITY_IDLE_DAYS", 7, 1, 30)
    )
    if idle_lifetime > session_lifetime:
        raise ValueError("Canonical idle lifetime cannot exceed session lifetime.")
    return (
        load_factory_config(policy_path),
        key,
        context_ttl,
        session_lifetime,
        idle_lifetime,
    )


def _validate_registry(
    configured: DescriptorRegistry, runtime: DescriptorRegistry
) -> None:
    configured_by_name = {item.tool_name: item for item in configured.list()}
    runtime_by_name = {item.tool_name: item for item in runtime.list()}
    if set(configured_by_name) != set(runtime_by_name):
        raise ValueError("Runtime descriptor registry does not match canonical policy.")
    for name, actual in runtime_by_name.items():
        expected = configured_by_name[name]
        fields = (
            "descriptor_id",
            "descriptor_version",
            "action",
            "operation",
            "risk_class",
            "resource_type",
            "connector_audience",
            "requires_prepared_mutation",
        )
        if any(getattr(expected, field) != getattr(actual, field) for field in fields):
            raise ValueError(f"Runtime descriptor mismatch for {name}.")
        configured_server_resources = expected.target_resolver is reject_single_target_resolution
        runtime_server_resources = actual.target_resolver is reject_single_target_resolution
        if (configured_server_resources != runtime_server_resources
                or runtime_server_resources and (
                    actual.action is not Action.VIEW or actual.requires_prepared_mutation is not False)):
            raise ValueError(f"Runtime descriptor resolution mismatch for {name}.")
        if name.startswith("ynab_") or actual.connector_audience.casefold() == "ynab":
            raise ValueError("Family runtime descriptors cannot contain YNAB.")


def _bounded_int(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer.") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} is outside the allowed range.")
    return value


def _lease(value: object) -> ProposalLease:
    if not isinstance(value, ProposalLease):
        raise ProposalError("proposal.lease_invalid")
    return value


def _pwa_types() -> tuple[type[Any], type[Any], type[Any], type[Any]]:
    try:
        from family_pwa.security import (
            Actor,
            ProposalConfirmation,
            ProposalReference,
            SecuredTool,
        )
    except ImportError as exc:
        raise ValueError("The Family PWA security adapter types are unavailable.") from exc
    return Actor, SecuredTool, ProposalReference, ProposalConfirmation

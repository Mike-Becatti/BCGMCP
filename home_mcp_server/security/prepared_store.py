"""Canonical durable prepared mutations, sharing the existing proposal state machine."""
from __future__ import annotations

import base64
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import secrets
from typing import Any, Iterator, Mapping
import unicodedata
from uuid import UUID, uuid4

from .kernel import PolicySecurityKernel
from .models import (
    Action, AuthorizationDecision, AuthorizedToolCall, RequestContext, ResourceRef, ResourceTargetKind,
    SharingScope, StartupProfile, ToolAuthorizationResult, ToolSecurityDescriptor, require_aware,
)
from .mutation_plans import (
    CanonicalPreparedMutation, CreatedResourceReceipt, PreflightAuthorization,
    CreatedResourceSummary,
    PreparedAuthorization, PreparedProposalLease, ProposalConfirmation,
    ProposalPreview, ProposalStatus, resource_json, validate_target_resource_id,
    make_planned_create_target,
)
from .policy import PolicyEngine, RuleEffect
from .proposals import MutationState, ProposalError, arguments_digest, canonical_arguments, canonical_task_digest
from .sqlite_store import SqliteSecurityStore, _datetime, _iso, _resource_digest


class PreparedMutationService:
    def __init__(self, store: SqliteSecurityStore, kernel: PolicySecurityKernel) -> None:
        self.store, self.kernel = store, kernel

    def _validate_context(self, context: RequestContext, now: datetime) -> None:
        if not isinstance(context, RequestContext):
            raise PermissionError("context.durable_binding_invalid")
        self.store.validate_context(context, now=now)
        if (context.startup_profile is not StartupProfile.FAMILY or not context.principal_active
            or not context.membership_active or context.session_version != context.membership_session_version
            or now >= context.session_expires_at or context.policy_version != self.kernel.policy.snapshot.version):
            raise PermissionError("context.durable_binding_invalid")

    def authorize_resource(self, context: RequestContext, tool_name: str, resource: ResourceRef,
                           *, now: datetime) -> AuthorizedToolCall:
        """Durably authorize one actual resource, with no provider I/O.

        The caller must establish upstream facts. This result cannot replace a
        confirmed proposal, execution claim, or the immediately-before-effect gate.
        """
        require_aware(now, "now")
        call = None
        descriptor = None
        trusted_context = None
        reason = "context.durable_binding_invalid"
        with self.store._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                try:
                    self._validate_context(context, now)
                    if context.household_id != self.store.config.household_id:
                        raise PermissionError("context.durable_binding_invalid")
                    household = connection.execute(
                        "SELECT status,policy_version FROM households WHERE id=?",
                        (str(self.store.config.household_id),),
                    ).fetchone()
                    if (household is None or household["status"] != "active"
                            or household["policy_version"] != self.kernel.policy.snapshot.version):
                        raise PermissionError("context.durable_binding_invalid")
                except PermissionError:
                    pass
                else:
                    trusted_context = context
                    descriptor = self.kernel.registry.get(tool_name) if isinstance(tool_name, str) else None
                    if descriptor is None:
                        reason = "tool.descriptor_missing"
                    elif descriptor.action is Action.CONTROL and not descriptor.requires_prepared_mutation:
                        reason = "tool.prepared_required"
                    elif (not isinstance(resource, ResourceRef)
                          or resource.target_kind is not ResourceTargetKind.EXISTING
                          or resource.resource_id.startswith(("new:", "collection:"))
                          or descriptor.operation.endswith(".snapshot")):
                        reason = "resource.actual_required"
                    else:
                        decision = self.kernel.batch_authorize(context, descriptor.tool_name, (resource,), now)[0]
                        reason = decision.reason_code
                        if decision.allowed:
                            call = AuthorizedToolCall(context, descriptor, resource, {}, decision)
                # Both dispositions are committed here, not by an exception path
                # that could roll back the denial or silently ignore audit failure.
                connection.execute(
                    "DELETE FROM audit_events WHERE id IN "
                    "(SELECT id FROM audit_events WHERE purge_after<=? LIMIT 100)", (_iso(now),),
                )
                connection.execute(
                    "INSERT INTO audit_events(id,household_id,principal_id,session_id,startup_profile,trace_id,"
                    "event_type,tool_name,action,exact_operation,risk_class,resource_type,resource_id,"
                    "decision_code,policy_version,redacted_metadata_json,created_at,purge_after) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (str(uuid4()), str(self.store.config.household_id),
                     str(context.principal_id) if trusted_context else None,
                     str(context.session_id) if trusted_context else None,
                     StartupProfile.FAMILY.value, context.trace_id if trusted_context else str(uuid4()),
                     "resource.authorized" if call else "resource.denied",
                     descriptor.tool_name if descriptor else None,
                     descriptor.action.value if descriptor else None,
                     descriptor.operation if descriptor else None,
                     descriptor.risk_class if descriptor else None,
                     resource.resource_type if call else None,
                     resource.resource_id if call else None,
                     reason, self.kernel.policy.snapshot.version, "{}", _iso(now), _iso(now + timedelta(days=30))),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        if call is None:
            raise PermissionError("authorization.resource_denied")
        return call

    def _validate_batch_context(self, connection: Any, context: RequestContext, now: datetime) -> None:
        if type(context) is not RequestContext:
            raise PermissionError("authorization.batch_invalid")
        self._validate_context(context, now)
        household = connection.execute("SELECT status,policy_version FROM households WHERE id=?",
                                       (str(self.store.config.household_id),)).fetchone()
        if (context.household_id != self.store.config.household_id or household is None
                or household["status"] != "active"
                or household["policy_version"] != self.kernel.policy.snapshot.version):
            raise PermissionError("authorization.batch_invalid")

    @staticmethod
    def _validate_batch_resources(context: RequestContext, descriptor: ToolSecurityDescriptor,
                                  resources: tuple[ResourceRef, ...]) -> None:
        if type(resources) is not tuple or len(resources) > 256:
            raise PermissionError("authorization.batch_invalid")
        def text(value: object, maximum: int = 512) -> bool:
            return (type(value) is str and 0 < len(value) <= maximum and value == value.strip()
                    and unicodedata.normalize("NFC", value) == value
                    and not any(unicodedata.category(c) in {"Cc", "Cf", "Cs"} for c in value))
        seen = set()
        for resource in resources:
            if (type(resource) is not ResourceRef or type(resource.household_id) is not UUID
                    or resource.household_id != context.household_id
                    or not text(resource.resource_type) or resource.resource_type != descriptor.resource_type
                    or not text(resource.resource_id) or resource.resource_id.startswith(("new:", "collection:"))
                    or resource.target_kind is not ResourceTargetKind.EXISTING
                    or type(resource.sharing_scope) is not SharingScope
                    or resource.owner_principal_id is not None and (
                        type(resource.owner_principal_id) is not UUID or resource.owner_principal_id.int == 0)
                    or resource.collection_id is not None and not text(resource.collection_id)
                    or not text(resource.sensitivity, 128)):
                raise PermissionError("authorization.batch_invalid")
            key = (resource.household_id, resource.resource_type, resource.collection_id, resource.resource_id)
            if key in seen:
                raise PermissionError("authorization.batch_invalid")
            seen.add(key)

    def _audit_resource_batch(self, connection: Any, context: RequestContext | None,
                             descriptor: ToolSecurityDescriptor | None, event: str, reason: str,
                             resource: ResourceRef | None, now: datetime) -> None:
        connection.execute(
            "INSERT INTO audit_events(id,household_id,principal_id,session_id,startup_profile,trace_id,"
            "event_type,tool_name,action,exact_operation,risk_class,resource_type,resource_id,"
            "decision_code,policy_version,redacted_metadata_json,created_at,purge_after) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (str(uuid4()), str(self.store.config.household_id), str(context.principal_id) if context else None,
             str(context.session_id) if context else None, StartupProfile.FAMILY.value,
             context.trace_id if context else str(uuid4()), event, descriptor.tool_name if descriptor else None,
             descriptor.action.value if descriptor else None, descriptor.operation if descriptor else None,
             descriptor.risk_class if descriptor else None, resource.resource_type if resource else None,
             resource.resource_id if resource else None, reason, self.kernel.policy.snapshot.version,
             "{}", _iso(now), _iso(now + timedelta(days=30))),
        )

    def authorize_resources(self, context: RequestContext, tool_name: str, resources: tuple[ResourceRef, ...],
                            *, now: datetime) -> tuple[ToolAuthorizationResult, ...]:
        """Return current item VIEW decisions only after a durable all-or-nothing audit."""
        require_aware(now, "now")
        results = None
        trusted_context = None
        descriptor = None
        with self.store._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                try:
                    self._validate_batch_context(connection, context, now)
                    trusted_context = context
                    registry, engine = self.kernel.registry, self.kernel.policy
                    snapshot = engine.snapshot
                    descriptor = registry.get(tool_name) if type(tool_name) is str and len(tool_name) <= 256 else None
                    if type(descriptor) is not ToolSecurityDescriptor or type(descriptor.action) is not Action:
                        descriptor = None
                        raise PermissionError("authorization.batch_invalid")
                    if (descriptor.action is not Action.VIEW
                            or descriptor.requires_prepared_mutation is not False
                            or descriptor.operation.endswith(".snapshot")
                            or PolicyEngine._profile_disables(context.startup_profile, descriptor)
                            or descriptor.required_auth_freshness is not None
                            and now - context.authenticated_at > descriptor.required_auth_freshness):
                        raise PermissionError("authorization.batch_invalid")
                    self._validate_batch_resources(context, descriptor, resources)
                    decisions = self.kernel.batch_authorize(context, tool_name, resources, now)
                    self._validate_batch_context(connection, context, now)
                    if (self.kernel.registry is not registry or registry.get(tool_name) is not descriptor
                            or self.kernel.policy is not engine or engine.snapshot is not snapshot
                            or type(decisions) is not tuple or len(decisions) != len(resources)):
                        raise PermissionError("authorization.batch_invalid")
                    for decision in decisions:
                        if (type(decision) is not AuthorizationDecision or type(decision.allowed) is not bool
                                or type(decision.policy_version) is not int
                                or decision.policy_version != context.policy_version
                                or decision.operation != descriptor.operation or decision.risk_class != descriptor.risk_class):
                            raise PermissionError("authorization.batch_invalid")
                    results = tuple(ToolAuthorizationResult(decision,
                        AuthorizedToolCall(context, descriptor, resource, {}, decision) if decision.allowed else None)
                        for resource, decision in zip(resources, decisions))
                except PermissionError:
                    results = None
                connection.execute("DELETE FROM audit_events WHERE id IN "
                    "(SELECT id FROM audit_events WHERE purge_after<=? LIMIT 100)", (_iso(now),))
                if results is None:
                    self._audit_resource_batch(connection, trusted_context, descriptor,
                        "resource.batch_denied", "authorization.batch_invalid", None, now)
                elif not results:
                    self._audit_resource_batch(connection, trusted_context, descriptor,
                        "resource.batch_empty", "authorization.batch_empty", None, now)
                else:
                    for resource, result in zip(resources, results):
                        self._audit_resource_batch(connection, trusted_context, descriptor,
                            "resource.batch_authorized" if result.decision.allowed else "resource.batch_item_denied",
                            result.decision.reason_code, resource if result.decision.allowed else None, now)
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        if results is None:
            raise PermissionError("authorization.resource_batch_denied")
        return results

    @contextmanager
    def _transaction(self, context: RequestContext, now: datetime, *, outcome_lease: PreparedProposalLease | None = None,
                     requested_proposal_id: UUID | None = None, allow_expired: bool = False) -> Iterator[Any]:
        with self.store._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                if outcome_lease is None:
                    self._validate_context(context, now)
                elif not hmac.compare_digest(outcome_lease.execution_token, self._lease_token(outcome_lease.proposal_id, outcome_lease.binding_sha256)):
                    raise ProposalError("proposal.lease_invalid")
                if requested_proposal_id is not None:
                    requested = self._row(connection, context, requested_proposal_id)
                    if self._expire_requested(connection, requested, now):
                        # Only authenticated deadline cleanup has run. Commit it
                        # before denying; exception rollback must not resurrect
                        # this ciphertext or its prior confirmable state.
                        connection.commit()
                        if not allow_expired:
                            raise ProposalError("proposal.expired")
                        # Status may report the terminal state, but a later
                        # status/audit failure must not undo deadline cleanup.
                        connection.execute("BEGIN IMMEDIATE")
                        self._validate_context(context, now)
                connection.execute("DELETE FROM audit_events WHERE purge_after<=?", (_iso(now),))
                expiring = connection.execute(
                    "SELECT * FROM mutation_proposals WHERE proposal_kind='prepared' "
                    "AND state IN ('proposed','confirmed','claimed','executing') AND expires_at<=? ORDER BY id LIMIT 100", (_iso(now),)
                ).fetchall()
                connection.execute(
                    "UPDATE mutation_proposals SET state=CASE WHEN state='executing' THEN 'ambiguous_after_dispatch' "
                    "WHEN state='claimed' THEN 'failed_before_effect' ELSE 'expired' END,updated_at=?,record_version=record_version+1 "
                    "WHERE id IN (SELECT id FROM mutation_proposals WHERE proposal_kind='prepared' "
                    "AND state IN ('proposed','confirmed','claimed','executing') AND expires_at<=? ORDER BY id LIMIT 100)",
                    (_iso(now), _iso(now)),
                )
                for expired in expiring:
                    connection.execute(
                        "INSERT INTO audit_events(id,household_id,principal_id,session_id,startup_profile,trace_id,event_type,"
                        "decision_code,policy_version,proposal_id,redacted_metadata_json,created_at,purge_after) "
                        "VALUES(?,?,NULL,NULL,'family',?,'proposal.prepared_deadline','proposal.prepared_deadline',?,?,?,?,?)",
                        (str(uuid4()), expired["household_id"], str(uuid4()), expired["policy_version"], expired["id"], "{}",
                         _iso(now), _iso(now + timedelta(days=30))),
                    )
                # Payloads survive terminal outcomes only briefly and never past expiry.
                connection.execute(
                    "UPDATE prepared_mutation_plans SET ciphertext=NULL,receipt_nonce=NULL,receipt_ciphertext=NULL "
                    "WHERE proposal_id IN (SELECT p.id FROM mutation_proposals p JOIN prepared_mutation_plans b ON b.proposal_id=p.id "
                    "WHERE (b.ciphertext IS NOT NULL OR b.receipt_ciphertext IS NOT NULL) AND (p.expires_at<=? OR "
                    "(p.state IN ('succeeded','failed_before_effect','ambiguous_after_dispatch','rejected') AND p.updated_at<=?)) ORDER BY p.id LIMIT 100)",
                    (_iso(now), _iso(now - timedelta(minutes=15))),
                )
                yield connection
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def _expire_requested(self, connection: Any, row: Any, now: datetime, *, executing_before_effect: bool = False) -> bool:
        """Enforce one requested row independently of bounded global maintenance."""
        if now < _datetime(row["expires_at"]):
            return False
        pending = row["state"] in {"proposed", "confirmed", "claimed", "executing"}
        if pending:
            state = ("failed_before_effect" if row["state"] == "executing" and executing_before_effect
                     else "ambiguous_after_dispatch" if row["state"] == "executing"
                     else "failed_before_effect" if row["state"] == "claimed" else "expired")
            connection.execute(
                "UPDATE mutation_proposals SET state=?,updated_at=?,record_version=record_version+1 WHERE id=?",
                (state, _iso(now), row["id"]),
            )
        has_ciphertext = row["ciphertext"] is not None or row["receipt_ciphertext"] is not None
        if pending or has_ciphertext:
            connection.execute(
                "UPDATE prepared_mutation_plans SET ciphertext=NULL,receipt_nonce=NULL,receipt_ciphertext=NULL WHERE proposal_id=?",
                (row["id"],),
            )
            event = "proposal.prepared_deadline" if pending else "proposal.prepared_payload_purged"
            connection.execute(
                "INSERT INTO audit_events(id,household_id,principal_id,session_id,startup_profile,trace_id,event_type,"
                "decision_code,policy_version,proposal_id,redacted_metadata_json,created_at,purge_after) "
                "VALUES(?,?,NULL,NULL,'family',?,?,?,?,?,?,?,?)",
                (str(uuid4()), row["household_id"], str(uuid4()), event, event, row["policy_version"], row["id"], "{}",
                 _iso(now), _iso(now + timedelta(days=30))),
            )
        return True

    def _key(self) -> bytes:
        # Never import crypto on owner, legacy, directory/bootstrap or preflight paths.
        try:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        except ImportError:
            raise ProposalError("proposal.crypto_unavailable") from None
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                    info=b"bcgmcp-prepared-plan-aead-v1").derive(self.store._key)

    def _encrypt(self, value: Mapping[str, Any], aad: bytes) -> tuple[bytes, bytes]:
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError:
            raise ProposalError("proposal.crypto_unavailable") from None
        nonce = secrets.token_bytes(12)
        return nonce, AESGCM(self._key()).encrypt(nonce, canonical_arguments(value), aad)

    def _decrypt(self, nonce: bytes, ciphertext: bytes, aad: bytes) -> dict[str, Any]:
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
            return json.loads(AESGCM(self._key()).decrypt(nonce, ciphertext, aad))
        except ProposalError:
            raise
        except Exception:
            raise ProposalError("proposal.integrity_invalid") from None

    def authorize_preflight(self, context: RequestContext, tool_name: str,
                            intent_arguments: Mapping[str, Any], *, now: datetime) -> PreflightAuthorization:
        denied = False
        with self._transaction(context, now) as connection:
            try:
                result = self._make_preflight(context, tool_name, intent_arguments, now=now)
            except (ProposalError, KeyError, ValueError, TypeError):
                denied = True
            descriptor = self.kernel.registry.get(tool_name) if isinstance(tool_name, str) else None
            event = "tool.preflight_denied" if denied else "tool.preflight_allowed"
            connection.execute(
                "INSERT INTO audit_events(id,household_id,principal_id,session_id,startup_profile,trace_id,"
                "event_type,tool_name,action,exact_operation,risk_class,decision_code,policy_version,"
                "redacted_metadata_json,created_at,purge_after) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (str(uuid4()), str(context.household_id), str(context.principal_id), str(context.session_id),
                 context.startup_profile.value, context.trace_id, event,
                 descriptor.tool_name if descriptor else None, descriptor.action.value if descriptor else None,
                 descriptor.operation if descriptor else None, descriptor.risk_class if descriptor else None,
                 event, context.policy_version, "{}", _iso(now), _iso(now + timedelta(days=30))),
            )
        if denied:
            raise ProposalError("proposal.preflight_denied")
        return result

    def _make_preflight(self, context: RequestContext, tool_name: str,
                        intent_arguments: Mapping[str, Any], *, now: datetime) -> PreflightAuthorization:
        self._validate_context(context, now)
        if not isinstance(tool_name, str) or not isinstance(intent_arguments, Mapping):
            raise ProposalError("proposal.preflight_denied")
        descriptor = self.kernel.registry.require(tool_name)
        candidates = set()
        for rule in self.kernel.policy.snapshot.rules:
            if (rule.effect is not RuleEffect.ALLOW or rule.operation != descriptor.operation
                or rule.action is not descriptor.action or rule.resource_type != descriptor.resource_type
                or rule.collection_id is None):
                continue
            for visibility in SharingScope:
                resource = ResourceRef(context.household_id, descriptor.resource_type,
                                       rule.resource_id or "preflight", context.principal_id,
                                       collection_id=rule.collection_id, sharing_scope=visibility)
                if self.kernel.policy.authorize(context, descriptor, resource, now).allowed:
                    candidates.add(rule.collection_id)
        if len(candidates) != 1:
            raise ProposalError("proposal.preflight_denied")
        if descriptor.connector_audience == "trello" and self.kernel.connector_directories.for_collection(
            descriptor.connector_audience, next(iter(candidates))
        ) is None:
            raise ProposalError("proposal.preflight_denied")
        expiry = min(now + timedelta(seconds=30), context.session_expires_at)
        payload = canonical_arguments({
            "purpose": "preflight-only-v1", "principal": str(context.principal_id),
            "session": str(context.session_id), "membership": str(context.membership_id),
            "policy": context.policy_version, "tool": tool_name, "operation": descriptor.operation,
            "intent": arguments_digest(intent_arguments), "collections": sorted(candidates),
            "expires": expiry.isoformat(), "nonce": secrets.token_urlsafe(16),
        })
        mac = hmac.new(self.store._key, b"bcgmcp-preflight-v1\0" + payload, hashlib.sha256).digest()
        token = base64.urlsafe_b64encode(payload + mac).decode("ascii")
        return PreflightAuthorization(token, tool_name, descriptor.operation, tuple(sorted(candidates)), expiry)

    def validate_preflight(self, context: RequestContext, token: str, tool_name: str,
                           intent_arguments: Mapping[str, Any], *, now: datetime) -> PreflightAuthorization:
        self._validate_context(context, now)
        try:
            if not isinstance(token, str) or len(token) > 16384:
                raise ValueError
            decoded = base64.b64decode(token, altchars=b"-_", validate=True)
            payload, signature = decoded[:-32], decoded[-32:]
            expected = hmac.new(self.store._key, b"bcgmcp-preflight-v1\0" + payload, hashlib.sha256).digest()
            if not hmac.compare_digest(signature, expected):
                raise ValueError
            value = json.loads(payload)
            descriptor = self.kernel.registry.require(tool_name)
            if (value["purpose"] != "preflight-only-v1" or value["principal"] != str(context.principal_id)
                or value["session"] != str(context.session_id) or value["membership"] != str(context.membership_id)
                or value["policy"] != context.policy_version or value["tool"] != tool_name
                or value["operation"] != descriptor.operation or value["intent"] != arguments_digest(intent_arguments)
                or now >= _datetime(value["expires"])):
                raise ValueError
            return PreflightAuthorization(token, tool_name, descriptor.operation,
                                          tuple(value["collections"]), _datetime(value["expires"]))
        except Exception:
            raise ProposalError("proposal.preflight_invalid") from None

    def authorize_prepared(self, context: RequestContext, prepared: CanonicalPreparedMutation,
                           *, now: datetime) -> PreparedAuthorization:
        self._validate_context(context, now)
        if not isinstance(prepared, CanonicalPreparedMutation):
            raise ProposalError("proposal.trusted_plan_required")
        descriptor = self.kernel.registry.require(prepared.tool_name)
        if descriptor.action is Action.VIEW or descriptor.operation != prepared.operation:
            raise ProposalError("proposal.operation_invalid")
        # Domain revalidation is required: stale/future observations cannot claim.
        if not timedelta(0) <= now - prepared.resolved_at <= timedelta(seconds=30):
            raise ProposalError("proposal.facts_stale")
        calls = []
        for facts in (prepared.primary, *prepared.affected):
            resource = facts.resource
            validate_target_resource_id(descriptor, resource)
            if resource.target_kind.value == "planned_create":
                expected_target = make_planned_create_target(
                    context, descriptor, intent_arguments=prepared.intent_arguments,
                    effective_payload=prepared.effective_payload,
                    owner_principal_id=resource.owner_principal_id, sharing_scope=resource.sharing_scope,
                    collection_id=resource.collection_id or "",
                    destination_facts_sha256=prepared.revision_digest, initial_facts_sha256=facts.facts_sha256,
                )
                if resource != expected_target:
                    raise ProposalError("proposal.planned_target_invalid")
            if resource.collection_id is None:
                raise ProposalError("proposal.collection_required")
            decision = self.kernel.policy.authorize(context, descriptor, resource, now)
            if not decision.allowed:
                raise ProposalError("proposal.authorization_denied")
            calls.append(AuthorizedToolCall(context, descriptor, resource, prepared.intent_arguments, decision))
        return PreparedAuthorization(context, prepared, tuple(calls))

    def _binding(self, context: RequestContext, prepared: CanonicalPreparedMutation,
                 proposal_id: UUID, issued_at: str, expires_at: str) -> str:
        descriptor = self.kernel.registry.require(prepared.tool_name)
        return canonical_task_digest({
            "schema_version": 1, "purpose": "proposal_binding", "proposal_id": str(proposal_id),
            "nonce_sha256": hashlib.sha256(self.store._proposal_nonce(proposal_id).encode()).hexdigest(),
            "profile": context.startup_profile.value, "principal": str(context.principal_id),
            "household": str(context.household_id), "membership": str(context.membership_id),
            "session": str(context.session_id), "session_version": context.session_version,
            "policy": context.policy_version, "descriptor_id": descriptor.descriptor_id,
            "descriptor_version": descriptor.descriptor_version, "action": descriptor.action.value,
            "risk_class": descriptor.risk_class, "issued_at": issued_at, "expires_at": expires_at,
            "plan": prepared.to_json(include_resolution_time=False),
        })

    @staticmethod
    def _aad(row: Mapping[str, Any], *, receipt: bool = False) -> bytes:
        return canonical_arguments({
            "purpose": "prepared-receipt-v1" if receipt else "prepared-plan-v1",
            **{key: row[key] for key in ("id", "household_id", "principal_id", "session_id", "startup_profile",
               "descriptor_id", "descriptor_version", "tool_name", "exact_operation", "policy_version",
               "issued_at", "expires_at", "binding_sha256", "action", "risk_class", "resource_type",
               "resource_id", "normalized_arguments_sha256", "resource_binding_sha256", "proposal_kind")},
            "nonce_hash": bytes(row["nonce_hash"]).hex(),
        })

    def _row(self, connection: Any, context: RequestContext, proposal_id: UUID) -> Any:
        row = connection.execute(
            "SELECT p.*,b.binding_sha256,b.nonce,b.ciphertext,b.receipt_nonce,b.receipt_ciphertext "
            "FROM mutation_proposals p JOIN prepared_mutation_plans b ON b.proposal_id=p.id WHERE p.id=? AND p.proposal_kind='prepared'",
            (str(proposal_id),),
        ).fetchone()
        if (row is None or row["principal_id"] != str(context.principal_id)
            or row["session_id"] != str(context.session_id) or row["household_id"] != str(context.household_id)
            or row["policy_version"] != context.policy_version):
            raise ProposalError("proposal.not_found")
        return row

    def _plan(self, context: RequestContext, row: Any) -> CanonicalPreparedMutation:
        if row["ciphertext"] is None:
            raise ProposalError("proposal.expired")
        try:
            plan = CanonicalPreparedMutation._from_stored_json(self._decrypt(row["nonce"], row["ciphertext"], self._aad(row)))
            binding = self._binding(context, plan, UUID(row["id"]), row["issued_at"], row["expires_at"])
            if not hmac.compare_digest(binding, row["binding_sha256"]):
                raise ValueError
            return plan
        except ProposalError:
            raise
        except Exception:
            raise ProposalError("proposal.integrity_invalid") from None

    def _audit(self, connection: Any, context: RequestContext, row: Any, event: str,
               now: datetime) -> None:
        connection.execute(
            "INSERT INTO audit_events(id,household_id,principal_id,session_id,startup_profile,trace_id,event_type,"
            "tool_name,action,exact_operation,risk_class,resource_type,resource_id,decision_code,policy_version,"
            "proposal_id,mutation_state,redacted_metadata_json,created_at,purge_after) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (str(uuid4()), str(context.household_id), str(context.principal_id), str(context.session_id),
             context.startup_profile.value, context.trace_id, event, row["tool_name"], row["action"],
             row["exact_operation"], row["risk_class"], row["resource_type"], row["resource_id"],
             event, context.policy_version, row["id"], row["state"], "{}", _iso(now), _iso(now + timedelta(days=30))),
        )

    def create_prepared(self, context: RequestContext, prepared: CanonicalPreparedMutation,
                        *, now: datetime, lifetime: timedelta = timedelta(minutes=5)) -> ProposalPreview:
        if not timedelta(0) < lifetime <= timedelta(minutes=10):
            raise ProposalError("proposal.expiry_invalid")
        with self._transaction(context, now) as connection:
            authorization = self.authorize_prepared(context, prepared, now=now)
            call = authorization.calls[0]
            descriptor, resource = call.descriptor, call.resource
            proposal_id = uuid4()
            expiry = min(now + lifetime, context.session_expires_at)
            binding = self._binding(context, prepared, proposal_id, _iso(now), _iso(expiry))
            connection.execute(
                "INSERT INTO mutation_proposals(id,household_id,principal_id,session_id,startup_profile,nonce_hash,"
                "normalization_version,descriptor_id,descriptor_version,tool_name,action,exact_operation,risk_class,"
                "resource_type,resource_id,normalized_arguments_sha256,policy_version,state,issued_at,expires_at,"
                "updated_at,record_version,resource_binding_sha256,proposal_kind) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,'prepared')",
                (str(proposal_id), str(context.household_id), str(context.principal_id), str(context.session_id),
                 context.startup_profile.value, hashlib.sha256(self.store._proposal_nonce(proposal_id).encode()).digest(),
                 "bcgmcp-json-v1", descriptor.descriptor_id, descriptor.descriptor_version, descriptor.tool_name,
                 descriptor.action.value, descriptor.operation, descriptor.risk_class, resource.resource_type,
                 resource.resource_id, arguments_digest(prepared.intent_arguments), context.policy_version,
                 "proposed", _iso(now), _iso(expiry), _iso(now), _resource_digest(resource)),
            )
            metadata = dict(connection.execute("SELECT * FROM mutation_proposals WHERE id=?", (str(proposal_id),)).fetchone())
            metadata["binding_sha256"] = binding
            nonce, ciphertext = self._encrypt(prepared.to_json(), self._aad(metadata))
            connection.execute("INSERT INTO prepared_mutation_plans(proposal_id,binding_sha256,nonce,ciphertext) VALUES(?,?,?,?)",
                               (str(proposal_id), binding, nonce, ciphertext))
            row = self._row(connection, context, proposal_id)
            self._audit(connection, context, row, "proposal.prepared_created", now)
            return self._preview(row, prepared)

    @staticmethod
    def _preview(row: Any, plan: CanonicalPreparedMutation) -> ProposalPreview:
        return ProposalPreview(row["id"], row["tool_name"], row["action"], row["exact_operation"], row["state"],
                               row["expires_at"], row["binding_sha256"], row["normalized_arguments_sha256"], plan.confirmation_summary)

    def get_preview(self, context: RequestContext, proposal_id: UUID, *, now: datetime) -> ProposalPreview:
        with self._transaction(context, now, requested_proposal_id=proposal_id) as connection:
            row = self._row(connection, context, proposal_id)
            plan = self._plan(context, row)
            self._authorize_stored(context, plan, now)
            self._audit(connection, context, row, "proposal.preview_read", now)
            return self._preview(row, plan)

    def _authorize_stored(self, context: RequestContext, plan: CanonicalPreparedMutation, now: datetime) -> PreparedAuthorization:
        # Frozen facts can be older at preview/confirmation; they are not execution
        # authority. Claim/execute require a freshly resolved plan separately.
        from dataclasses import replace
        return self.authorize_prepared(context, replace(plan, resolved_at=now), now=now)

    def confirm_prepared(self, context: RequestContext, proposal_id: UUID, expected_binding_sha256: str,
                         *, now: datetime) -> ProposalConfirmation:
        with self._transaction(context, now, requested_proposal_id=proposal_id) as connection:
            row = self._row(connection, context, proposal_id)
            plan = self._plan(context, row)
            self._authorize_stored(context, plan, now)
            if row["state"] != "proposed" or not hmac.compare_digest(row["binding_sha256"], expected_binding_sha256):
                raise ProposalError("proposal.not_confirmable")
            connection.execute("UPDATE mutation_proposals SET state='confirmed',updated_at=?,record_version=record_version+1 WHERE id=?", (_iso(now), str(proposal_id)))
            row = self._row(connection, context, proposal_id)
            self._audit(connection, context, row, "proposal.prepared_confirmed", now)
            return ProposalConfirmation(row["id"], row["tool_name"], row["action"], row["normalized_arguments_sha256"],
                                        row["binding_sha256"], f"{proposal_id}.{self.store._proposal_nonce(proposal_id)}")

    def _evidence_row(self, connection: Any, context: RequestContext, evidence: str, now: datetime) -> Any:
        proposal_id, nonce = self.store._parse_evidence(evidence)
        row = self._row(connection, context, proposal_id)
        if not hmac.compare_digest(row["nonce_hash"], hashlib.sha256(nonce.encode()).digest()):
            raise ProposalError("proposal.nonce_invalid")
        if now >= _datetime(row["expires_at"]):
            raise ProposalError("proposal.expired")
        if row["state"] != "confirmed":
            raise ProposalError("proposal.not_claimable")
        return row

    def load_prepared_for_dispatch(self, context: RequestContext, evidence: str, tool_name: str,
                                   intent_arguments: Mapping[str, Any], *, now: datetime) -> CanonicalPreparedMutation:
        proposal_id, _ = self.store._parse_evidence(evidence)
        with self._transaction(context, now, requested_proposal_id=proposal_id) as connection:
            row = self._evidence_row(connection, context, evidence, now)
            if tool_name != row["tool_name"] or arguments_digest(intent_arguments) != row["normalized_arguments_sha256"]:
                raise ProposalError("proposal.binding_changed")
            plan = self._plan(context, row)
            self._authorize_stored(context, plan, now)
            return plan

    def claim_prepared(self, context: RequestContext, evidence: str, current_prepared: CanonicalPreparedMutation,
                       *, now: datetime) -> PreparedProposalLease:
        proposal_id, _ = self.store._parse_evidence(evidence)
        with self._transaction(context, now, requested_proposal_id=proposal_id) as connection:
            row = self._evidence_row(connection, context, evidence, now)
            stored = self._plan(context, row)
            authorization = self.authorize_prepared(context, current_prepared, now=now)
            binding = self._binding(context, current_prepared, UUID(row["id"]), row["issued_at"], row["expires_at"])
            if not hmac.compare_digest(binding, row["binding_sha256"]):
                raise ProposalError("proposal.binding_changed")
            connection.execute("UPDATE mutation_proposals SET state='claimed',updated_at=?,record_version=record_version+1 WHERE id=? AND state='confirmed'", (_iso(now), row["id"]))
            row = self._row(connection, context, UUID(row["id"]))
            self._audit(connection, context, row, "proposal.prepared_claimed", now)
            return PreparedProposalLease(UUID(row["id"]), authorization.calls[0], stored, row["binding_sha256"],
                                         self._lease_token(UUID(row["id"]), row["binding_sha256"]))

    def _lease_token(self, proposal_id: UUID, binding_sha256: str) -> str:
        return hmac.new(self.store._key, b"bcgmcp-prepared-outcome-lease-v1\0" + proposal_id.bytes + binding_sha256.encode("ascii"), hashlib.sha256).hexdigest()

    def mark_executing(self, lease: PreparedProposalLease, *, now: datetime,
                       current_prepared: CanonicalPreparedMutation | None = None) -> None:
        # Fresh re-resolution must be supplied by the dispatcher, not inferred
        # from a cached lease. Domain.execute_once revalidates once more before IO.
        if current_prepared is None:
            raise ProposalError("proposal.fresh_execution_facts_required")
        context = lease.call.context
        with self._transaction(context, now, requested_proposal_id=lease.proposal_id) as connection:
            row = self._row(connection, context, lease.proposal_id)
            if not hmac.compare_digest(lease.execution_token, self._lease_token(lease.proposal_id, row["binding_sha256"])):
                raise ProposalError("proposal.lease_invalid")
            self._plan(context, row)
            self.authorize_prepared(context, current_prepared, now=now)
            binding = self._binding(context, current_prepared, lease.proposal_id, row["issued_at"], row["expires_at"])
            if row["state"] != "claimed" or now >= _datetime(row["expires_at"]) or binding != row["binding_sha256"] or binding != lease.binding_sha256:
                raise ProposalError("proposal.binding_changed")
            connection.execute("UPDATE mutation_proposals SET state='executing',updated_at=?,record_version=record_version+1 WHERE id=?", (_iso(now), row["id"]))
            self._audit(connection, context, self._row(connection, context, lease.proposal_id), "proposal.prepared_executing", now)

    def validate_before_effect(self, context: RequestContext, lease: PreparedProposalLease,
                               current_prepared: CanonicalPreparedMutation, *, now: datetime) -> None:
        """Final synchronous gate after Domain's last GET, before its single write.

        This verifies an existing executing lease, never claims or retries it.
        Keep the transaction O(1); unrelated housekeeping cannot change its state
        before we determine that an expired operation has not sent an effect.
        """
        if not isinstance(lease, PreparedProposalLease):
            raise ProposalError("proposal.lease_invalid")
        with self.store._lock, self.store._connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                self._validate_context(context, now)
                row = self._row(connection, context, lease.proposal_id)
                if (row["state"] != "executing"
                    or not hmac.compare_digest(lease.binding_sha256, row["binding_sha256"])
                    or not hmac.compare_digest(lease.execution_token, self._lease_token(lease.proposal_id, row["binding_sha256"]))
                    or (lease.call.context.principal_id, lease.call.context.session_id, lease.call.context.membership_id,
                        lease.call.context.household_id, lease.call.context.policy_version)
                    != (context.principal_id, context.session_id, context.membership_id, context.household_id, context.policy_version)):
                    raise ProposalError("proposal.lease_invalid")
                if self._expire_requested(connection, row, now, executing_before_effect=True):
                    # The authenticated final callback is before IO. Persist the
                    # known no-effect deadline result, unlike an uncertain
                    # expired in-flight write observed by background cleanup.
                    connection.commit()
                    raise ProposalError("proposal.expired")
                self._plan(context, row)
                self.authorize_prepared(context, current_prepared, now=now)
                binding = self._binding(context, current_prepared, lease.proposal_id, row["issued_at"], row["expires_at"])
                if not hmac.compare_digest(binding, row["binding_sha256"]):
                    raise ProposalError("proposal.binding_changed")
                self._audit(connection, context, row, "proposal.before_effect_allowed", now)
                connection.commit()
            except Exception:
                connection.rollback()
                raise

    def record_prepared_outcome(self, lease: PreparedProposalLease, state: MutationState,
                                *, now: datetime, created_resources: tuple[CreatedResourceReceipt, ...] = ()) -> str:
        if not isinstance(lease, PreparedProposalLease):
            raise ProposalError("proposal.lease_invalid")
        try:
            state = MutationState(state)
            created_resources = tuple(created_resources)
        except (ValueError, TypeError):
            raise ProposalError("proposal.outcome_invalid") from None
        if len(created_resources) > 32:
            raise ProposalError("proposal.receipt_invalid")
        if state not in {MutationState.SUCCEEDED, MutationState.FAILED_BEFORE_EFFECT, MutationState.AMBIGUOUS_AFTER_DISPATCH}:
            raise ProposalError("proposal.outcome_invalid")
        context = lease.call.context
        with self._transaction(context, now, outcome_lease=lease) as connection:
            row = self._row(connection, context, lease.proposal_id)
            # Once an effect may have occurred, recording truth must not depend
            # on grant/session still being live. The trusted lease is checked
            # separately by a narrowly domain-separated execution lease.
            allowed = {"claimed", "executing"} if state is MutationState.FAILED_BEFORE_EFFECT else {"executing"}
            if (state is MutationState.FAILED_BEFORE_EFFECT and row["state"] == state.value
                and row["binding_sha256"] == lease.binding_sha256):
                return state.value
            if row["state"] not in allowed or row["binding_sha256"] != lease.binding_sha256:
                raise ProposalError("proposal.outcome_invalid")
            if created_resources and state is not MutationState.SUCCEEDED:
                raise ProposalError("proposal.receipt_invalid")
            stored_plan = CanonicalPreparedMutation._from_stored_json(self._decrypt(row["nonce"], row["ciphertext"], self._aad(row))) if row["ciphertext"] is not None else lease.prepared
            if row["ciphertext"] is None and state is MutationState.SUCCEEDED:
                state = MutationState.AMBIGUOUS_AFTER_DISPATCH
                created_resources = ()
            if row["action"] == Action.CREATE.value and state is MutationState.SUCCEEDED and not created_resources:
                state = MutationState.AMBIGUOUS_AFTER_DISPATCH
            seen = set()
            for receipt in created_resources:
                if (not isinstance(receipt, CreatedResourceReceipt)
                    or receipt.collection_id != stored_plan.primary.resource.collection_id
                    or receipt.owner_principal_id != stored_plan.primary.resource.owner_principal_id
                    or receipt.sharing_scope is not stored_plan.primary.resource.sharing_scope
                    or (receipt.resource_type, receipt.resource_id) in seen):
                    state, created_resources = MutationState.AMBIGUOUS_AFTER_DISPATCH, ()
                    break
                seen.add((receipt.resource_type, receipt.resource_id))
            nonce, ciphertext = self._encrypt({"created_resources": [item.to_json() for item in created_resources]}, self._aad(row, receipt=True))
            connection.execute("UPDATE prepared_mutation_plans SET receipt_nonce=?,receipt_ciphertext=? WHERE proposal_id=?", (nonce, ciphertext, row["id"]))
            connection.execute("UPDATE mutation_proposals SET state=?,updated_at=?,record_version=record_version+1 WHERE id=?", (state.value, _iso(now), row["id"]))
            self._audit(connection, context, self._row(connection, context, lease.proposal_id), "proposal.prepared_outcome", now)
            return state.value

    def get_status(self, context: RequestContext, proposal_id: UUID, *, now: datetime) -> ProposalStatus:
        with self._transaction(context, now, requested_proposal_id=proposal_id, allow_expired=True) as connection:
            row = self._row(connection, context, proposal_id)
            receipts = ()
            if row["receipt_ciphertext"] is not None:
                values = self._decrypt(row["receipt_nonce"], row["receipt_ciphertext"], self._aad(row, receipt=True))["created_resources"]
                receipts = tuple(CreatedResourceSummary(
                    item["resource_type"], item["resource_id"], item["parent_resource_id"]
                ) for item in values)
            self._audit(connection, context, row, "proposal.status_read", now)
            return ProposalStatus(row["id"], row["state"], row["updated_at"], row["expires_at"], created_resources=receipts)

    def cancel_prepared(self, context: RequestContext, proposal_id: UUID, *, now: datetime) -> ProposalStatus:
        with self._transaction(context, now, requested_proposal_id=proposal_id) as connection:
            row = self._row(connection, context, proposal_id)
            if row["state"] not in {"proposed", "confirmed"}:
                raise ProposalError("proposal.not_cancellable")
            self._authorize_stored(context, self._plan(context, row), now)
            connection.execute("UPDATE mutation_proposals SET state='rejected',updated_at=?,record_version=record_version+1 WHERE id=?", (_iso(now), row["id"]))
            row = self._row(connection, context, proposal_id)
            self._audit(connection, context, row, "proposal.prepared_rejected", now)
            return ProposalStatus(row["id"], row["state"], row["updated_at"], row["expires_at"])

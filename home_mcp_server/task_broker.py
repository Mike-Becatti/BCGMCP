"""Family-only orchestration of trusted task facts and canonical proposals."""
from __future__ import annotations

import copy
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping, TYPE_CHECKING
import secrets

from .integrations.tasks.domain import TaskDomainAdapter, TaskDomainError, TaskMutationOutcome
from .security import Action, AuthorizedToolCall, RequestContext, ResourceRef, ToolAuthorizationResult
from .security.mutation_plans import CanonicalPreparedMutation, CreatedResourceReceipt
from .security.proposals import MutationState, ProposalError, canonical_arguments
from .task_bridge import prepare_security_record
from .task_views import task_view
from .tool_errors import RpcError

if TYPE_CHECKING:
    from .runtime import ServerRuntime, ToolBinding


AdapterFactory = Callable[[RequestContext, Any], TaskDomainAdapter]


class _RoutineHistoryDiscard(Exception):
    """Only an explicit current-item disposition, never a context/audit error."""

    def __init__(self, *, hidden: bool):
        self.hidden = hidden
        super().__init__("Routine classification changed.")


class FamilyTaskBroker:
    def __init__(
        self,
        runtime: ServerRuntime,
        adapter_factories: Mapping[str, AdapterFactory],
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.runtime = runtime
        self.factories = dict(adapter_factories)
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self._pages = {}

    @property
    def proposals(self):
        return self.runtime.security.proposals

    def invoke(self, method, context, params, *, now):
        if method == "home/tasks/list":
            return self._list(context, params, now)
        if method == "home/tasks/options":
            return self._options(context, params, now)
        if method == "home/proposals/preview":
            return self.proposals.get_preview(context, params["proposal_id"], now=now).to_json()
        if method == "home/proposals/status":
            status = self.proposals.get_status(context, params["proposal_id"], now=now)
            return {
                "proposal_id": status.proposal_id, "state": status.state,
                "updated_at": status.updated_at, "expires_at": status.expires_at,
                "retry_allowed": status.retry_allowed,
                "created_resources": [{
                    "resource_id": receipt.resource_id,
                    "resource_type": receipt.resource_type,
                    "parent_resource_id": receipt.parent_resource_id,
                } for receipt in status.created_resources],
            }
        if method == "home/proposals/create":
            binding, intent = self._intent(params["tool_name"], params["arguments"])
            _, _, canonical = self._prepare(context, binding, intent, now)
            return self.proposals.create_prepared(
                context, canonical, now=self.clock(),
                lifetime=timedelta(seconds=params.get("requested_ttl_seconds", 300)),
            ).to_json()
        # Read/options adapters are attached only when their typed Domain
        # contracts are available. Never fall back to an unfiltered raw handler.
        raise RpcError(-32603, "Task operation is unavailable.")

    @staticmethod
    def _page_binding(context, params, window=None):
        return (context.startup_profile, context.household_id, context.principal_id,
                context.principal_type, context.membership_id, context.role,
                context.session_id, context.client_id, context.device_id,
                context.session_version, context.membership_session_version, context.policy_version,
                params["connector"], params.get("label"),
                None if window is None else (window.timezone_name, window.local_date,
                                             window.start_utc, window.end_utc))

    @staticmethod
    def _routine_window(params, now):
        if params["connector"] != "todoist" or "calendar_timezone" not in params:
            return None
        from .integrations.tasks.routine_completion import RoutineCalendarError, make_routine_day_window
        try:
            return make_routine_day_window(now=now, timezone_name=params["calendar_timezone"])
        except RoutineCalendarError as exc:
            if exc.reason_code == "calendar_timezone_unavailable":
                raise RpcError(-32603, "Calendar timezone data is unavailable.") from exc
            raise RpcError(-32602, "Invalid calendar_timezone.") from exc

    def _authorize_view(self, context, binding, resource):
        decision = self.runtime.security.kernel.batch_authorize(
            context, binding.descriptor.tool_name, (resource,), self.clock()
        )[0]
        call = AuthorizedToolCall(context, binding.descriptor, resource, {}, decision) if decision.allowed else None
        self.runtime.security.audit.record_authorization(
            context, binding.descriptor.tool_name, ToolAuthorizationResult(decision, call), now=self.clock()
        )
        return decision.allowed

    def _check_routine_window(self, window):
        fresh = self._routine_window({"connector": "todoist", "calendar_timezone": window.timezone_name}, self.clock())
        if (fresh.local_date, fresh.start_utc, fresh.end_utc) != (window.local_date, window.start_utc, window.end_utc):
            raise RpcError(-32602, "Routine calendar changed. Refresh routines.")

    @staticmethod
    def _current_routine(adapter, binding, identity):
        try:
            return adapter.get_target(binding.descriptor.tool_name, identity)
        except TaskDomainError as exc:
            if str(exc) in {"tasks.classification_unknown", "tasks.collateral_effect_denied",
                            "tasks.assignment_divergence"}:
                return None
            raise

    @staticmethod
    def _today_projection(window, evidence, *, changed=False):
        from .integrations.tasks.routine_completion import RoutineDayEvidence
        if not isinstance(evidence, RoutineDayEvidence) or evidence.window != window:
            raise ValueError("Invalid routine day evidence.")
        return {
            "date": window.local_date.isoformat(), "timezone": window.timezone_name,
            "state": "unknown" if changed else evidence.state,
            "as_of": window.observed_at_utc.isoformat(),
            "completed_at": None if changed or evidence.completed_at_utc is None
                else evidence.completed_at_utc.isoformat(),
            "reason": "resource_changed" if changed else evidence.reason_code,
        }

    @staticmethod
    def _due_today(view, window):
        from datetime import date
        from zoneinfo import ZoneInfo
        due = view["due"]
        if due is None:
            return False
        if due["datetime"] is not None:
            value = datetime.fromisoformat(due["datetime"].replace("Z", "+00:00"))
            return value.astimezone(ZoneInfo(window.timezone_name)).date() <= window.local_date
        if due["date"] is not None:
            return date.fromisoformat(due["date"]) <= window.local_date
        return False

    def _list(self, context, params, now):
        names = {"todoist": "todoist_list_daily_routines", "trello": "trello_list_home_cards"}
        binding = self.runtime.bindings.get(names[params["connector"]])
        if binding is None or binding.descriptor.action is not Action.VIEW:
            raise RpcError(-32602, "Task connector is unavailable.")
        window = self._routine_window(params, now)
        page_binding = self._page_binding(context, params, window)
        self._pages = {key: value for key, value in self._pages.items() if value[0] > now}
        cursor = params.get("cursor")
        pending = None
        expiry = min(now + timedelta(minutes=2), context.session_expires_at)
        if cursor is not None:
            cached = self._pages.get(cursor)
            if cached is None or cached[1] != page_binding:
                raise RpcError(-32602, "Task cursor is invalid or expired.")
            expiry, _, collection_id, pending = cached
        # Continuations carry identities, never cached facts or authorization.
        # Re-list through Domain so caller filters are still only narrowing and
        # removed, foreign, or newly unclassifiable targets cannot be projected.
        adapter = self._adapter(context, binding, {}, now)
        if cursor is not None:
            if adapter.directory.collection_id != collection_id:
                raise RpcError(-32602, "Task cursor is invalid or expired.")
            self._pages.pop(cursor)
        selected = frozenset(pending) if pending is not None else None
        authorized = {}
        raw_cursor = None
        seen_cursors = set()
        seen_ids = set()
        for _ in range(10):
            if raw_cursor is not None:
                self._refresh_collection(context, binding, {}, adapter)
            page = adapter.list_targets(cursor=raw_cursor, label=params.get("label"))
            for facts in page.candidates:
                resource = self._actual_resource(context, binding, facts.primary, adapter.directory.collection_id)
                if resource.resource_id in seen_ids:
                    raise ValueError("Duplicate task identity.")
                seen_ids.add(resource.resource_id)
                if selected is not None and resource.resource_id not in selected:
                    continue
                if self._authorize_view(context, binding, resource):
                    authorized[resource.resource_id] = (resource, facts)
            if page.next_cursor is None:
                break
            if page.next_cursor in seen_cursors:
                raise ValueError("Repeated provider cursor.")
            seen_cursors.add(page.next_cursor)
            raw_cursor = page.next_cursor
        else:
            raise RpcError(-32603, "Task inventory exceeds the supported read bound.")
        identities = list(authorized) if pending is None else [key for key in pending if key in authorized]
        views = []
        if identities:
            evidence = {}
            hidden = set()
            if window is not None:
                from .integrations.tasks.routine_completion import RoutineHistoryReadBudget, reduce_today_activity
                budget = RoutineHistoryReadBudget()
                for identity in identities[:100]:
                    resource, facts = authorized[identity]

                    def before_history_read(supplied, *, expected=facts, target=identity):
                        if supplied is not expected:
                            raise ValueError("Routine history target changed.")
                        self._refresh_collection(context, binding, {}, adapter)
                        self._check_routine_window(window)
                        current_facts = self._current_routine(adapter, binding, target)
                        # Provider IO can revoke a session or advance the day.
                        # Check durable context even when the target disappeared.
                        self._refresh_collection(context, binding, {}, adapter)
                        if current_facts is None:
                            raise _RoutineHistoryDiscard(hidden=True)
                        actual = self._actual_resource(context, binding, current_facts.primary, adapter.directory.collection_id)
                        if actual.resource_id != target:
                            raise ValueError("Routine identity changed.")
                        if not self._authorize_view(context, binding, actual):
                            raise _RoutineHistoryDiscard(hidden=True)
                        self._check_routine_window(window)
                        if current_facts.primary != expected.primary:
                            raise _RoutineHistoryDiscard(hidden=False)

                    try:
                        item = adapter.read_today_status(facts, window=window, budget=budget,
                                                        before_history_read=before_history_read)
                    except _RoutineHistoryDiscard as exc:
                        if exc.hidden:
                            hidden.add(identity)
                        item = reduce_today_activity(identity, window, (), exhausted=False,
                                                     failure_reason="resource_changed")
                    if item.task_id != identity:
                        raise ValueError("Routine history identity changed.")
                    evidence[identity] = item
            metadata = self._list_metadata(context, binding, adapter)
            current = authorized
            if window is not None:
                # The final selected-target reads follow ALL history/options IO.
                # They never authorize history themselves or reuse cached facts.
                current = {}
                self._refresh_collection(context, binding, {}, adapter)
                for identity in identities[:100]:
                    if identity in hidden:
                        continue
                    facts = self._current_routine(adapter, binding, identity)
                    if facts is None:
                        continue
                    resource = self._actual_resource(context, binding, facts.primary, adapter.directory.collection_id)
                    if resource.resource_id != identity:
                        raise ValueError("Routine identity changed.")
                    current[identity] = (resource, facts)
                self._refresh_collection(context, binding, {}, adapter)
                self._check_routine_window(window)
            for identity in identities[:100]:
                if identity not in current:
                    continue
                resource, facts = current[identity]
                if window is not None and not self._authorize_view(context, binding, resource):
                    continue
                today = None
                if window is not None:
                    today = self._today_projection(window, evidence[identity],
                        changed=facts.primary != authorized[identity][1].primary)
                view = task_view(
                    context, resource, adapter.project_authorized(facts),
                    provider=binding.descriptor.connector_audience,
                    revision=facts.revision_digest,
                    allowed_operations=self._allowed_operations(context, resource),
                    today=today,
                )
                if window is not None:
                    view["can_complete_today"] = (
                        today["state"] == "not_completed" and self._due_today(view, window)
                        and "todoist_complete_daily_routine" in view["allowed_operations"]
                    )
                view["assignees"] = [option for option in metadata["assignees"]
                    if option["id"] in facts.primary.person_label_ids or (
                        facts.primary.member_ids and facts.primary.owner_principal_id is not None
                        and adapter.directory.person_by_label_id.get(option["id"]) == facts.primary.owner_principal_id)]
                view["column"] = next((option for option in metadata["destinations"]
                                       if option["id"] == facts.source_list_id), None)
                views.append(view)
            if window is not None:
                # Catch revocation/expiry during local item authorization/audit;
                # no further provider IO follows this durable publication gate.
                self._refresh_collection(context, binding, {}, adapter)
                self._check_routine_window(window)
        remaining = tuple(identities[100:])
        next_cursor = None
        if remaining:
            if len(self._pages) >= 256:
                self._pages.pop(next(iter(self._pages)))
            next_cursor = secrets.token_urlsafe(32)
            self._pages[next_cursor] = (
                expiry, page_binding, adapter.directory.collection_id, remaining,
            )
        return {"schema_version": 1, "items": views, "next_cursor": next_cursor}

    def read_as_tool(self, context, tool_name, arguments, *, now):
        provider = "todoist" if tool_name == "todoist_list_daily_routines" else "trello"
        try:
            payload = self._list(context, {"connector": provider, **arguments}, now)
            structured = {
                "tasks" if provider == "todoist" else "cards": payload["items"],
                "next_cursor": payload["next_cursor"],
            }
            return {"isError": False, "structuredContent": structured,
                    "content": [{"type": "text", "text": json.dumps(structured, ensure_ascii=False)}]}
        except Exception:
            return self._error("Task read is unavailable.")

    @staticmethod
    def _actual_resource(context, binding, facts, collection_id):
        if (facts.provider != binding.descriptor.connector_audience
            or facts.resource_type != binding.descriptor.resource_type
            or facts.collection_id != collection_id or not facts.resource_id
            or facts.resource_id.startswith(("new:", "collection:"))):
            raise ValueError("Task resource does not match its registered collection/type.")
        return ResourceRef(context.household_id, facts.resource_type, facts.resource_id,
                           owner_principal_id=facts.owner_principal_id,
                           collection_id=collection_id, sharing_scope=facts.sharing)

    def _allowed_operations(self, context, resource):
        result = []
        for name, binding in sorted(self.runtime.bindings.items()):
            if (binding.descriptor.action is Action.VIEW
                or binding.descriptor.resource_type != resource.resource_type
                or name in {"trello_create_home_card", "todoist_create_daily_routine"}):
                continue
            decision = self.runtime.security.kernel.batch_authorize(context, name, (resource,), self.clock())[0]
            if decision.allowed:
                result.append(name)
        return result

    def _options(self, context, params, now):
        name = params["tool_name"]
        binding = self.runtime.bindings.get(name)
        if binding is None or binding.descriptor.action is Action.VIEW:
            raise RpcError(-32602, "Task operation is unavailable.")
        provider = binding.descriptor.connector_audience
        options_binding = self.runtime.bindings.get(f"home_{provider}_task_options")
        if options_binding is None or options_binding.model_visible:
            raise RpcError(-32603, "Task options are unavailable.")
        self.proposals.authorize_preflight(context, name, {}, now=now)
        adapter = self._adapter(context, options_binding, {}, now)
        target = params.get("target_id")
        resource = None
        if target is None:
            if name not in {"trello_create_home_card", "todoist_create_daily_routine"}:
                raise RpcError(-32602, "This task operation requires a target.")
        else:
            view_name = "trello_list_home_cards" if provider == "trello" else "todoist_list_daily_routines"
            view_binding = self.runtime.bindings.get(view_name)
            if view_binding is None:
                raise RpcError(-32603, "Task view is unavailable.")
            self.proposals.authorize_preflight(context, view_name, {}, now=self.clock())
            facts = adapter.get_target(view_name, target)
            resource = self._actual_resource(context, view_binding, facts.primary, adapter.directory.collection_id)
            for selected in (view_binding, binding):
                decision = self.runtime.security.kernel.batch_authorize(context, selected.descriptor.tool_name,
                                                                        (resource,), self.clock())[0]
                call = AuthorizedToolCall(context, selected.descriptor, resource, {}, decision) if decision.allowed else None
                self.runtime.security.audit.record_authorization(
                    context, selected.descriptor.tool_name, ToolAuthorizationResult(decision, call), now=self.clock()
                )
                if not decision.allowed:
                    raise RpcError(-32602, "Task options are unavailable.")
        result = {"schema_version": 1, **self._project_options(context, options_binding, adapter, name, target),
                  "operations": []}
        operation_names = self._allowed_operations(context, resource) if resource is not None else [name]
        result["operations"] = [{
            "tool_name": selected, "label": self.runtime.bindings[selected].tool.get("title", selected),
            "input_schema": copy.deepcopy(dict(self.runtime.bindings[selected].tool["inputSchema"])),
        } for selected in operation_names]
        return result

    def _list_metadata(self, context, view_binding, source_adapter):
        provider = view_binding.descriptor.connector_audience
        binding = self.runtime.bindings.get(f"home_{provider}_task_options")
        empty = {"assignees": [], "destinations": []}
        if binding is None:
            return empty
        try:
            adapter = self._adapter(context, binding, {}, self.clock())
        except ProposalError as exc:
            if exc.reason_code == "proposal.preflight_denied":
                return empty
            raise
        if adapter.directory.collection_id != source_adapter.directory.collection_id:
            raise ValueError("Task metadata belongs to another collection.")
        return self._project_options(context, binding, adapter, view_binding.descriptor.tool_name, None)

    def _project_options(self, context, options_binding, adapter, name, target):
        result = {"assignees": [], "destinations": []}
        for option in adapter.get_option_facts(name, target):
            if option.kind not in {"assignee", "column"} or option.collection_id != adapter.directory.collection_id:
                raise ValueError("Invalid task option facts.")
            if option.kind == "assignee":
                owner = adapter.directory.person_by_label_id.get(option.option_id)
                if owner is None:
                    continue
                if owner != option.owner_principal_id:
                    raise ValueError("Task option identity does not match the canonical directory.")
            option_resource = ResourceRef(
                context.household_id, options_binding.descriptor.resource_type,
                f"{option.kind}:{option.option_id}", owner_principal_id=option.owner_principal_id,
                collection_id=option.collection_id, sharing_scope=option.sharing,
            )
            decision = self.runtime.security.kernel.batch_authorize(context, options_binding.descriptor.tool_name,
                                                                    (option_resource,), self.clock())[0]
            call = AuthorizedToolCall(context, options_binding.descriptor, option_resource, {}, decision) if decision.allowed else None
            self.runtime.security.audit.record_authorization(
                context, options_binding.descriptor.tool_name, ToolAuthorizationResult(decision, call), now=self.clock()
            )
            if not decision.allowed:
                continue
            label = option.display.get("title")
            if not isinstance(label, str):
                raise ValueError("Invalid task option display.")
            result["assignees" if option.kind == "assignee" else "destinations"].append(
                {"id": option.option_id, "label": label}
            )
        return result

    def _intent(self, tool_name, arguments):
        from .runtime import validate_arguments
        binding = self.runtime.bindings.get(tool_name)
        if (
            binding is None
            or binding.descriptor.action is Action.VIEW
            or binding.descriptor.connector_audience not in {"todoist", "trello"}
            or not getattr(binding.descriptor, "requires_prepared_mutation", False)
        ):
            raise RpcError(-32602, "Task operation is unavailable.")
        if self.runtime.registry.get(tool_name) is not binding.descriptor:
            raise RpcError(-32603, "Task descriptor is unavailable.")
        try:
            intent = validate_arguments(binding.tool["inputSchema"], arguments)
        except ValueError as exc:
            raise RpcError(-32602, str(exc)) from exc
        return binding, intent

    def _adapter(self, context, binding, intent, now):
        preflight = self.proposals.authorize_preflight(
            context, binding.descriptor.tool_name, intent, now=now
        )
        preflight = self.proposals.validate_preflight(
            context, preflight.token, binding.descriptor.tool_name, intent, now=self.clock()
        )
        factory = self.factories.get(binding.descriptor.connector_audience)
        if factory is None:
            raise RpcError(-32603, "Task connector is unavailable.")
        adapter = factory(context, preflight)
        if (
            adapter.directory.connector_audience != binding.descriptor.connector_audience
            or adapter.directory.collection_id not in preflight.collection_ids
            or adapter.context is not context
        ):
            raise RpcError(-32603, "Task collection is unavailable.")
        return adapter

    def _prepare(self, context, binding, intent, now):
        adapter = self._adapter(context, binding, intent, now)
        facts = adapter.resolve_target(binding.descriptor.tool_name, intent)
        prepared = adapter.prepare_mutation(binding.descriptor.tool_name, intent, facts)
        canonical = prepare_security_record(
            context, binding.descriptor, prepared, original_intent=intent,
            collection_id=adapter.directory.collection_id, now=self.clock(),
        )
        self.proposals.authorize_prepared(context, canonical, now=self.clock())
        return adapter, prepared, canonical

    def _revalidate(self, context, binding, intent, adapter, prepared):
        # The collection grant is checked again before every provider re-read.
        self._refresh_collection(context, binding, intent, adapter)
        fresh = adapter.revalidate(prepared)
        canonical = prepare_security_record(
            context, binding.descriptor, fresh, original_intent=intent,
            collection_id=adapter.directory.collection_id, now=self.clock(),
        )
        self.proposals.authorize_prepared(context, canonical, now=self.clock())
        return fresh, canonical

    def _refresh_collection(self, context, binding, intent, adapter):
        preflight = self.proposals.authorize_preflight(
            context, binding.descriptor.tool_name, intent, now=self.clock())
        verified = self.proposals.validate_preflight(
            context, preflight.token, binding.descriptor.tool_name, intent, now=self.clock())
        if adapter.directory.collection_id not in verified.collection_ids:
            raise ValueError("Task collection is no longer authorized.")

    @staticmethod
    def _same_plan(first: CanonicalPreparedMutation, second: CanonicalPreparedMutation) -> bool:
        return canonical_arguments(first.to_json(include_resolution_time=False)) == canonical_arguments(
            second.to_json(include_resolution_time=False)
        )

    def execute(self, context, tool_name, arguments, evidence, *, now):
        binding, intent = self._intent(tool_name, arguments)
        if evidence is None:
            return self._error("Confirmation is required for this operation.")
        lease = None
        executing = False
        try:
            stored = self.proposals.load_prepared_for_dispatch(
                context, evidence, tool_name, intent, now=now
            )
            adapter, prepared, current = self._prepare(context, binding, intent, self.clock())
            if not self._same_plan(stored, current):
                self._cancel_changed(context, evidence)
                return self._error("Task changed; create a new proposal.")
            lease = self.proposals.claim_prepared(context, evidence, current, now=self.clock())
            prepared, fresh = self._revalidate(context, binding, intent, adapter, prepared)
            if not self._same_plan(stored, fresh):
                self.proposals.mark_failed_before_effect(lease, now=self.clock())
                return self._error("Task changed; create a new proposal.")
            self.proposals.mark_executing(lease, now=self.clock(), current_prepared=fresh)
            executing = True

            def before_effect(fresh_prepared):
                canonical = prepare_security_record(
                    context, binding.descriptor, fresh_prepared, original_intent=intent,
                    collection_id=adapter.directory.collection_id, now=self.clock(),
                )
                self.proposals.validate_before_effect(context, lease, canonical, now=self.clock())

            outcome = adapter.execute_once(prepared, before_effect=before_effect)
            if not isinstance(outcome, TaskMutationOutcome):
                raise TypeError("Invalid Domain outcome.")
            state = self._outcome_state(outcome)
            receipts = outcome.created_receipts
            if any(not isinstance(receipt, CreatedResourceReceipt) for receipt in receipts):
                raise TypeError("Invalid created-resource receipt.")
            if tuple(receipt.resource_id for receipt in receipts) != outcome.created_resource_ids:
                state, receipts = MutationState.AMBIGUOUS_AFTER_DISPATCH, ()
            recorded = self.proposals.record_prepared_outcome(
                lease, state, now=self.clock(), created_resources=receipts
            )
            if recorded != MutationState.SUCCEEDED.value:
                return self._error(
                    "Operation outcome is unknown; do not retry automatically."
                    if recorded == MutationState.AMBIGUOUS_AFTER_DISPATCH.value
                    else "Operation did not take effect; create a new proposal."
                )
            # Do not forward arbitrary provider or Domain safe_result fields.
            return {"isError": False, "structuredContent": {
                "proposal_id": str(lease.proposal_id), "state": recorded,
            }, "content": [{"type": "text", "text": "Operation succeeded."}]}
        except Exception:
            if lease is not None:
                try:
                    if executing:
                        self.proposals.mark_ambiguous_after_dispatch(lease, now=self.clock())
                    else:
                        self.proposals.mark_failed_before_effect(lease, now=self.clock())
                except Exception:
                    pass
            return self._error(
                "Operation outcome is unknown; do not retry automatically."
                if executing else "Operation was not dispatched; create a new proposal."
            )

    def _cancel_changed(self, context, evidence):
        try:
            proposal_id = evidence.split(".", 1)[0]
            self.proposals.cancel_prepared(context, proposal_id, now=self.clock())
        except Exception:
            pass

    @staticmethod
    def _outcome_state(outcome):
        if outcome.state == "failed_before_effect":
            return MutationState.FAILED_BEFORE_EFFECT
        if outcome.state == "succeeded" and outcome.effect in {
            "created", "updated", "completed", "reopened", "occurrence_advanced",
        }:
            return MutationState.SUCCEEDED
        return MutationState.AMBIGUOUS_AFTER_DISPATCH

    @staticmethod
    def _error(message):
        return {"isError": True, "content": [{"type": "text", "text": message}]}

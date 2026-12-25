"""Explicitly composed finance tools. Never added to the chat catalog."""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from copy import deepcopy
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
import json
from uuid import UUID
from zoneinfo import ZoneInfo

from ..integrations.finance.calculation import Expense, calculate, preview_purchase
from ..security.contracts import ContextVerifier
from ..security.factories import DISPATCHER_AUDIENCE
from ..security.models import (
    Action, MembershipRole, PrincipalType, ResourceRef, SharingScope, StartupProfile, ToolSecurityDescriptor,
)
from ..security.policy import PolicyEngine, PolicySnapshot, RuleEffect
from .contract import DASHBOARD, DESCRIPTIONS, EXPLAIN, INPUTS, OUTPUTS, PREVIEW
from .ledger import Ledger

MAX_SAFE = 2**53 - 1
ADULTS = (MembershipRole.ADULT_MEMBER, MembershipRole.HOUSEHOLD_MANAGER, MembershipRole.SUPER_ADMIN)


def _valid(name, args):
    if type(args) is not dict or args.keys() != INPUTS[name]["properties"].keys():
        return False
    if name == DASHBOARD:
        return True
    if type(args["revision"]) is not int or not 1 <= args["revision"] <= MAX_SAFE:
        return False
    return name == EXPLAIN or (args["currency"] == "USD" and type(args["amount"]) is int
                               and 1 <= args["amount"] <= MAX_SAFE)


def _safe_numbers(value):
    if type(value) is dict:
        return all(_safe_numbers(v) for v in value.values())
    return type(value) is not int or abs(value) <= MAX_SAFE


def _response(result):
    response = {"isError": "error" in result,
                "content": [{"type": "text", "text": json.dumps(result, allow_nan=False)}]}
    if not response["isError"]:
        response["structuredContent"] = result
    return response


class FinanceBroker:
    """The verifier must check current durable membership/session on every use."""

    def __init__(self, ledger: Ledger, verifier: ContextVerifier, policy: Callable[[], PolicySnapshot],
                 *, max_age: timedelta, clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
                 workflows=False, approvals=None):
        if ledger.scope[3] != "USD" or max_age <= timedelta(0):
            raise ValueError("invalid_finance_config")
        self.ledger, self.verifier, self.policy = ledger, verifier, policy
        self.clock, self.max_age = clock, max_age
        self.approvals = approvals
        self.workflows = {}
        if workflows:
            from .workflow_contract import TOOLS
            self.workflows = TOOLS
        self.zone = ZoneInfo("America/New_York")
        self.resource = ResourceRef(UUID(ledger.household), "finance_ledger", ledger.household,
                                    sensitivity="finance", sharing_scope=SharingScope.HOUSEHOLD)
        self.descriptors = {
            name: ToolSecurityDescriptor(name, 1, name, action, name, self.resource.resource_type,
                                         "finance", lambda context, args: self.resource, risk_class="sensitive")
            for name, action in ({name: Action.VIEW for name in INPUTS}
                                 | {name: spec[2] for name, spec in self.workflows.items()}).items()
        }

    def fresh(self, last, now):
        return bool(last and timedelta(0) <= now - datetime.fromisoformat(last) < self.max_age)

    def _authorize(self, envelope, now):
        try:
            actor = self.verifier.verify(envelope, expected_profile=StartupProfile.FAMILY,
                                         audience=DISPATCHER_AUDIENCE, now=now)
            if (actor.startup_profile is not StartupProfile.FAMILY or actor.principal_type is not PrincipalType.HUMAN
                    or actor.role not in ADULTS):
                return None, set()
            snapshot = self.policy()
            # Keep all denies, but never let broad role or wildcard grants open finance.
            rules = (rule for rule in snapshot.rules if rule.effect is RuleEffect.DENY or
                     (rule.principal_id == actor.principal_id and rule.resource_id == self.resource.resource_id))
            engine = PolicyEngine(PolicySnapshot.create(snapshot.version, rules))
            allowed = {name for name, descriptor in self.descriptors.items()
                       if engine.authorize(actor, descriptor, self.resource, now).allowed}
            if self.workflows:
                from .workflow_contract import PLAN, PREPARE, REVIEW, CONFIRM, CANCEL
                if PLAN not in allowed:
                    allowed.difference_update(self.workflows)
                if PREPARE not in allowed or REVIEW not in allowed:
                    allowed.difference_update((PREPARE, CONFIRM, CANCEL))
                if self.approvals is None:
                    allowed.discard(CONFIRM)
            return actor, allowed if DASHBOARD in allowed else set()
        except Exception:
            return None, set()

    async def list_tools(self, context_envelope):
        _, allowed = await asyncio.to_thread(self._authorize, context_envelope, self.clock())
        tools = [{"name": name, "description": DESCRIPTIONS[name], "inputSchema": deepcopy(INPUTS[name]),
                 "outputSchema": deepcopy(OUTPUTS[name]),
                 "annotations": {"readOnlyHint": True, "destructiveHint": False,
                                 "idempotentHint": True, "openWorldHint": False}}
                for name in INPUTS if name in allowed]
        for name, (request, response, action, description) in self.workflows.items():
            if name in allowed:
                tools.append(dict(name=name, description=description, inputSchema=request.model_json_schema(),
                                  outputSchema=response.model_json_schema(), annotations=dict(
                                      readOnlyHint=action is Action.VIEW, destructiveHint=action is Action.DELETE,
                                      openWorldHint=False, idempotentHint=action is not Action.CREATE)))
        return tools

    async def call_tool(self, name, arguments, context_envelope, *, approval=None):
        return await asyncio.to_thread(self._call, name, arguments, context_envelope, approval)

    def _call(self, name, args, envelope, proof):
        now = self.clock()
        actor, allowed = self._authorize(envelope, now)
        if type(name) is not str or name not in allowed:
            return _response({"error": "access_denied"})
        if name in self.workflows:
            return self._workflow(name, args, actor, envelope, proof)
        if not _valid(name, args):
            return _response({"error": "invalid_input"})
        try:
            data = self._read(name, args, now)
            if not _safe_numbers(data):
                return _response({"error": "unavailable"})
        except Exception:
            return _response({"error": "unavailable"})
        if name not in self._authorize(envelope, self.clock())[1]:
            return _response({"error": "access_denied"})
        return _response(data)

    def _workflow(self, name, args, actor, envelope, proof):
        from .workflows import Workflows
        from .workflow_contract import CONFIRM, Query, Plan
        request, output, action, _ = self.workflows[name]
        try:
            validated = request.model_validate(args)
            with self.ledger._session(write=action is not Action.VIEW) as (db, state):
                now = self.clock()
                current, grants = self._authorize(envelope, now)
                if current != actor or name not in grants:
                    raise PermissionError
                service = Workflows(self, db, state, actor, now)
                result = service.run(name, validated, proof)
                data = output.model_validate(result).model_dump()
                checked = self.clock()
                if name == CONFIRM and state["revision"] != self.ledger._state(db)["revision"]:
                    # Do not commit a change that would leave an unreadable plan.
                    updated = Workflows(self, db, self.ledger._state(db), actor, checked)
                    Plan.model_validate(updated.plan(Query()))
                    if updated.stale or updated.day != service.day:
                        raise ValueError("review_required")
                current, grants = self._authorize(envelope, self.clock())
                if current != actor or name not in grants:
                    raise PermissionError
            return _response(data)
        except PermissionError:
            return _response({"error": "access_denied"})
        except ValueError as exc:
            public = {"revision_changed", "no_open_period", "review_required", "proposal_expired",
                      "approval_required", "already_applied", "not_applied", "insufficient_surplus",
                      "unreconciled", "prior_period_unreconciled"}
            return _response({"error": str(exc) if str(exc) in public else "invalid_input"})
        except Exception:
            return _response({"error": "unavailable"})

    def _read(self, name, args, now):
        snapshot = self.ledger.current_snapshot(now.astimezone(self.zone).date())
        if snapshot is None:
            return {"error": "no_open_period"}
        if name != DASHBOARD and args["revision"] != snapshot.revision:
            return {"error": "revision_changed"}
        return read_snapshot(snapshot, name, args, stale=not self.fresh(snapshot.last_success, now))


def read_snapshot(snapshot, name, args, *, stale):
    """Format a previously authorized read without changing any ledger state."""
    period, result = snapshot.period, snapshot.result
    last = snapshot.last_success
    if stale:
        period = replace(period, stale=True)
        result = calculate(period)
    base = dict(version=1, revision=snapshot.revision, currency=period.currency)
    if name == PREVIEW:
        quote = preview_purchase(period, Expense("preview", args["amount"]))
        return dict(**base, status=quote.status, reasons=list(quote.reasons),
                    before=result.remainder, after=quote.remainder)
    base.update(status=result.status, reasons=list(result.reasons), as_of=period.as_of.isoformat())
    if name == DASHBOARD:
        return dict(**base, next_payday=period.next_payday.isoformat(), days_remaining=result.days_remaining,
                    remainder=result.remainder, breakdown=asdict(result.breakdown))
    reserves = {line.key for line in period.opening_reserves}
    posted = [e for e in period.expenses if not e.pending]
    pending = [e for e in period.expenses if e.pending]
    return dict(**base, payday=period.payday.isoformat(), last_success=last,
                repayment_total=period.repayment_total, contribution_total=period.contribution_total,
                posted_total=sum(e.amount for e in posted),
                reserve_used=sum(s.amount for e in posted for s in e.coverage if s.key in reserves),
                protected_used=sum(s.amount for e in posted for s in e.coverage if s.key not in reserves),
                pending_count=len(pending), pending_total=sum(e.amount for e in pending))


def mcp_server(broker: FinanceBroker, envelope_for_request, *, approval_for_request=None):
    """Optional MCP SDK adapter. Only trusted ingress may bind a signed context."""
    from mcp import types
    from mcp.server.lowlevel import Server

    server = Server("household-finance")

    def envelope():
        try:
            return envelope_for_request(server.request_context)
        except Exception:
            return None

    @server.list_tools()
    async def catalog():
        return [types.Tool(**tool) for tool in await broker.list_tools(envelope())]

    @server.call_tool(validate_input=False)
    async def dispatch(name, arguments):
        # Never echo SDK validation errors, request metadata or imported fields.
        proof = approval_for_request(server.request_context) if approval_for_request else None
        return types.CallToolResult(**await broker.call_tool(name, arguments, envelope(), approval=proof))

    return server

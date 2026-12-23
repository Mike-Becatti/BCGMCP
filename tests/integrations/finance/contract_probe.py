"""Synthetic Milestone 2 fixture. Never mounted by an application or startup profile."""
from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta, timezone
import json
from uuid import uuid4

from jsonschema import Draft202012Validator

from home_mcp_server.integrations.finance.calculation import Expense, calculate, preview_purchase
from home_mcp_server.security import (
    Action, DescriptorRegistry, PolicyEngine, PolicyRule, PolicySecurityKernel, PolicySnapshot,
    PrincipalType, RequestContext, ResourceRef, RuleEffect, SharingScope, StartupProfile,
)
from tests.security.helpers import HOUSEHOLD_ID, make_context, make_descriptor
from .test_calculation import repair_period


NOW = datetime(2026, 5, 10, 16, tzinfo=timezone.utc)
DASHBOARD = "finance_dashboard"
PREVIEW = "finance_preview_purchase"
PREPARE = "finance_prepare_change"
CONFIRM = "finance_confirm_change"
REVIEW_REASONS = ("missing_payroll", "period_expired", "stale_input", "incomplete_input",
                  "ambiguous_match", "unresolved_expense")
ERRORS = ("access_denied", "invalid_input", "revision_changed", "review_required",
          "proposal_expired", "approval_required")


def closed(**fields):
    return {"type": "object", "properties": fields, "required": list(fields),
            "additionalProperties": False}


INTEGER = {"type": "integer"}
NULLABLE = {"type": ["integer", "null"]}
REVISION = {"type": "integer", "minimum": 1}
AMOUNT = {"type": "integer", "minimum": 1, "maximum": 2**53 - 1}
LABEL = {"type": "string", "minLength": 1, "maxLength": 80, "pattern": r"^[^\x00-\x1f\x7f]+$"}
ID = {"type": "string", "pattern": "^[a-z0-9-]{1,64}$"}
CURRENCY = {"type": "string", "const": "USD"}
KIND = {"type": "string", "const": "add_pending"}
BASE = dict(version={"const": 1}, revision=REVISION, currency=CURRENCY)
SUMMARY = dict(**BASE, status={"enum": ["available", "shortfall", "review"]},
               reasons={"type": "array", "items": {"enum": list(REVIEW_REASONS)}, "uniqueItems": True})
QUOTE = dict(**SUMMARY, before=NULLABLE, after=NULLABLE)
PURCHASE = dict(revision=REVISION, currency=CURRENCY, amount=AMOUNT)
DATE = {"type": "string", "format": "date"}
INPUTS = {
    DASHBOARD: closed(),
    PREVIEW: closed(**PURCHASE),
    PREPARE: closed(**PURCHASE, kind=KIND, label=LABEL),
    CONFIRM: closed(revision=REVISION, proposal_id=ID),
}
OUTPUTS = {
    DASHBOARD: closed(**SUMMARY, as_of=DATE, next_payday=DATE, days_remaining=INTEGER,
                      remainder=NULLABLE, breakdown=closed(
                          net_pay=NULLABLE, adjustments=INTEGER, protected=INTEGER,
                          uncovered_posted=INTEGER, uncovered_pending=INTEGER, remaining_essentials=INTEGER)),
    PREVIEW: closed(**QUOTE),
    PREPARE: closed(**QUOTE, kind=KIND, label=LABEL, amount=AMOUNT, proposal_id=ID,
                    expires_at={"type": "string", "format": "date-time"}),
    CONFIRM: closed(**BASE, kind=KIND, receipt_id=ID, status={"const": "applied"}, remainder=INTEGER),
}
DESCRIPTIONS = {
    DASHBOARD: "Show the synthetic household paycheck breakdown and review status.",
    PREVIEW: "Preview one discretionary purchase without recording it.",
    PREPARE: "Prepare a local pending purchase for review. No payment or ledger entry.",
    CONFIRM: "Record a reviewed pending purchase locally after separate human approval. No payment.",
}


def adult():
    return replace(make_context(authenticated_at=NOW, expires_at=NOW + timedelta(hours=1)),
                   client_id="synthetic-mcp")


def kernel_for(grants):
    ledger = ResourceRef(HOUSEHOLD_ID, "finance_ledger", "synthetic", sensitivity="finance",
                         sharing_scope=SharingScope.HOUSEHOLD)
    actions = {DASHBOARD: Action.VIEW, PREVIEW: Action.VIEW,
               PREPARE: Action.CREATE, CONFIRM: Action.UPDATE}
    registry = DescriptorRegistry(
        make_descriptor(tool_name=name, action=action, operation=name, audience="finance",
                        resource_type=ledger.resource_type, resource=ledger, risk_class="sensitive")
        for name, action in actions.items()
    )
    rules = [PolicyRule(uuid4(), RuleEffect.ALLOW, actions[name], name, ledger.resource_type,
                        principal_id=actor, resource_id=ledger.resource_id)
             for actor, names in grants.items() for name in names]
    return PolicySecurityKernel(registry, PolicyEngine(PolicySnapshot.create(1, rules)))


@dataclass(frozen=True)
class Proposal:
    subject: tuple
    revision: int
    purchase: Expense
    expires: datetime
    review_json: str
    after: int


def subject(context: RequestContext):
    return (context.household_id, context.principal_id, context.membership_id,
            context.membership_session_version, context.policy_version)


def error(code):
    assert code in ERRORS
    return {"error": code}


class SyntheticLedger:
    """Single-threaded contract test double. All state dies with this fixture."""

    def __init__(self):
        self.now = NOW
        self.period = repair_period()
        self.revision = 1
        self.alice, self.bob, self.other = adult(), adult(), adult()
        self.grants = {person.principal_id: set(INPUTS) for person in (self.alice, self.bob)}
        self.proposals = {}
        self.approvals = set()
        self.receipts = {}

    def allowed(self, context, name):
        if (context is None or context.startup_profile is not StartupProfile.FAMILY
                or context.principal_type is not PrincipalType.HUMAN or name not in INPUTS):
            return False
        kernel = kernel_for(self.grants)
        required = {DASHBOARD, name}
        if name == CONFIRM:
            required.add(PREPARE)
        return all(kernel.authorize_tool(context, tool, {}, self.now).decision.allowed
                   for tool in required)

    def approve_for_test(self, context, review):
        """Simulate an independent trusted review surface, never a tool argument."""
        proposal = self.proposals.get(review["proposal_id"])
        if (not self.allowed(context, CONFIRM) or not proposal or proposal.subject != subject(context)
                or proposal.review_json != json.dumps(review, sort_keys=True) or self.now >= proposal.expires
                or proposal.revision != self.revision):
            raise PermissionError("access_denied")
        self.approvals.add((review["proposal_id"], context.session_id))

    def call(self, context, name, args):
        if not self.allowed(context, name):
            return error("access_denied")
        # JSON Schema considers 1.0 an integer. The finance domain requires exact ints.
        if (not Draft202012Validator(INPUTS[name]).is_valid(args)
                or any(type(args[k]) is not int for k in ("revision", "amount") if k in args)
                or ("label" in args and args["label"].strip() != args["label"])):
            return error("invalid_input")
        if name == CONFIRM:
            return self._confirm(context, args)
        if name != DASHBOARD and args["revision"] != self.revision:
            return error("revision_changed")
        current = calculate(self.period)
        base = dict(version=1, revision=self.revision, currency=current.currency)
        if name == DASHBOARD:
            return dict(**base, status=current.status, reasons=list(current.reasons),
                        as_of=self.period.as_of.isoformat(), next_payday=self.period.next_payday.isoformat(),
                        days_remaining=current.days_remaining, remainder=current.remainder,
                        breakdown=asdict(current.breakdown))

        key = f"proposal-{len(self.proposals) + 1}"
        purchase = Expense(key, args["amount"], pending=True)
        projected = preview_purchase(self.period, purchase)
        quote = dict(**base, before=current.remainder, after=projected.remainder,
                     status=projected.status, reasons=list(projected.reasons))
        if name == PREVIEW:
            return quote
        if current.status == "review":
            return error("review_required")
        expires = self.now + timedelta(minutes=5)
        review = dict(**quote, proposal_id=key, label=args["label"], amount=purchase.amount,
                      kind=args["kind"], expires_at=expires.isoformat().replace("+00:00", "Z"))
        self.proposals[key] = Proposal(subject(context), self.revision, purchase, expires,
                                       json.dumps(review, sort_keys=True), projected.remainder)
        return review

    def _confirm(self, context, args):
        key = args["proposal_id"]
        proposal = self.proposals.get(key)
        if not proposal or proposal.subject != subject(context):
            return error("access_denied")
        if args["revision"] != proposal.revision:
            return error("revision_changed")
        if key in self.receipts:
            return self.receipts[key].copy()
        if self.now >= proposal.expires:
            return error("proposal_expired")
        if self.revision != proposal.revision:
            return error("revision_changed")
        if (key, context.session_id) not in self.approvals:
            return error("approval_required")
        candidate = replace(self.period, expenses=self.period.expenses + (proposal.purchase,))
        result = calculate(candidate)
        if result.status == "review":
            return error("review_required")
        if result.remainder != proposal.after:
            return error("revision_changed")
        self.period = candidate
        self.revision += 1
        receipt = dict(version=1, revision=self.revision, currency=result.currency,
                       receipt_id=f"receipt-{len(self.receipts) + 1}", kind="add_pending",
                       status="applied", remainder=result.remainder)
        self.receipts[key] = receipt.copy()
        return receipt

"""Narrow finance client. No ledger, provider, chat tools or caller-selected scope."""
from __future__ import annotations

import json
from typing import Annotated, Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, model_validator
from home_mcp_server.finance import workflow_contract as flow

from .source_reads import _identity

DASHBOARD = "finance_dashboard"
EXPLAIN = "finance_explain"
PREVIEW = "finance_preview_purchase"
MAX_SAFE = 2**53 - 1
Money = Annotated[int, Field(ge=-MAX_SAFE, le=MAX_SAFE)]
Positive = Annotated[int, Field(gt=0, le=MAX_SAFE)]
Day = Annotated[str, Field(pattern=r"^\d{4}-\d{2}-\d{2}$")]


class Closed(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Purchase(Closed):
    revision: Positive
    currency: Literal["USD"]
    amount: Positive


class Summary(Closed):
    version: Literal[1]
    revision: Positive
    currency: Literal["USD"]
    status: Literal["available", "shortfall", "review"]
    reasons: list[Literal["missing_payroll", "period_expired", "stale_input", "incomplete_input",
                          "ambiguous_match", "unresolved_expense"]]

    @model_validator(mode="after")
    def check_review(self):
        if bool(self.reasons) != (self.status == "review"):
            raise ValueError("invalid_review")
        return self


class Breakdown(Closed):
    net_pay: Money | None
    adjustments: Money
    protected: Money
    uncovered_posted: Money
    uncovered_pending: Money
    remaining_essentials: Money


class Dashboard(Summary):
    as_of: Day
    next_payday: Day
    days_remaining: Annotated[int, Field(ge=0, le=MAX_SAFE)]
    remainder: Money | None
    breakdown: Breakdown


class Explanation(Summary):
    as_of: Day
    payday: Day
    last_success: Annotated[str, Field(pattern=r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,6})?\+00:00$")] | None
    posted_total: Money
    repayment_total: Annotated[int, Field(ge=0, le=MAX_SAFE)] = 0
    contribution_total: Annotated[int, Field(ge=0, le=MAX_SAFE)] = 0
    reserve_used: Money
    protected_used: Money
    pending_count: Annotated[int, Field(ge=0, le=MAX_SAFE)]
    pending_total: Money


class Quote(Summary):
    before: Money | None
    after: Money | None


READS = {DASHBOARD: Dashboard, EXPLAIN: Explanation, PREVIEW: Quote}


async def capabilities(peer, actor, approver=None):
    if peer is None or _identity(actor) is None:
        return {}
    try:
        names = {tool["name"] for tool in await peer.list_tools(actor.context_envelope)}
    except Exception:
        return {}
    if {DASHBOARD, EXPLAIN} <= names:
        flags = {"finance": True, "finance_preview": PREVIEW in names}
        if flow.PLAN in names:
            flags["finance_tools"] = [n for n in flow.TOOLS if n in names
                                       and (n != flow.CONFIRM or approver is not None)]
        return flags
    return {}


async def read(peer, actor, reauthenticate, name, arguments, *, approval=None):
    identity = _identity(actor)
    if peer is None or identity is None:
        raise HTTPException(403)
    try:
        kwargs = {"approval": approval} if approval else {}
        result = await peer.call_tool(name, arguments, actor.context_envelope, **kwargs)
    except Exception:
        result = None
    if _identity(reauthenticate()) != identity:
        raise HTTPException(401)
    try:
        if result["isError"] is True:
            code = json.loads(result["content"][0]["text"])["error"]
            raise HTTPException({"access_denied": 403, "revision_changed": 409, "no_open_period": 404,
                                 "invalid_input": 422, "review_required": 409, "approval_required": 403,
                                 "proposal_expired": 410, "already_applied": 409, "not_applied": 404,
                                 "insufficient_surplus": 422, "unreconciled": 409,
                                 "prior_period_unreconciled": 409}.get(code, 503))
        if result["isError"] is not False or type(result["structuredContent"]["version"]) is not int:
            raise ValueError
        if name in flow.TOOLS:
            data = flow.TOOLS[name][1].model_validate(result["structuredContent"])
            if name in (flow.REVIEW, flow.CANCEL) and data.proposal_id != arguments["proposal_id"]:
                raise ValueError
            if name in (flow.RECEIPT, flow.CONFIRM) and data.receipt_id != arguments["proposal_id"]:
                raise ValueError
            if name in (flow.REVIEW, flow.PREPARE) and data.revision != arguments["revision"]:
                raise HTTPException(409)
            if name in (flow.REVIEW, flow.PREPARE) and not data.matches_digest():
                raise ValueError
            if name == flow.PREPARE and data.change.model_dump() != arguments["change"]:
                raise ValueError
            return data
        data = READS[name].model_validate(result["structuredContent"])
        if data.revision != arguments.get("revision", data.revision):
            raise HTTPException(409)
        values = [data.remainder] if name == DASHBOARD else [data.before, data.after] if name == PREVIEW else []
        if any((value is None) != (data.status == "review") for value in values):
            raise ValueError
        return data
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(503) from None

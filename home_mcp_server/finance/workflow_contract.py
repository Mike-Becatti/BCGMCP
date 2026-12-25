"""Closed v1 models shared by the optional MCP workflow service and FastAPI."""
from __future__ import annotations

from datetime import date
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ..security.models import Action
from .reconcile import digest

PLAN = "finance_plan"
STATEMENT = "finance_statement"
PREPARE = "finance_prepare_change"
REVIEW = "finance_get_proposal"
CANCEL = "finance_cancel_change"
CONFIRM = "finance_confirm_change"
RECEIPT = "finance_get_receipt"

LIMIT = 2**53 - 1
Money = Annotated[int, Field(ge=-LIMIT, le=LIMIT)]
Amount = Annotated[int, Field(ge=0, le=LIMIT)]
Positive = Annotated[int, Field(gt=0, le=LIMIT)]
Label = Annotated[str, Field(min_length=1, max_length=80, pattern=r"^[^\x00-\x1f\x7f]+$")]
_KEY = r"[a-zA-Z0-9][a-zA-Z0-9 _.-]{0,63}"
Key = Annotated[str, Field(pattern=rf"^{_KEY}$")]
Id = Annotated[str, Field(pattern="^[a-f0-9]{32}$")]
Hash = Annotated[str, Field(pattern="^[a-f0-9]{64}$")]
Day = Annotated[str, Field(pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")]
Kind = Literal["open_period", "set_obligation", "set_estimate", "transfer", "add_pending",
               "match_pending", "defer", "resolve_deferred", "close"]


class Closed(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)

    @field_validator("payday", "next_payday", "before_payday", check_fields=False)
    @classmethod
    def valid_day(cls, value):
        if value is not None:
            date.fromisoformat(value)
        return value


class Line(Closed):
    key: Key
    amount: Amount


Lines = Annotated[list[Line], Field(max_length=64)]


class OpeningReserve(Closed):
    # Only opening evidence can refer to a previous allocation in the carry namespace.
    key: Annotated[str, Field(pattern=rf"^(?:carry:)?{_KEY}$")]
    amount: Amount


class Template(Closed):
    protected: Lines
    essentials: Lines
    allowances: Lines


class Open(Template):
    kind: Literal["open_period"]
    payday: Day
    next_payday: Day
    net_pay: Positive
    adjustments: Money
    opening_reserves: Annotated[list[OpeningReserve], Field(max_length=64)]

    @field_validator("opening_reserves")
    @classmethod
    def check_opening(cls, lines, info):
        protected = {line.key for line in info.data.get("protected", [])}
        keys = {line.key for line in lines}
        if (len(keys) != len(lines) or keys & protected
                or any(k[6:] not in protected for k in keys if k.startswith("carry:"))):
            raise ValueError("invalid_opening_reserves")
        return lines


class Obligation(Line):
    kind: Literal["set_obligation"]


class Estimate(Line):
    kind: Literal["set_estimate"]


class Transfer(Closed):
    kind: Literal["transfer"]
    source: Key
    target: Key
    amount: Positive


class Pending(Closed):
    kind: Literal["add_pending"]
    amount: Positive
    label: Label


class Match(Closed):
    kind: Literal["match_pending"]
    pending_id: Id
    candidate: Hash


class Defer(Closed):
    kind: Literal["defer"]
    label: Label
    category: Key
    priority: Literal["need now", "need soon", "want"]
    amount: Positive


class Resolve(Closed):
    kind: Literal["resolve_deferred"]
    item_id: Id


class Close(Closed):
    kind: Literal["close"]
    goals: Lines


Change = Annotated[Open | Obligation | Estimate | Transfer | Pending | Match | Defer | Resolve | Close,
                   Field(discriminator="kind")]


class Prepare(Closed):
    revision: Positive
    currency: Literal["USD"]
    change: Change


class Reference(Closed):
    proposal_id: Id
    revision: Positive


class Approval(Reference):
    review_sha256: Hash


class Result(Closed):
    version: Literal[1]
    currency: Literal["USD"]
    revision: Positive


class Review(Result):
    proposal_id: Id
    change: Change
    as_of: Day
    expires_at: str
    before: Money | None
    after: Money | None
    summary: Annotated[str, Field(min_length=1, max_length=200, pattern=r"^[^\x00-\x1f\x7f]+$")]
    review_sha256: Hash

    def matches_digest(self):
        return self.review_sha256 == digest(self.model_dump(exclude={"review_sha256"}))


class Receipt(Result):
    receipt_id: Id
    kind: Kind
    status: Literal["applied"]
    remainder: Money | None


class Cancelled(Result):
    proposal_id: Id
    status: Literal["cancelled"]


class Query(Closed):
    before_payday: Day | None = None


class Period(Closed):
    payday: Day


class Candidate(Closed):
    candidate: Hash
    posted: Day
    amount: Positive


class Purchase(Closed):
    pending_id: Id
    purchased: Day
    label: Label
    amount: Positive
    candidates: list[Candidate]


class Deferred(Defer):
    item_id: Id
    added: Day


class Fund(Closed):
    key: Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[^\x00-\x1f\x7f]+$")]
    amount: Amount


class Paycheck(Period):
    net_pay: Positive


class History(Period):
    next_payday: Day
    remainder: Money
    allocated: Amount
    adjustments: Amount


class Statement(Result, History):
    net_pay: Positive
    pay_adjustments: Money
    protected: Amount
    uncovered_posted: Amount
    remaining_essentials: Amount
    goals: list[Fund]
    carried: list[Fund]
    revised_remainder: Money | None


class Recent(Reference):
    kind: Kind
    applied: bool


class Plan(Result):
    as_of: Day
    payday: Day | None
    next_payday: Day | None
    stale: bool
    template: Template
    payroll: list[Paycheck]
    obligations: list[Fund]
    reserves: list[Fund]
    estimates: list[Fund]
    pending: list[Purchase]
    deferred: list[Deferred]
    goals: list[Fund]
    history: list[History]
    more_history: bool
    recent: list[Recent]


# One allowlist powers both filtered discovery and dispatch.
TOOLS = {
    PLAN: (Query, Plan, Action.VIEW, "List the current plan, payroll, holds, pending matches, deferrals, goals and recent periods. Use before_payday for older history."),
    STATEMENT: (Period, Statement, Action.VIEW, "Read a closed paycheck statement and any later adjustment."),
    PREPARE: (Prepare, Review, Action.CREATE, "Prepare a local ledger change at the current revision. Show the entire review. No money moves."),
    REVIEW: (Reference, Review, Action.VIEW, "Reopen your unexpired proposal for fresh review in this session."),
    CANCEL: (Reference, Cancelled, Action.DELETE, "Discard your unconfirmed proposal."),
    CONFIRM: (Reference, Receipt, Action.UPDATE, "Apply a reviewed local change once after independent human approval. Never initiates payments."),
    RECEIPT: (Reference, Receipt, Action.VIEW, "Retrieve your original receipt using the proposal ID and its original revision."),
}

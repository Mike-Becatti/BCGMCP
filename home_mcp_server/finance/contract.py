"""Closed v1 read contracts. Money is always integer USD milliunits."""
DASHBOARD = "finance_dashboard"
PREVIEW = "finance_preview_purchase"
EXPLAIN = "finance_explain"

REVIEW_REASONS = ("missing_payroll", "period_expired", "stale_input", "incomplete_input",
                  "ambiguous_match", "unresolved_expense")


def closed(**fields):
    return {"type": "object", "properties": fields, "required": list(fields),
            "additionalProperties": False}


INTEGER = {"type": "integer"}
NULLABLE = {"type": ["integer", "null"]}
REVISION = {"type": "integer", "minimum": 1}
AMOUNT = {"type": "integer", "minimum": 1, "maximum": 2**53 - 1}
CURRENCY = {"type": "string", "const": "USD"}
BASE = dict(version={"const": 1}, revision=REVISION, currency=CURRENCY)
SUMMARY = dict(**BASE, status={"enum": ["available", "shortfall", "review"]},
               reasons={"type": "array", "items": {"enum": list(REVIEW_REASONS)}, "uniqueItems": True})
QUOTE = dict(**SUMMARY, before=NULLABLE, after=NULLABLE)
PURCHASE = dict(revision=REVISION, currency=CURRENCY, amount=AMOUNT)
DATE = {"type": "string", "format": "date"}
INPUTS = {
    DASHBOARD: closed(),
    PREVIEW: closed(**PURCHASE),
    EXPLAIN: closed(revision=REVISION),
}
OUTPUTS = {
    DASHBOARD: closed(**SUMMARY, as_of=DATE, next_payday=DATE, days_remaining=INTEGER,
                      remainder=NULLABLE, breakdown=closed(
                          net_pay=NULLABLE, adjustments=INTEGER, protected=INTEGER,
                          uncovered_posted=INTEGER, uncovered_pending=INTEGER, remaining_essentials=INTEGER)),
    PREVIEW: closed(**QUOTE),
    EXPLAIN: closed(**SUMMARY, as_of=DATE, payday=DATE,
                    last_success={"type": ["string", "null"], "format": "date-time"},
                    posted_total=INTEGER, reserve_used=INTEGER, protected_used=INTEGER,
                    repayment_total=INTEGER, contribution_total=INTEGER,
                    pending_count=INTEGER, pending_total=INTEGER),
}
DESCRIPTIONS = {
    DASHBOARD: "Show this paycheck, deductions and signed remainder in USD milliunits. Withhold spending guidance during review.",
    EXPLAIN: "Explain spending, coverage, pending purchases and last import in USD milliunits. Unlinked repayments and household contributions are informational and do not increase the remainder.",
    PREVIEW: "Preview an extra purchase in USD milliunits (1000 per dollar) at this dashboard revision. Nothing is recorded.",
}

# Delivery sequence

Use small reviewable changes. This directory contains planning material only. No live financial data is needed to develop the first usable prototype.

## 1. Pure paycheck calculation

Create home_mcp_server/integrations/finance/ with a small typed domain model and pure calculation and preview functions. Add tests/integrations/finance/test_calculation.py and package markers as appropriate. Use the Python 3.10+ standard library and unittest. Follow [calculation rules](calculation-rules.md) and implement A1–A11 in [acceptance tests](acceptance-tests.md). Inputs are already normalized and explicitly attributed. Keep I/O, credentials, clocks, network, database, UI and tool registration out of this change.

Run from the repo root:

    python -B -W error -m unittest tests.integrations.finance.test_calculation -v
    git diff --check
    git status --short

Report every test run and the 600 → 250 → 150 preview case. Include new files in the review. Keep this milestone offline and local, with no changes to either MCP profile.

## 2. MCP feasibility and contracts

See the [v1 contract and test evidence](mcp-contract.md) for the synthetic check
and the remaining live account and deployment checks.

Define JSON input/output examples and stable reason codes for dashboard, purchase preview and a local pending purchase with review and confirmation. Map existing canonical security services and model verified per-user access. Run the synthetic capability check in [MCP parity](mcp-parity.md) before relying on an external client. Record verified, deferred and unavailable capabilities separately.

## 3. Local ledger

The [local ledger guide](local-ledger.md) covers the fixture format, recovery
checks, supported workflows and outstanding integration decisions.

Implement migrations, fixture importer, period snapshots and reconciliation using [the proposed model](architecture.md). Test repeat import, recovery, concurrency, pending matches and closeout. Keep fixtures synthetic. Demonstrate deterministic replay without the PWA.

## 4. Private YNAB reads

The [fixture import guide](../ynab/finance-reads.md) covers scope, incremental
reads, ledger publication and the remaining live integration decisions.

Extend the isolated owner-side client behind mocked transports. Verify scoping, signed milliunits, updates, deletion and redacted failures. Run existing YNAB contract and family isolation tests with synthetic configuration. Do not enable live reads as part of this change.

## 5. Shared service and first dashboard

See the [dashboard guide](dashboard.md) for the read-only service, parity tests,
phone checks and remaining household review.

Expose authorized dashboard, explanation and preview through MCP first. Add the corresponding optional FastAPI and React workspace with the same versioned responses. Include a stale state and pending review. Test phone layouts, authorization and logout. Have both adults check that the repair example and spending breakdown are understandable.

## 6. Complete local workflows

See the [local workflow guide](workflows.md) for the operations, review
boundaries and cross-client checks.

Deliver paired MCP and PWA support for payday, obligations, pending purchases, transfers, deferrals, goals, history and close. Add parity cases in the same changes. Confirmations modify local state only. Verify denial, replay, concurrency and cross-client continuity.

## 7. Pilot and retirement decision

See the [pilot and recovery guide](pilot.md) for rehearsal evidence, live
acceptance requirements and the current decision to retain the PWA.

Prepare opt-in deployment, least-privilege configuration, rollback, backup and restore drills. Confirm private household inputs before live acceptance. Compare against YNAB over two proposed pay periods. Resolve discrepancies. Demonstrate the full ChatGPT-only retirement test before deciding whether to disable the PWA. Keep unresolved capabilities visible.

## 8. Live pilot enablement

The [owner sync guide](../ynab/finance-sync.md) covers private setup, a GET-only
YNAB transport, scheduled updates, failure handling and binding the imported
ledger to the pilot. Verify the first paycheck through the existing signed
approval workflow. Test edit, deletion, unchanged data, downtime, cooldown,
restart and dashboard suppression with synthetic inputs.

Live acceptance still requires approval of the plan, storage, mappings and
household rules. Verify actual deployment, grants, recovery and two consecutive
periods using the Milestone 7 checklist. Keep the PWA available.

## 9. Household configuration and pilot readiness

See [household rules and two-period rehearsal](household-pilot.md). Verify
exact deposits, scoped category and account mappings, partial reserve and
estimate use, business expenses and repayment links, and paired card and loan
payments. Replay two adjacent periods and compare the debit IDs, amounts and
signed totals with source records. Keep personal mappings and results private.
Unconfirmed decisions or discrepancies keep the pilot in review.

## 10. Flexible reimbursements and household contributions

Use [private settlement decisions](household-pilot.md#repayments-without-receipts-and-household-contributions)
to record reviewed repayments without receipts, confirm contributions and
count grocery payments once. Keep both types of receipts separate from payroll
and expense recovery. Suggest possible contributions for owner review only.
Check split lines, conflicting classifications, corrected imports, pending
matches, period boundaries and equal aggregate results in MCP and the PWA.

## 11. Owner-only read-only pilot

Use the [manual owner pilot](owner-pilot.md) to validate the active paycheck
against a single live import. Exercise the private dashboard, explanation
and preview without publishing to either existing catalog. Keep unconfirmed
opening balances and earlier deficits in review. Verify failed reads, stale
results, revocation and the first-period carry format. Follow the separate
[deployment and recovery checklist](pilot.md) before sharing or enabling writes.

## Optional prompt for a future implementation session

> Read docs/finance/README.md and implementation-plan.md. Inspect the current diff, completed tests and prior milestone evidence. Implement the next incomplete milestone within the existing architecture. Preserve family YNAB isolation and MCP parity. Use synthetic fixtures. Report changed files, commands, results, open decisions and anything requiring a live environment. Avoid unrelated edits or deployment.

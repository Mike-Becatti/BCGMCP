# ChatGPT and PWA parity contract

**Retirement test:** Stop the PWA, including its FastAPI process. Both approved adults must independently use ChatGPT through remote MCP to complete every household workflow below. Background import, identity, authorization, state and recovery must continue. Equivalent outcomes include the same figures, review details, error handling and audit effects. A link back to the PWA fails this test.

## Candidate operations

| Workflow | MCP actions under finance_ prefix | Required result |
| --- | --- | --- |
| Today and history | dashboard, explain, list_periods, statement | Status, revision, as-of time, paycheck, remaining needs, signed amount and reasons |
| Planning | get_template, preview_payday, list_obligations | Review proposed allocations, dates, funding gaps and opening balances |
| Purchases | preview_purchase, list_pending, suggest_matches | Before and after amounts, uncertainty, matching evidence |
| Review | list_entries, list_exceptions, sync_status | Scoped pagination, splits, stale status and correction options |
| Goals and deferrals | list_goals, list_reserves, list_deferred | Balances, activity, priority, next review |
| Changes | prepare_change, confirm_change, cancel_change, get_receipt | Typed operations with identical review and confirmation through each client |
| Close | preview_close, statement | Reconciliation blockers, surplus split and durable receipt |

Define a closed schema per change kind. Include opening a period, editing templates, obligations, category mappings, estimates and allocations, moving funds between buckets, pending entry and matching, local correction, deferral management, goal and reserve adjustments, refresh requests and closing with a sweep. No arbitrary tool dispatch, SQL or provider URL. Every future PWA feature requires a corresponding MCP workflow and shared contract test.

## Authority

- Bind each adult separately to a verified canonical subject and household. Use explicit grants for read, plan, confirm and administration. Deny everyone else by default. Restrict business details separately. Names, prompt text, caller-supplied IDs and shared household credentials cannot establish authority.
- Authenticate before reads. Authorize the actual resources before projection and again at confirmation. Return the minimum necessary fields. Treat imported labels as untrusted text. Avoid raw financial payloads in conversation history and diagnostics.
- Bind a short-lived proposal to actor, household, operation, review contents and revision. Show the human the before/after and require explicit approval. Check for changes and expiry, reject stale proposals and replay safely using durable receipts. A preview never mutates the ledger.
- Keep the family profile ban on ynab_* intact. No direct provider credentials, write capabilities or unrestricted MCP exposure. Separate household budgeting from operator secret provisioning.

## Early feasibility check

Before investing in UI, check current official ChatGPT connector and remote MCP documentation and the actual account capabilities for both users. Validate supported transport, reachable authenticated endpoint, per-user identity, discovery, read and confirmed change with synthetic data. Do not assume local stdio or the Tailscale PWA URL works remotely. A ChatGPT integration may require separate deployment and authorization. Document blocked capabilities explicitly and retain the PWA until verified.

Run identical scenarios via both adapters against equivalent snapshots. Compare normalized outputs, authorization decisions, revisions and ledger events. Test an MCP proposal confirmed from the PWA by the same subject, replay after reconnect, denial across subjects and revocation during review. Test the ChatGPT-only path separately before declaring parity.

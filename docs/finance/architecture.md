# Repository integration and persistence

## Existing boundaries

Read [owner setup](../ynab/read-only-setup.md), [response handling](../ynab/response-contract.md), [task adapter](../tasks/domain-api.md), [family PWA](../../apps/family-pwa/README.md) and [root profiles](../../README.md). Inspect the current source before changing interfaces.

The owner client in home_mcp_server/integrations/ynab/client.py has plan, category and month reads. The family profile excludes YNAB. Preserve tests/integrations/ynab/test_family_imports.py and the family denial layers. The existing local stdio transport does not establish remote ChatGPT connectivity.

## Proposed boundaries

1. A private importer uses the locked plan and owner credentials. Add narrow read methods for account, transaction and scheduled data as needed. Keep the owner tool list unchanged unless deliberately reviewed. Validate returned scope and schema. Restrict provider access to the importer. No credentials or raw responses in family runtime, browser, model context, logs or repository.
2. A provider-independent Python domain package under home_mcp_server/integrations/finance owns arithmetic. A finance application service owns workflows and persistence. A separate authorized broker uses canonical identity and resource checks. Examine home_mcp_server/task_broker.py and source_read_broker.py for patterns. No imports of the owner client from the family process.
3. Expose bounded finance projections and commands through MCP. Existing FastAPI and React clients may invoke the same operations. Keep ledger, permissions, jobs and confirmations independent of apps/family-pwa. Use a narrow authenticated process boundary for imports and reads. Do not share the raw owner database with the PWA.
4. Reuse the workspace navigation in apps/family-pwa/frontend/src/App.tsx for an optional FinanceWorkspace. Clear financial state on session change. Mark financial responses no-store. Keep totals and eligibility checks server-side.

## Proposed SQLite model

Use a private finance.sqlite3 with a single owning service, versioned migrations, foreign keys, scoped uniqueness and atomic writes. Prefix keys with household scope. Store UTC instants alongside local period dates.

| Entities | Keys and invariants |
| --- | --- |
| source_state, imported_entries | Source and plan scope, checkpoint, success time, source ID, parent ID, deletion flag, signed amount. Upsert entries and checkpoint together |
| category_rules, obligations, templates | Stable source category ID, treatment, due rules, version and effective dates. Preserve historical versions |
| periods, allocations, funding_shares | Nonoverlapping ranges, unique payroll source, revision, snapshot of rules, protected amounts and explicit funding attribution |
| reserves, goals, ledger_entries | Opening evidence, contributions, uses, reversals and approved sweeps. Derive balances from movements |
| pending_entries, matches, deferred_items | Local IDs, source references, lifecycle, priority and review date. Enforce one active match per purchase |
| proposals, receipts, audit_events | Actor, operation, revision, expiry, idempotency key, result and minimal audit metadata |

Synchronize independently of either UI. Support first import, incremental updates, reconciliation and full recovery after lost checkpoints. Retain last successful data on errors, surface stale status and redact upstream failures. Avoid using mutable category balances as historical opening evidence without review. Review backup.py and restore.py under apps/family-pwa/backend/family_pwa and design independent recovery for the finance store before live rollout.

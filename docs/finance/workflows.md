# Reviewed local workflows · Milestone 6

This prototype extends the [read-only dashboard](dashboard.md) with a separately
enabled plan and history view. All tests use temporary synthetic household
ledgers. The existing family and owner tool catalogs remain unchanged.
Nothing initiates a payment, bank transfer, order or YNAB write.

## Paired operations

The [closed models](../../home_mcp_server/finance/workflow_contract.py) define
both MCP schemas and the optional FastAPI request and response models. All
family routes below use POST under `/api/finance/`, with session authentication,
`X-Home-PWA-CSRF: 1` and no-store responses. Use integer USD milliunits.
Only the authenticated service chooses the household, actor and local day.

| MCP tool | Route | Grant | Use |
| --- | --- | --- | --- |
| `finance_plan` | `plan` | view | Send `{}` for the active plan, available payroll, pending purchases and candidate matches, unpaid commitments, estimates, allowances, reserves, goals, deferrals and recent personal reviews or receipts. Use `before_payday` to page through 12 statements at a time. |
| `finance_statement` | `statement` | view | Send the closed period's `payday` to see the original breakdown, goal allocation, carry and any subsequent adjustment. |
| `finance_prepare_change` | `prepare` | create | Send revision, currency and one typed change. Show the full review and expiry. |
| `finance_get_proposal` | `review` | view | Reopen the original proposal by ID and original revision, including after reconnect. |
| `finance_cancel_change` | `cancel` | delete | Discard an unconfirmed proposal. |
| `finance_confirm_change` | `confirm` | update | Apply once after separate human approval. A retry by the authorized subject returns the original receipt. |
| `finance_get_receipt` | `receipt` | view | Check the result using the original proposal ID and revision, especially after an interrupted confirmation. |

For example, after a deposit import and opening the period, prepare a purchase with

```json
{"revision":2,"currency":"USD","change":{"kind":"add_pending","label":"Towels","amount":80000}}
```

The review shows $250 before and $170 after. The dashboard still shows $250
until confirmation. The durable operations wrap the change in a typed object
and include a review digest. The flat Milestone 2 examples remain isolated
feasibility fixtures.

## Workflow choices

- Open a period against one confirmed payroll deposit on the selected day.
  Edit the previous allocations as a template. Opening reserves are accepted
  only for the first period. Previously protected balances carry independently.
  A previously funded obligation named `rent` can have an opening line keyed
  `carry:rent` alongside a protected `rent` line. Only opening lines accept
  this prefix. The suffix must identify an existing protected line. Duplicate
  or conflicting opening keys fail validation.
- Set a total obligation, change an essential's remaining estimate or move
  an optional allowance between existing buckets. An allowance transfer leaves
  the spendable balance unchanged.
- Add a local pending purchase. Match an imported expense explicitly using the
  revision-bound candidate reference, date and amount. An equal amount never
  automatically settles a purchase. Leave uncertain matches unresolved.
- Defer a purchase with an estimate, category and priority. It stays on the
  list through payday until explicitly removed. Neither action spends money.
- Close on or after the next payday. Reconcile pending items first. Split
  up to the confirmed surplus among named goals. A statement preserves the
  original balance, allocation and carry. Late adjustments remain separate and
  require resolution before advancing. There is no automatic correction policy.

## Trust and persistence

The broker defaults to reads only. The isolated fixture enables
`workflows=True` and supplies an `ApprovalAuthority` to the broker and trusted
family app (`finance_approver`). The optional workflow models require Pydantic 2
in the SDK and family environments. Grant each tool individually per adult on
the exact ledger resource. Dashboard and plan are prerequisites. Preparing,
cancelling and confirming require review and preparation grants.

A five-minute proposal is bound to the household, principal, membership,
session version, policy version, revision, local day and exact review contents.
The PWA sends the displayed review digest to its dedicated confirmation route
only on explicit confirmation. Its trusted backend signs that digest for the
active session and client. The private peer carries the proof outside tool
arguments in `X-Finance-Approval`. Only a trusted approval surface may hold the
separate signing key. The test key and mock identity map must never be deployed.
An MCP call alone cannot authorize a change. A future external client needs
its own independently verified human approval channel and trusted ingress.

The ledger runs the proposed change under a SQLite savepoint and rolls back
all effects before storing the review. Confirmation rechecks grants and facts
inside a serialized transaction, validates the resulting plan, then commits
the change, revision, audit event and receipt together. Reusing another
session's proof or another person's proposal fails. Restoring a recovery copy
invalidates outstanding proposals.

Migration `003_deferred.sql` adds the household deferred list after
`001_ledger.sql` and `002_reviews.sql`. Existing reviews and receipts retain
their schema. Tests exercise fresh creation and upgrades from both earlier
schema versions. No live database has been migrated.

## Verification

In the [isolated SDK environment](mcp-contract.md#reproduce-the-synthetic-check),
run from the repository root

```powershell
& $py -B -W error -m unittest tests.integrations.finance.workflow_probe tests.integrations.finance.mcp_probe tests.integrations.finance.test_broker tests.integrations.finance.test_ledger -v
```

Run the [backend, frontend and phone checks](dashboard.md#reproduce-offline).
The backend exercises changes in both directions between clients and compares
the results through the next payday. The SDK probe verifies an unapproved
confirmation fails, then tests the separate trusted proof. The phone test
opens a prepared review at three widths and confirms through the isolated test
API. No real person's browser form or household data is used.

Both adults still need to review usability. Live ChatGPT access, external
approval, operational limits, private settings, deployment and the pilot
remain unverified.

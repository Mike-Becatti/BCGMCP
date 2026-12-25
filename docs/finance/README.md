# Household finance

**Milestone 1 is implemented offline.** The [calculator](../../home_mcp_server/integrations/finance/calculation.py)
and [synthetic tests](../../tests/integrations/finance/test_calculation.py) cover
the paycheck calculation and purchase previews.

**Milestone 2 has a synthetic MCP probe.** See the [contract and capability report](mcp-contract.md)
and [example requests and results](examples-v1.json). The probe uses test identities
and in-memory state. Both adults' live ChatGPT access remains unverified.

**Milestone 3 adds a [local SQLite ledger](local-ledger.md).** It accepts synthetic
fixtures, persists reviewed purchases and period statements, and supports recovery
without either client.

**Milestone 4 exercises [private YNAB reads](../ynab/finance-reads.md) with fixtures.**
The owner-side importer handles account, transaction and scheduled transaction
updates. This fixture path adds no MCP tools.

**Milestone 5 adds a [read-only dashboard](dashboard.md).** A dedicated MCP
broker serves the same versioned figures to authorized callers and an optional
family workspace. Both remain off by default. Human review is pending.

**Milestone 6 adds [reviewed local workflows](workflows.md).** The optional
plan and history view shares MCP operations for payday, obligations, spending,
deferrals, goals and close. No production grants or live workflows are enabled.

**Milestone 7 is in rehearsal.** The [pilot and recovery guide](pilot.md)
records the opt-in service, synthetic two-period comparison, restore and
rollback checks. Keep the PWA. Household review, the live YNAB comparison
and both adults' independent ChatGPT workflows remain open.

**Milestone 8 adds [live pilot preparation and automatic YNAB sync](../ynab/finance-sync.md).**
The optional owner worker can list private setup choices, read one locked USD
plan and refresh a dedicated ledger. The private service can open the verified
ledger without an owner credential. Live imports, sharing and deployment remain off.

**Milestone 9 adds [household rules and two-period rehearsal](household-pilot.md).**
The owner can pin a deposit, check paired card and loan transfers, allocate
repayments to purchases and review exceptions. The replay uses the same
expense allocation as the ledger. Rehearsal files cannot start synchronization.

**Milestone 10 adds [flexible reimbursements and household contributions](household-pilot.md#repayments-without-receipts-and-household-contributions).**
The owner can classify a repayment without a receipt, review possible contributions
and apply a grocery payment to the grocery estimate. The MCP explanation and
PWA show separate totals for unlinked repayments and confirmed contributions.
Neither increases the paycheck remainder.

**Milestone 11 adds a [manual owner-only pilot](owner-pilot.md).**
One explicit refresh reads YNAB and produces a private snapshot. The offline
report and optional local MCP reader cannot start a refresh. Family access,
automatic synchronization and ledger changes remain separate.

Run the 11 acceptance scenarios and additional checks from the repository root.

```sh
python -B -W error -m unittest tests.integrations.finance.test_calculation -v
python -B -W error -m unittest tests.integrations.finance.test_ledger -v
```

## Using the calculator

Pass `calculate` a `PayPeriod` with local New York dates and integer milliunits.
The caller supplies current facts in one currency, flags missing or stale data,
and replaces a matched pending expense with its posted version. Each expense
names the funds it draws on in `coverage`. The uncovered portion counts as
spending. Use `forecast_use` to reduce the remaining essential estimate by the
part of that spending already anticipated.

`preview_purchase` returns a hypothetical result without changing the period.
`transfer_allowance` and `revise_estimate` return new periods. A `review` result
has reasons and no remainder. A zero remainder is valid.

## The outcome

On a phone, either authorized adult should be able to answer “How much can we safely spend until payday, and why?” A car repair may change the answer immediately. A proposed towel purchase can wait in a list for the next payday. Each calculation must be reproducible from stored facts.

The same household must eventually operate entirely through ChatGPT connected to MCP, with the family PWA turned off. Build the server contract first. Treat any feature that requires opening the PWA as incomplete until its MCP path works. Parity covers actions, results, authorization and recovery. The two clients may present those results differently.

## Reading order

1. [Household workflow and decisions](requirements.md)
2. [Calculation rules](calculation-rules.md)
3. [Acceptance scenarios](acceptance-tests.md)
4. [Repository integration and data model](architecture.md)
5. [Authorization and client parity](mcp-parity.md)
6. [Implementation milestones and continuation prompt](implementation-plan.md)

## How this fits the repository

The baseline is `Mike-Becatti/BCGMCP` on `main` at `fb0ac877799e2ea54076381cc6c7db75c0c98990`.

| Area | Current behavior | Work proposed here |
| --- | --- | --- |
| YNAB | The [owner client](../../home_mcp_server/integrations/ynab/client.py) reads one plan, its categories and a month. Its route allowlist rejects other requests. | A private importer would need scoped reads for accounts, transactions and scheduled items, plus tests for each new route. |
| Family access | The [security model](../security/security-model.md) excludes YNAB from family startup, registration and dispatch. Calendar sharing grants no budget access. | Shared figures require separate approval and verified grants for each adult. Owner credentials and raw responses stay outside the family process. |
| MCP and PWA | The [local server](../../README.md) uses stdio. The [source read contract](../source-reads/contract.md) excludes finance operations. | A separate finance service would expose authorized results. Remote access for both adults and operation with the PWA stopped remain unverified. |

All examples are synthetic. Keep personal records, balances, credentials, plan IDs and identity mappings out of source control.

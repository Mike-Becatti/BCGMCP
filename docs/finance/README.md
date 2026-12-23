# Household finance proposal

**Planning only.** The first proposed milestone is an offline paycheck calculation
using synthetic inputs. The [acceptance scenarios](acceptance-tests.md) describe
expected results. No household finance calculator, ledger or shared finance tools
exist at the [reviewed revision](https://github.com/Mike-Becatti/BCGMCP/commit/fb0ac877799e2ea54076381cc6c7db75c0c98990).

## The outcome

On a phone, either authorized adult should be able to answer “How much can we safely spend until payday, and why?” A car repair may change the answer immediately. A proposed towel purchase can wait in a list for the next payday. Each calculation must be reproducible from stored facts.

The same household must eventually operate entirely through ChatGPT connected to MCP, with the family PWA turned off. Build the server contract first. Treat any feature that requires opening the PWA as incomplete until its MCP path works. Parity covers actions, results, authorization and recovery. The two clients may present those results differently.

## Reading order

1. [Household workflow and decisions](requirements.md)
2. [Calculation rules](calculation-rules.md)
3. [Executable scenarios to implement](acceptance-tests.md)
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

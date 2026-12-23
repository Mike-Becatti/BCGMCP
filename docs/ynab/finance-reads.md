# Private YNAB reads with synthetic fixtures

This guide covers Milestone 4. For the separate opt-in live transport and
automatic worker, see [Milestone 8](finance-sync.md).

Milestone 4 connects a [fixture reader](../../home_mcp_server/integrations/ynab/finance_reads.py)
to the [local ledger](../finance/local-ledger.md) through an
[owner-side importer](../../home_mcp_server/integrations/ynab/finance_import.py).
No MCP tool, startup hook, scheduler, provider write or live connection is added.
The existing owner process still exposes three YNAB reads. The family process
continues to exclude YNAB.

## Reproduce the checks

Run from the repository root with Python 3.10 or later.

```sh
python -B -W error -m unittest discover -s tests/integrations/ynab -v
python -B -W error -m unittest tests.integrations.finance.test_ledger -v
```

The [finance tests](../../tests/integrations/ynab/test_finance_reads.py) supply
the synthetic scope file and a mock that accepts a GET request and timeout,
then returns a status and bytes. Tripwires fail the test on credential loading,
DNS or a network connection. The separate existing redirect test uses a
temporary loopback server.

## Contract and scope

The [YNAB API guide](https://api.ynab.com/#deltas) describes signed integer
milliunits and incremental reads. The [published schema](https://github.com/ynab/ynab-sdk-python/blob/main/open_api_spec.yaml)
defines the three plan collections. Transaction history defaults to one year
and excludes pending transactions. Pass the earliest required date explicitly.
Choose it before importing and keep it fixed.

| Collection under the locked plan | Private projection | Ledger effect |
| --- | --- | --- |
| `accounts` | ID, signed balance, budget and closure flags | Check the account selection. Balances never become payroll or opening reserves. |
| `transactions` | ID, account, date, signed amount, category, approval, clearing, split and transfer references | Replace the normalized transaction image atomically. |
| `scheduled_transactions` | ID, account, first and next dates, frequency, amount, category, transfer and split references | Planning evidence only. An empty response says nothing about manual bills. |

The reader requires an explicit owner profile, the concrete locked plan,
synthetic loopback settings and a supplied mock. It checks the plan before
and after transport. A collection response need not echo a plan ID. The
request path establishes the binding and conflicting scope fields are rejected.
Only the projected fields are retained. Payees, memos, account names and raw
responses stay out of the ledger. Schema and transport failures use fixed messages.

Each collection keeps its own `server_knowledge` in memory. A refresh sends
`last_knowledge_of_server` for that same collection and window, applies changed
rows and removes tombstones. A returned parent supplies its complete current
split. Children must reference the parent and active amounts must balance.
The importer stages all three responses before publishing. It sends a
complete transaction batch with the transaction checkpoint to SQLite. Replays
are idempotent. Restarting rebuilds the three collections from full responses.
After a failed provider refresh the last successful ledger facts remain, the
headline is suppressed and the next attempt uses a full refresh.

## Classification and limits

The fixture binds household, concrete plan, USD, start date, selected accounts,
discretionary expense category IDs and approved payroll IDs. Changing that
selection requires a separate fixture ledger. Select only household accounts.
Known out-of-scope accounts are excluded. A missing selected account blocks
publication. Transfers within the selection do not consume the paycheck.

Only approved payroll IDs can supply pay. Only approved debits in explicitly
selected discretionary categories count as uncovered expenses. Unknown credits,
unapproved items, mixed splits and transfers outside the selection require review.
Use the ledger's pending workflow for a purchase that has yet to post.

Before any live use, validate the real plan currency, history coverage, account
and category choices, attribution of protected bills and forecasts, refund
links, business impacts, response sizes and durable sync policy. The synthetic
tests establish no live account access or production readiness.

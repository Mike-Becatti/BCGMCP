# Household rules and two-period rehearsal

The [owner replay command](../../home_mcp_server/integrations/ynab/finance_replay.py)
uses a private draft and the locked USD plan. It reads settings, accounts and
transactions. It does not start the scheduler, open a ledger, authorize a
paycheck, close a period, grant access or write to YNAB. All sample data below
is synthetic.

## Prepare the private draft

Use the [owner setup and selection steps](../ynab/finance-sync.md) to verify
the plan and identify accounts and categories. Keep all private files outside
the repository in local directories protected by host ACLs. Only the owner
worker needs the PAT. The report contains transaction IDs and financial facts.

The rehearsal file uses a private UUID for isolation. Use the canonical
household UUID only in an independently reviewed service binding. Dates are
New York calendar days. Amounts are integer USD milliunits. One dollar is 1000.

```json
{
  "mode": "rehearsal",
  "household": "cb77f8e1-0786-4b2c-92d1-cdf5f62ec400",
  "plan": "plan-1",
  "since": "2026-05-01",
  "accounts": ["checking", "card"],
  "expense_categories": ["optional"],
  "payroll": [],
  "payroll_payees": [],
  "coverage": {"rent": "housing"},
  "forecasts": {"food": "groceries"},
  "interval_minutes": 15,
  "policy": {
    "deposits": {
      "pay1": {"account":"checking","date":"2026-05-01","amount":3000000,"confirmed":false},
      "pay2": {"account":"checking","date":"2026-05-15","amount":3000000,"confirmed":false},
      "pay3": {"account":"checking","date":"2026-05-29","amount":3000000,"confirmed":false}
    },
    "loans": {"mortgage-account": "rent"},
    "business": ["work"],
    "reimbursements": ["project"],
    "review": ["mixed-use"],
    "matches": {},
    "other_credits": []
  },
  "template": {
    "protected": {"housing": 1000000},
    "opening_reserves": {},
    "essentials": {"groceries": 400000}
  }
}
```

## Decision rules

- **Payroll.** Leave both legacy payroll lists empty. Use the exact transaction
  ID as each deposit key. Confirm only after checking the account, date, net
  amount and source. A positive, approved, cleared or reconciled unsplit deposit
  must still match every field. Transfers cannot supply payroll. A candidate
  can define a rehearsal boundary while leaving the headline unavailable.
- **Accounts.** Select the household side of spending, including active household
  cards and accounts used for internal transfers. Payments must have matching
  reciprocal IDs, accounts, dates and opposite amounts, with both legs approved.
  Exclude internal movements from spending. For tracked loans, map each
  off-budget debt account ID to its expected expense category. Only the
  household debit counts. Missing or inconsistent pairs require review.
- **Funding.** Give a category one treatment. A mapped debit uses the named
  carried reserve first, then the current hold. Any excess remains spending.
  Forecast use stops at the remaining estimate. Claims are applied in posting
  date and ID order. Provide all mapped funds in the template, using zero for
  unfunded items. The rehearsal projects unused protected funds into the next
  period, with no automatic sweep. It never assumes opening balances from
  account balances.
- **Business and reimbursement activity.** These category lists identify charges
  crossing household accounts. Debits stay in household spending until recovered.
  Compare credits with original purchases. Neither a shared payee nor category
  totals alone establish a match. Use `review` for uncertain expenses whose
  household treatment needs confirmation. Such expenses count in full and
  block a spendable figure. Use `other_credits` only for verified unrelated
  inflow IDs outside business and reimbursement categories.
- **Refunds and repayments.** The private `matches` object maps a credit ID to
  a set of purchase IDs and positive shares. For example,
  `{"refund1":{"purchase1":30000,"purchase2":10000}}` applies a $40 credit.
  Use the child ID for a split line. A credit must be allocated in full to
  eligible charges of the same category posted no later than the credit.
  Several credits may repay one charge up to its amount. Invalid links require
  review. A late credit belongs to the original purchase period. Existing
  closed statements remain immutable.

## Repayments without receipts and household contributions

Add the optional `settlements` object inside `policy`. Omitting it preserves
the existing policy binding. This synthetic example shows three independent
decisions. Use only lines present in the private source window.

```json
{
  "grocery_category": "food",
  "contribution_hint": {"account": "checking", "amount": 500000, "through_day": 5},
  "decisions": {
    "repayment1": {
      "kind": "repayment", "account": "checking", "date": "2026-05-06",
      "amount": 28000, "category": "project", "parent": null, "payee": null
    },
    "deposit-part1": {
      "kind": "contribution", "account": "checking", "date": "2026-05-03",
      "amount": 500000, "category": null, "parent": "deposit1", "payee": "payer1"
    },
    "purchase1": {
      "kind": "grocery_payment", "account": "checking", "date": "2026-05-08",
      "amount": -45000, "category": "mixed-use", "parent": null, "payee": "recipient1"
    }
  }
}
```

Start with empty `decisions` to preview hints. Use `null` for an unused
`contribution_hint` or `grocery_category`. The latter must identify a mapped
forecast category when a grocery payment is present.

- **Money received for earlier expenses.** Choose `repayment` when the purpose
  is known but the original purchase is unknown. A receipt is optional. The
  credit clears its own review flag and leaves all purchases and reserves
  unchanged. If a link becomes known, replace this decision with an allocation
  in `matches`. A single line cannot receive both treatments.
- **Money paid to someone who bought groceries.** Choose `grocery_payment`
  for the actual debit. It consumes the remaining grocery estimate once and
  counts any excess as spending. Match an existing pending purchase through
  the normal review workflow. Avoid entering a second purchase for the receipt.
  A separate bank debit always counts until reconciled.
- **Rent and groceries received.** The private `contribution_candidates` list
  checks the exact account and amount on days 1 through `through_day` inclusive.
  It covers the entire source window before the final payday, including earlier
  months and split children. A hint cannot confirm a contribution. Verify its
  purpose, use the candidate ID as the decision key and add
  `"kind": "contribution"` to the remaining fields. Unclassified credits in
  the two periods still block the remainder. Neither a name nor a recurring
  amount determines the purpose.

The decision key is the transaction ID or split child ID. Supply the parent
transaction's payee ID and the individual line's signed amount and category.
Use literal `null` only for absent values. Every refresh checks the source
evidence, approval and cleared or reconciled status. Transfers and mixed-sign
splits are ineligible. Missing or changed evidence stops the refresh and
requires review. Never approve a whole split by classifying one child.

The replay's `repayment_total` and `contribution_total` are subsets of
`other_inflows`. They appear in the period received. Neither increases the
remainder, confirms payroll or offsets an expense. The authorized
`finance_explain` tool and PWA show only these aggregates for settlements.
Candidate evidence and decision IDs stay in the owner files.

## Run and check

Use the owner environment and credential source from the sync guide. Set
`$draft` to the absolute private configuration path and `$output` to an empty,
protected owner directory outside the repository. From the repository root run

```powershell
$env:HOME_MCP_PROFILE = "owner"
$env:HOME_MCP_FINANCE_SYNC = "read-only"
$env:HOME_MCP_YNAB_SCOPE_FILE = $scope
python -B -m home_mcp_server.integrations.ynab.finance_replay --config $draft --directory $output
```

The last three distinct deposit dates define two adjacent periods. Each
includes its starting day and excludes the next payday. Supply all relevant
deposits and verify there are no gaps. A replay takes one historical image
through the day before the last boundary. It includes earlier evidence back
to `since` and excludes later corrections outside that window.

The command writes `finance-replay.private.json` once. Use a fresh directory
for another run. `review_required` means the calculation ran with outstanding
decisions. `replay_unavailable` means it could not complete. Check the following.

1. Compare the transaction checkpoint and period dates with the owner records.
   Inspect `debit_ids_match`, the gross debit totals, excluded card settlements
   and included loan payments. `signed_change` sums selected account activity.
   It includes nonpayroll credits and cannot be used as a spending limit.
2. Review the private exception rows. Pool entries include underlying charges
   for comparison. Only rows with `review` set require a classification or
   link decision. Inspect payroll candidates separately. Confirmed links
   reduce the original expense and restore assigned funds first.
3. Check the template against actual obligations, prior reserves and remaining
   needs. Resolve any prior deficit. Missing evidence suppresses the remainder.
   A clean replay still needs the [pilot acceptance checks](pilot.md), including
   independent human review, access verification and a recovery drill.

For a separately authorized worker, create a distinct `read-only` configuration
with the reviewed policy, canonical household and no rehearsal template. A
change to any bound rules, including deposit confirmations or credit links,
requires a fresh scope and reviewed cutover under the existing sync design.
Preserve the previous ledger and receipts. The workflow service still requires
its own grants and an independent approval proof to open a period.

## Synthetic checks

```powershell
python -B -W error -m unittest tests.integrations.ynab.test_household -v
& $py -B -W error -m unittest tests.integrations.finance.workflow_probe -v
```

The second command uses the [isolated SDK environment](mcp-contract.md).

# Local ledger for synthetic household data

The [ledger service](../../home_mcp_server/finance/ledger.py) runs independently
of MCP, FastAPI and the PWA. It uses the standard library and the Milestone 1
calculator. No server starts on import. No credentials or real figures are needed.

## Replay the examples

Run these commands in the repository root with Python 3.10 or later.

```sh
python -B -W error -m unittest tests.integrations.finance.test_ledger -v
python -B -W error -m unittest tests.integrations.finance.test_ledger.LedgerTests.test_contract_amounts_survive_restart_without_clients -v
```

The [tests](../../tests/integrations/finance/test_ledger.py) build fresh databases
in temporary directories. The second command focuses on the [v1 transcript](examples-v1.json).
The repair leaves $250. Previewing $100 leaves a hypothetical $150. A separate
$80 pending purchase starts from $250. Reopening the database and confirming
that proposal leaves $170. The ledger assigns its own proposal IDs and advances
its revision for the initial import and period opening.

## Import and reconciliation

- Open one private `finance.sqlite3` per household, fixture source, plan and
  currency. The service rejects a different binding on reopen. Migration 1
  stores canonical facts and allocations. Migration 2 adds reviews, receipts,
  statements, movements and correction history. Both run under a write lock.
- [Batch and Entry](../../home_mcp_server/finance/reconcile.py) take local dates
  and signed integer milliunits. Expenses and split parents are negative.
  A positive payroll entry becomes income only after explicit selection at
  period opening. Other unclassified entries require review. Transfers and
  card settlements are excluded. Supply actual purchases separately.
- Omit `previous` for an authoritative full snapshot. Absent IDs become
  tombstones. For a delta, pass the last checkpoint and a higher checkpoint.
  Entries, funding shares, audit record and checkpoint commit together.
  Retrying the same batch leaves the revision unchanged. An invalid batch
  rolls back. The synchronization caller must invoke `mark_stale` on a failed
  refresh and send a full batch before spending capacity can be shown again.
- A split must balance to its active children. Parent deletion suppresses the
  children. Refunds reference the original purchase. Partial credits restore
  prior reserves first, then current protection, then forecast consumption,
  then discretionary capacity. Within each group the fixture uses fund ID
  order. An unlinked credit requires review.
- Pass only facts already observed at the snapshot cutoff. The explicit
  `as_of` local date controls period validity and days remaining. An open
  snapshot reflects the latest imported facts. Closed statements retain their
  own original facts and results.

## Reviews and close

The caller supplies a trusted actor, an aware timestamp and the revision
seen during review. `prepare_pending` and `prepare_close` store the full review
for five minutes. Only call `confirm` after approval. SQLite serializes the
revision check, mutation, audit event and receipt. Retrying a confirmed review
for the same actor returns the stored receipt. Competing edits must refresh.

An equal amount on or after the purchase date triggers review. The caller
explicitly selects a posted entry with `match`. Each side can participate in one
match. The original period owns that expense even if posting crosses payday.
Unmatched purchases block close. A correction that invalidates a match needs
review.

Use the last local day of an expired period for its closing calculation.
The expired dashboard still suppresses the headline. A deficit blocks close.
Goal splits must sum to the approved sweep and fit within the surplus. The
unswept portion stays on the statement. The next period derives opening
reserves from the prior movements. New unspent protection uses the
`carry:` prefix so a fresh allocation can reuse its key. An opening reserve
with that prefixed key shares the same purpose. Neither reserve carryover nor
goal balances increase the new paycheck.

Late changes append a revision and revised remainder to `adjustments`.
The original statement and goal balances stay fixed. This prototype blocks
further close or rollover and suppresses the current remainder until a future
review workflow resolves the discrepancy. It never silently reallocates it.

## Recovery and boundaries

`recovery_copy` uses SQLite backup into a staging directory, checks integrity
and foreign keys, removes unconfirmed proposals, retains receipts and the
watermark, and marks the result stale. It publishes to a new path only. Check
the binding on reopen and refresh from a complete trusted fixture. The test
also exercises failure before publication and a retry with the wrong actor.

This is a local test store. Its actor check assumes trusted callers. A live
broker must verify current grants and independent human approval before calls
or receipt replay. Production file protection, authenticated backups and
restore drills remain outstanding. The PWA backup and restore utilities do
not include this database. Versioned category mapping, recurring obligation
rules, deferrals and a correction resolution UI belong to subsequent workflows.
No YNAB connector, MCP profile or PWA route was changed for this milestone.

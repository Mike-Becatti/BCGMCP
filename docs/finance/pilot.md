# Finance pilot and recovery guide

**Decision: keep the family PWA.** No deployment, account link, grant, live import,
production migration or change to PWA availability was made. The starting
revision is [BCGMCP main at e630af7](https://github.com/Mike-Becatti/BCGMCP/commit/e630af73a0af91774863e44623b1a39a67354616).
The rehearsal uses the local Milestone 7 changes on top of that commit.

## Acceptance record

| Requirement | Evidence | Still needed |
| --- | --- | --- |
| Both adults understand the repair and purchase preview | Household review is pending | Independent answers to the [dashboard questions](dashboard.md#household-review) |
| Both adults can use custom MCP | One adult reports verified custom MCP access | Verify the second adult's access. Neither user's end-to-end finance workflow has been demonstrated in ChatGPT. |
| Private household inputs | Pending | Review the items below privately before live use |
| Least privilege and rollback | Private ASGI application exercised in process with synthetic identities | Validate the deployed identity mapping, isolation, transport, service account and operational rollback |
| Independent recovery | Sealed, restored and refreshed a temporary ledger | Test protected storage, separated keys, retention and recovery on the intended host |
| Two consecutive paychecks | Both synthetic identities replayed the same two fixture periods independently | Select two actual consecutive periods, reconcile the real YNAB evidence and resolve every difference |
| PWA retirement | The synthetic SDK drill ran without the family application | Complete the [retirement matrix](mcp-parity.md) through actual ChatGPT for each adult |

Keep real identities, input values, reference transactions, receipts, credentials,
keys, database paths and screenshots containing live data outside the repository.
Record only the reviewed revision, anonymized outcomes and unresolved categories here.

## Reproduce the rehearsal

Use the disposable environment from the [SDK setup](mcp-contract.md#reproduce-the-synthetic-check)
with Python 3.12. The backup command also needs the repository's pinned
`cryptography==51.0.1`. From the repository root run

```powershell
& $py -I -m pip install --only-binary=:all: cryptography==51.0.1
& $py -B -W error -m unittest tests.integrations.finance.pilot_probe -v
```

The [drill](../../tests/integrations/finance/pilot_probe.py) runs in temporary
directories with a mock owner transport, synthetic policy and SQLite identities,
a separate approval signer and in-process Streamable HTTP. It blocks external
credential lookup, DNS and socket connection attempts. The SDK may warn about
a deliberately undiscoverable write attempted in read-only mode.

| Synthetic dates, end exclusive | Take-home | Protected | Remaining needs | Uncovered | Closing balance |
| --- | ---: | ---: | ---: | ---: | ---: |
| May 1–15, 2026 | $3,000 | $1,790 | $610 | $350 | $250 |
| May 15–29, 2026 | $3,000 | $1,800 | $600 | $80 | $520 |

The first period moves $10 from a commitment to estimated needs. A $100
preview leaves $150 without recording a purchase. The close allocates $150
and $100 to separate goals. In the second period the $80 pending purchase is
matched to its posting once. The fixture has no payments against protected
holds, so $3,590 carries forward. These dates and amounts are test inputs only.

The drill substitutes an incorrect reference transaction ID with the same
amount. The comparison reports `period_2.posted`. Using the original independent
reference clears the mismatch. A later simulated provider correction creates
a separate adjustment and blocks acceptance. The original statement remains
intact. A clean fixture run cannot establish real household parity.

## Opt-in deployment preparation

The [application factory](../../home_mcp_server/finance/pilot.py) is a private
service composition point. It starts no listener. Keep its configuration
outside the code tree on a read-only mount. The default is an absent file
or the following complete file.

```json
{"mode":"off"}
```

The host calls `create_pilot(config_path, ledger=ledger, verifier=verifier, policy=policy)`.
If it returns `None`, leave the route unmounted. Supply only a scope-checked
ledger, a canonical `DurableContextVerifier` and a callback returning the
current policy snapshot. The host must run the ASGI lifespan. For an approved
pilot, the strict JSON object replaces the off file and requires every field.

| Field | Operator input |
| --- | --- |
| `mode` | Begin with `read-only`. Use `workflows` separately after validating independent approvals. |
| `host` | Exact private lowercase HTTPS hostname without scheme, path or port |
| `household` | Canonical household UUID matching the bound ledger |
| `adults` | Exactly two distinct approved canonical principal UUIDs. The allowlist never grants access by itself. |
| `scope_digest` | Independently checked digest of the immutable household, source, plan and USD scope, also recorded by backup |
| `policy_version` | Positive version of the reviewed canonical snapshot |
| `max_age_minutes` | Positive integer chosen during the private review. Only the fixture uses 720 minutes. |

1. Prepare a separate private service account with access to the finance ledger
   and its SQLite sidecars. Give the PWA only its dedicated `FinancePeer`.
   Keep provider credentials confined to the [Milestone 8 owner worker](../ynab/finance-sync.md).
   The private service can take an absolute path to the synced ledger in
   the `ledger` parameter. Verify the scope digest independently before use.
2. Keep the pilot behind a trusted private HTTPS boundary. Route only POST
   `/mcp` at the configured host. Reject direct public access. Remove
   untrusted forwarding, authorization and approval headers at the external
   boundary. Only a trusted identity gateway may supply the internal signed
   dispatcher envelope. No browser cookies or origins are accepted. Keep
   bodies, authorization, approval proof and financial results out of logs.
3. Check the exact resource and per-person grants in the [dashboard guide](dashboard.md).
   Start with dashboard, explanation and optional preview only. Verify a
   third subject is denied, even if a policy grant is present. Check that a
   revoked session immediately loses access. Do not reuse the owner catalog.
4. After separate approval for local changes, supply the `approvals` parameter
   and the exact [workflow grants](workflows.md). Separate the approval key
   from identity and backup keys. Only the trusted private approval channel
   may forward a session-bound proof. ChatGPT account linking and a trusted
   external approval surface remain unimplemented.
5. A configuration change causes the current service to reject new requests.
   After draining it, restart against the reviewed file. Verify the exact
   running artifact and actual permitted tools before accepting evidence.
   No public tunnel, container rollout or live policy was provisioned here.

## Rollback and recovery

**Stop access first.** Set the switch to off, remove private routing, stop
the importer and isolate the PWA finance peer. Drain outstanding calls, check
receipts and revoke grants or sessions as needed. Do not replay uncertain
confirmations. Keep the existing family app running. A read-only restart
requires its own reviewed switch and no approval authority. The drill tests
the transition from workflows to read-only to off, including the old endpoint.

For an application rollback, retain the current ledger. Revert to the exact
previously verified service build only if it supports the active schema.
Migrations 001 (facts), 002 (reviews and statements) and 003 (deferrals) are
unchanged by this pilot. No down migration is supplied. The recovery tool
rejects an unknown application ID, schema version or schema definition.
A database restore is a separate operation that may lose later changes.

The [recovery CLI](../../home_mcp_server/finance/recovery.py) is independent
of PWA backup. Provision a separate 32-byte random binary backup key and
restrict access with host ACLs. Keep it and the private inventory outside
the archive directory. Use protected, pre-existing local directories and
new filenames. The pilot limits a database image to 128 MiB. Set these
PowerShell variables privately to absolute paths.

```powershell
& $py -B -m home_mcp_server.finance.recovery backup $ledgerPath $archivePath --key-file $keyPath --inventory-file $inventoryPath
& $py -B -m home_mcp_server.finance.recovery restore $archivePath $newLedgerPath --key-file $keyPath --inventory-file $inventoryPath
```

- Take a pre-change backup while the service is quiescent. The tool uses the
  SQLite backup API and checks schema, integrity, foreign keys and revision
  history. It stages plaintext locally and publishes an AES-GCM archive.
  Retain the matching inventory separately. An archive without its verified
  inventory is incomplete. Keep at least one previously tested generation.
- Restore only to a new offline filename. The tool authenticates the archive
  and compares the image digest, scope, revision and checkpoint with the
  independent inventory. It removes outstanding proposals, retains receipts,
  advances the recovery revision once and marks the copy stale. It refuses
  existing targets and SQLite sidecars. The original remains untouched.
- Verify the intended generation and account for every subsequent change.
  Check totals, goals, pending items, watermark and receipts. Use current
  authorization and revoke compromised sessions independently. Perform a
  complete trusted refresh before showing figures. A delta is insufficient.
  Only then consider a separately approved cutover. If verification fails,
  stay off and preserve both copies for review.

## Live comparison and retirement gates

Privately agree on payroll identity and holiday timing, dates and timezone,
USD plan and account scope, category IDs, giving, bills and prefunding, opening
reserves, emergency savings, estimates, optional limits, goal splits and stale
age. Review refunds, cash, reimbursements, old debt, transfers, business
exclusions and manual obligations. Both adults should independently explain
the repair, the hypothetical purchase and the stale-data screen.

For two actual adjacent pay periods, prepare independent `PeriodCheck` records
from reconciled YNAB evidence and the approved household rules. Use New York
dates and integer milliunits. Attribute refunds to purchases, exclude transfers
and already counted card payments, and compare individual expense IDs after
splits and pending matches. Do not equate a bank or category balance to the
paycheck remainder. Run [compare_two](../../home_mcp_server/finance/comparison.py)
privately with the reviewed scope digest and expected transaction checkpoint.
Investigate each reported field against source evidence. Preserve the original
statement, document the reviewed correction and rerun. Late adjustments remain
blocking until a separate reviewed correction workflow resolves them.

Before considering retirement, verify both linked users through actual
ChatGPT with FastAPI and the PWA stopped in an isolated acceptance environment.
Repeat dashboard, explanations, planning, purchase, match, deferral, goal,
close, receipt and recovery exercises. Demonstrate expiry, revocation, retry,
denial across users, independent background sync and parity of audit effects.
Entry-level corrections, category mapping, automatic refresh, complete exception
review and external approvals still need evidence or implementation. Any missing
workflow, discrepancy or dependence on the PWA keeps the retirement gate open.
A passing rehearsal never disables the app.

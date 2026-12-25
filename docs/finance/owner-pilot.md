# Manual owner pilot

This pilot projects one confirmed paycheck from a read-only YNAB import.
It runs under the owner's OS account. Only `once` contacts YNAB. No listener,
scheduler, family grant or ledger workflow is started. Keep the shared
[deployment](pilot.md) disabled during this phase.

## Private setup

Use the locked plan and owner credential source described in the
[sync guide](../ynab/finance-sync.md). Use an absolute directory outside the
checkout on a protected local drive. On Windows restrict the directory and
its children to the owner's SID, including inherited rights. On POSIX use
mode 0700 for the directory and 0600 for files. Use Python 3.10 or newer
with America/New_York time zone data. The family backend virtual environment
provides tzdata on Windows. Use the isolated [SDK environment](mcp-contract.md)
for the optional stdio reader and its tests.

In a fresh directory, create `owner-pilot.json` using the reviewed fields
from a [rehearsal](household-pilot.md). Set the top-level mode to
`owner-read-only` and add a top-level `period` object. A synthetic example follows.

```json
{
  "payday": "2026-05-29",
  "next_payday": "2026-06-12",
  "opening_confirmed": false,
  "prior_reconciled": false,
  "max_age_minutes": 60
}
```

- Confirm the exact payroll evidence for the start date. The next payday
  is exclusive and supplies no future income. The two-period rehearsal
  policy still requires at least three deposit records. Use a new reviewed
  directory for a different period or configuration.
- Keep approved protected amounts and estimates. Clear historical
  `template.opening_reserves` to `{}` when opening evidence is unconfirmed.
  A confirmed carry line uses `carry:` followed by the exact protected key.
  Never automatically advance a hypothetical balance or close a deficit.
- Set each confirmation flag only after its own review. False flags withhold
  the remainder and both preview values. Missing payroll blocks publication.
  Other unclassified evidence keeps the result in review. The inherited
  worker interval is validated for compatibility and never schedules work.
- The private settings contain identifiers. The local snapshot contains
  financial totals, remaining estimates, and dates and signed amounts for
  review. Treat settings, snapshots and exported reports as sensitive plaintext.
  No full transaction dump, account balances, memos or credentials are exported.

## Manual operation

Use a dedicated owner shell from the repository root. Set `$python` to
the Python executable, `$folder` to the private directory and `$scope` to
the plan lock file. The offline check validates the configuration.

```powershell
$module = "home_mcp_server.integrations.ynab.finance_owner"
$env:HOME_MCP_PROFILE = "owner"
$env:HOME_MCP_YNAB_SCOPE_FILE = $scope
$env:HOME_MCP_FINANCE_SYNC = "off"
& $python -B -m $module check --directory $folder
```

For one authorized refresh only, use the following command in that shell.

```powershell
try {
    $env:HOME_MCP_FINANCE_SYNC = "read-only"
    & $python -B -m $module once --directory $folder
} finally {
    $env:HOME_MCP_FINANCE_SYNC = "off"
}
```

A successful refresh checks USD settings, accounts, transactions and scheduled
transactions through four GET requests. Scheduled items are informational.
The worker rechecks the plan and switch before publication. It uses
`refresh.sqlite3` for mutual exclusion and atomically replaces `current.json`.
It invalidates the previous view before attempting the read. A failed import
requires investigation and a separately requested refresh. No automatic retry
occurs. An unchanged checkpoint can be refreshed. An older checkpoint is rejected.

## Offline report and MCP

Use a fresh owner shell with the same paths, the refresh switch off,
`HOME_MCP_SKIP_LOCAL_ENV_FILE=1` and no YNAB credential. Select the reader.

```powershell
& $python -B -m $module show --directory $folder
```

The report is a dated export named `Paycheck-<revision>.private.html`.
It does not overwrite an existing report or show a spending recommendation.
Review markers may refer to debits already counted. Do not record them twice.

```powershell
& $python -B -m $module stdio --directory $folder
```

Only a trusted local owner client may start this process or access its pipe.
It exposes `finance_dashboard`, `finance_explain` and `finance_preview_purchase`.
Use the dashboard revision for follow-up requests. This entry point is
independent of the ordinary owner and family MCP catalogs. Never forward the
pipe to a network endpoint. A local stdio test does not establish ChatGPT access.

The readers refuse stale, future-dated, differently scoped or mixed-revision
views. Freshness ends at the configured age or New York midnight, whichever
comes first. Already exported HTML remains a historical record. Stop the
reader and replace the private switch file with `{"mode":"off"}` to disable
access. Preserve the original settings securely if needed.

## Synthetic checks

```powershell
& $python -B -W error -m unittest tests.integrations.ynab.owner_probe tests.integrations.finance.workflow_probe -v
```

Run these with the isolated SDK dependencies. The tests use synthetic
credentials and mocked GET responses. The Windows ACL check also needs a
native test in a restricted directory on the intended host.

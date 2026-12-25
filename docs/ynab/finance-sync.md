# Milestone 8 · Owner-only YNAB synchronization

The [worker](../../home_mcp_server/integrations/ynab/finance_sync.py) runs
independently of MCP, ChatGPT and the PWA. It writes only to private local
storage. Nothing installs, starts or shares it automatically. The owner
and family tool catalogs are unchanged. All examples below are synthetic.

## Before connecting

1. Follow the [owner setup](read-only-setup.md) to privately confirm the
   concrete plan lock and credential source. Use a dedicated owner process.
   The code restricts requests to GET on `https://api.ynab.com/v1` and
   refuses redirects, proxies configured through the environment and test
   endpoints. A PAT may have broader provider permissions. Keep it out of
   arguments, JSON, logs, the shared service and the browser.
2. Get owner approval for the exact reads and storage location before running
   `selection`, `once` or `run`. Only use a USD plan with two decimal places.
   Use separate, existing, access-controlled absolute directories outside the
   repository for owner configuration, setup output and ledger data. Use
   protected local storage with encryption at rest. The working files contain
   plaintext. Restrict directory ACLs, including access to SQLite sidecars.
3. Use Python 3.10+ from the repository root. Set `$config` to a private
   JSON path and `$data` to the ledger directory. Set `$scope` to a protected
   file containing the approved `plan_id`. A missing worker configuration or
   the exact object `{"mode":"off"}` disables the worker. The pilot service
   has a separate switch. Never set these environment variables globally.

```powershell
$worker = "home_mcp_server.integrations.ynab.finance_sync"
$env:HOME_MCP_PROFILE = "owner"
$env:HOME_MCP_YNAB_SCOPE_FILE = $scope
```

## Optional private setup

To identify IDs, use a separate file at `$selection` with the following
structure. Set `$output` to a private owner-only directory.

```json
{"mode":"selection","plan":"plan-1","since":"2026-05-01","accounts":[]}
```

Only after owner approval, enable the process switch and run

```powershell
$env:HOME_MCP_FINANCE_SYNC = "read-only"
python -B -m $worker selection --config $selection --directory $output
```

This checks the plan settings and reads accounts and category groups.
Review `finance-selection.json` locally. It lists open on-budget accounts and
visible non-internal categories with their groups. To look up possible payroll
IDs, repeat in a new private output directory with selected account IDs in
`accounts`. This also reads plan transactions from `since`. The saved list
includes only dates and IDs for approved positive deposits without transfers
or splits on those accounts. Verify each source privately. Other credits
can resemble payroll. No choice is applied automatically. Existing output
is never overwritten. Remove the report securely when finished.

## Configure and check offline

For a new household pilot use [the Milestone 9 policy](../finance/household-pilot.md).
It adds exact deposit evidence and repayment matching. The basic Milestone 8
configuration below remains available for existing installations.

Place the reviewed choices in `$config`. Every field is required. The
household UUID must match the canonical household. The two payroll arrays
can each be empty if the other has entries.

```json
{
  "mode": "read-only",
  "household": "cb77f8e1-0786-4b2c-92d1-cdf5f62ec400",
  "plan": "plan-1",
  "since": "2026-05-01",
  "accounts": ["checking", "household-card"],
  "expense_categories": ["dining", "optional"],
  "payroll": ["first-deposit"],
  "payroll_payees": ["employer"],
  "coverage": {"housing": "bills"},
  "forecasts": {"food": "groceries"},
  "interval_minutes": 15
}
```

- Choose a fixed start date covering the earliest required paycheck and
  purchases. The API returns plan-wide collections. The worker stores
  normalized facts only for selected accounts. Exclude business accounts.
  Include both sides of household transfers and card payments where appropriate.
- Prefer exact payroll transaction IDs. Only use a recurring payee ID when
  all approved positive unsplit deposits from that payee should qualify.
  The opening workflow requires a unique deposit on the approved payday.
- Map a category once. Discretionary spending consumes the remainder.
  `coverage` uses the named protected fund or reserve. `forecasts` draws
  down the named essential estimate. Each mapping applies to the entire
  debit or split child, up to the remaining balance. Any excess is uncovered.
  Match fund names to the reviewed period exactly.
  Unclassified items, unapproved transactions, unmatched refunds, mixed
  splits and transfers outside the selection require review. Invalid funding
  can block publication. Scheduled items never create automatic obligations.
  Use the local pending workflow for unposted purchases.
- Scope binds the household, plan, currency, history window, account,
  classification and payroll choices. Changing these requires a separate
  directory and reviewed cutover. Preserve the original ledger and receipts.
  An interval change only requires restarting with the new configuration.

```powershell
python -B -m $worker check --config $config
python -B -m $worker check --config $config --show-scope-digest
```

Both checks validate the file and lock without reading the PAT, contacting
YNAB or creating a database. Keep the digest private. An offline check
cannot confirm plan ownership, coverage or provider permissions.

## Import and run automatically

After approval, use the existing owner credential source and run

```powershell
$env:HOME_MCP_FINANCE_SYNC = "read-only"
python -B -m $worker once --config $config --directory $data
python -B -m $worker run --config $config --directory $data
```

Check the first result before starting the loop. `once` respects the saved
deadline and returns success only on `synced` or `disabled`. The foreground
`run` process sleeps between refreshes. For unattended operation supervise
that command under the owner account with the repository as working directory,
an absolute Python path and private environment. Configure the supervisor
to stop on authorization failure. No OS task is installed by this code.

Each regular cycle reads settings, accounts, transactions and scheduled
transactions using the [YNAB schema](https://github.com/ynab/ynab-sdk-python/blob/main/open_api_spec.yaml).
The three collections use independent [delta cursors](https://api.ynab.com/#deltas)
in memory. A restart, another worker's refresh, a failed read, a stale
ledger or an hour since the last full read triggers a full rebuild on the
next due run. Each response is limited to 16 MiB, settings to 1 MiB.
The cadence can be 5–1440 minutes. Budget for [rate limits](https://api.ynab.com/#rate-limiting)
across all applications sharing the token.

- `finance.sqlite3` holds the ledger. Publication is atomic. An unchanged
  verified image at the same checkpoint refreshes the timestamp without a
  revision change. A failed refresh preserves facts and marks them stale.
  Set the pilot's maximum age to catch a stopped worker or inaccessible disk.
- `finance-sync.sqlite3` persists the due time, scope digest, generation,
  status and failures. One local SQLite writer holds the scheduling lock
  across a fetch. A second process sees `busy` or `waiting`. Keep one
  worker per directory. Do not use a network share.
- `refresh_failed` retries with increasing delays. `rate_limited` waits at
  least an hour. `authorization_required` stops after 401 or 403 and remains
  paused across restarts. After reviewing the credential and scope, use
  `once --resume` with the same paths, then restart `run`. This cannot skip
  a rate-limit cooldown. For `sync_unavailable`, check file permissions,
  configuration, credential source, scope binding and disk availability.
- To stop, set the configuration to `{"mode":"off"}` and stop the process.
  It rechecks the switch while idle and before publishing. Existing data
  remains. Disable the separate service switch to stop dashboard access.

## First paycheck and live acceptance

Follow the [pilot guide](../finance/pilot.md) for backup, restore, approval
and independent access checks. Verify the scope digest from the reviewed
configuration against the backup inventory. The private host can call
`create_pilot(config_path, ledger=ledger_path, verifier=verifier, policy=policy)`
with the absolute `Path` to the successfully imported ledger. The service
checks its schema version, live source, household, USD and scope digest.
Do not give it the sync configuration, selection files or credential.

An empty ledger has no open period. Once separately authorized, use the
[reviewed workflow](../finance/workflows.md) with the trusted approval
channel to inspect payroll, prepare, review and confirm the first period
with approved dates, reserves, holds and estimates. Restart in read-only
mode without the approval key for dashboard checks. No worker can confirm
a change. Before sharing, verify actual per-person grants and revocation,
agree on household rules, and rehearse recovery on the target host. Stop
the worker before restoring to a new directory and perform a full refresh.
Keep the PWA through both real paycheck comparisons and independent
ChatGPT acceptance.

## Synthetic verification

```powershell
python -B -W error -m unittest discover -s tests/integrations/ynab -v
& $py -B -W error -m unittest tests.integrations.finance.pilot_probe -v
```

Use the [pilot test environment](../finance/pilot.md#reproduce-the-rehearsal)
for the second command. The new cases use an in-memory HTTPS substitute
and temporary storage. They never verify a live account or deployment.

# Home MCP Server

A personal Home MCP Server that runs locally over stdio. YNAB now connects directly
to its official HTTPS API inside the MCP process. No separate gateway, local listener,
or external checkout is required. The owner profile exposes exactly three YNAB reads:
`ynab_list_plans`, `ynab_list_categories`, and `ynab_get_month_summary`.

Optional integrations add board-locked Trello tools and project-locked Todoist tools.

## Trello Home board

Trello support is optional and board-locked. Read-only mode adds
`trello_get_home_board_snapshot` and `trello_list_home_cards`. Explicit read-write
mode also permits creating and moving cards, creating checklists and checklist items,
and toggling checklist-item completion. No tool can delete or archive Trello data.
Every write verifies that the supplied list, card, or checklist belongs to the locked
Home board before sending a mutation.

Use a dedicated Trello service account that belongs only to the Home board. Create
an API key for its Trello app/Power-Up, authorize a token for that account, and supply
both values to the Home MCP process:

```powershell
$env:HOME_MCP_TRELLO_API_KEY = '<service-account-api-key>'
$env:HOME_MCP_TRELLO_TOKEN = '<service-account-token>'
$env:HOME_MCP_TRELLO_BOARD_SHORT_LINK = 'lw7IDvXF'
$env:HOME_MCP_TRELLO_ACCESS = 'read-write'
```

Do not commit the token or paste it into chat. `.env` is ignored, and `.env.example`
contains names only. `run.ps1` loads only the allowlisted Trello variables from the
local `.env` file as literal values; it never executes the file. The client sends the key and token in Trello's `Authorization`
header rather than putting them in request URLs. If neither credential is present,
Trello tools are not registered. If only one is present, the server fails closed.
`HOME_MCP_TRELLO_ACCESS` defaults to `read-only`; write tools are registered only
when it is explicitly set to `read-write`.

This key/token flow is a limited bootstrap for the board-scoped service account.
Before onboarding general family users, migrate interactive user connections to
Trello OAuth 2.0 and retain the server-side family authorization layer.

## Todoist daily routines

Todoist support is optional and locked to the exact project ID and name
**BCG Daily Routines**. Read-only mode can inspect the project/collaborators and list
active tasks, optionally by label. Explicit read-write mode also permits creating and
updating routines, completing them, and reopening completed tasks. There is no delete
tool and no operation can move a task into another project.

Use labels for people and categories. A routine's `due_string` accepts Todoist natural
language such as `every day at 8am`; completing a recurring routine uses Todoist's
`close` endpoint, which advances the same task to its next occurrence.

Open the local credential form and paste the API token from the BCG MCP Todoist
account's **Settings → Integrations → Developer** page:

```powershell
.\setup-todoist-credentials.ps1
```

The form sends the token only to Todoist to verify access, finds exactly one project
named `BCG Daily Routines`, and writes the token plus the returned opaque project ID
to the git-ignored local `.env`. It preserves existing Trello settings. Do not paste
the token into chat or commit it.

Equivalent environment variables are:

```powershell
$env:HOME_MCP_TODOIST_TOKEN = '<bcg-mcp-api-token>'
$env:HOME_MCP_TODOIST_PROJECT_ID = '<opaque-project-id>'
$env:HOME_MCP_TODOIST_PROJECT_NAME = 'BCG Daily Routines'
$env:HOME_MCP_TODOIST_ACCESS = 'read-write'
```

The token is carried only in the `Authorization: Bearer` header. Each operation uses
the fixed project ID; every write verifies the project name and verifies any supplied
task belongs to that project before mutation. `HOME_MCP_TODOIST_ACCESS` defaults to
`read-only`; write tools are registered only when it is explicitly `read-write`.

## YNAB: one process, My Budget only

The YNAB integration is owned under `home_mcp_server/integrations/ynab/`.
`ynab-scope.json` remains in its original location and pins **My Budget** by exact ID.
Plan listing reads only that plan and returns summary metadata; category and month
reads also resolve to that ID. Other plan IDs and arbitrary routes are rejected before
network access. Missing/invalid policy denies access. Only GET is implemented, and
redirects are rejected. HTTP error bodies and credential values are never returned.

The PAT may have broader account permissions; the MCP integration enforces the plan
and operation restrictions. Financial tools remain personal-only until approved
per-user authorization exists. Trello/Todoist write settings never enable YNAB writes.

The [household finance calculator](docs/finance/README.md) supports offline
paycheck planning and purchase previews. It adds no tools or permissions to either profile.
The separate [owner-only finance worker](docs/ynab/finance-sync.md) can import a locked
USD plan on a schedule. It defaults to off and requires private configuration.

## Startup profiles

| Environment setting | Behavior |
|---|---|
| `HOME_MCP_PROFILE=owner` (default) | Personal YNAB client plus independently configured Trello/Todoist |
| `HOME_MCP_PROFILE=family` | No YNAB credential/scope loading or client; no `ynab_*` schemas; YNAB calls rejected locally |

Unknown profile values fail closed. The family PWA explicitly launches its subprocess
with `HOME_MCP_PROFILE=family` and retains its own YNAB omission/rejection layer.
Trello and Todoist are each optional and retain their separate scope and access settings.
A family process can run with neither configured, or with either/both.

The PowerShell launcher clears an inherited `YNAB_PAT` in family mode and never opens
the YNAB-specific credential file. Direct Python family startup does not import the
YNAB implementation, call its settings/credential loader, or construct its client.
The family entry-point test blocks YNAB imports, environment access, and configuration
file reads while checking initialization, the tool catalog, and forged YNAB calls.

## Setup and run

Python 3.10+ is the only requirement for the active integrations. No runtime Python
dependencies, npm packages, gateway service, scheduled task, or listening port are needed.

Owner credential options:

- Set `YNAB_PAT` in the owner process environment; or
- Put `YNAB_PAT=...` in `config/ynab/.env`, which Git ignores. A names-only example is
  `config/ynab/.env.example`. Do not put the PAT in the shared root `.env`, chat,
  command arguments, or the scope file.

The configured PAT was migrated into `config/ynab/.env` without displaying it.
The old API checkout and its credential file were left unchanged. This is a one-time
migration only: normal runtime neither reads nor imports anything from the old checkout.
The optional migration helper is `tools/ynab/migrate_legacy_credentials.py`.

Launch Home MCP:

```powershell
.\run.ps1
```

For family use:

```powershell
$env:HOME_MCP_PROFILE = 'family'
.\run.ps1
```

Codex's existing `home` registration continues to work. The old
`HOME_MCP_YNAB_BACKEND=local-api` value is now a compatibility alias for `direct`;
it does not contact loopback. New configurations can use `direct` explicitly.
`examples/mcp-client.json` is credential-free. `YNAB_TIMEOUT_SECONDS` defaults to 30.

The existing `run.ps1`, `python -m home_mcp_server`, and live-check entry point remain.
`run.ps1 -Gateway` and `python -m home_mcp_server.local_gateway` are deprecated aliases
that launch the same stdio MCP process and print a warning to stderr. They no longer
start an HTTP server. No gateway startup/supervision is needed.

The old `YNAB_LOCAL_API_*` settings are retired and ignored by the direct transport.
Remove them from local launch configurations when convenient. Production requests
always use `https://api.ynab.com/v1`.

## Verification

Credential-free automated tests:

```powershell
& 'C:\Program Files\Microsoft SDKs\Azure\CLI2\python.exe' -W error -m unittest discover -v
```

Tests cover real stdio startup, the owner/family profiles, no YNAB loading in family
mode, independently optional integrations, fixed GET routes/headers, redirect rejection,
error redaction, missing credentials, cross-plan denial, and signed Available values.
Synthetic upstream HTTP is accepted only with the exact non-secret
`synthetic-ynab-only` fixture token; a real PAT cannot be sent to a test endpoint.

Opt-in live owner check through the saved Codex registration:

```powershell
& 'C:\Program Files\Microsoft SDKs\Azure\CLI2\python.exe' tools/verify_ynab_readonly.py --registered
```

This checks only the YNAB catalog even when Trello/Todoist tools are registered.
It verifies My Budget-only listing, categories, current-month summary, signed Available
formatting, cross-plan denials, rejection of unknown write tools and a final ping.
Financial payloads are omitted. On December 11, 2026, this passed with no listener on
port 8765, demonstrating that the legacy gateway is no longer needed.

After a code update, use the **Refresh** icon beside `home` in Codex's MCP settings to
replace an already-running old worker. A saved-launcher test does not refresh that worker.

## Disabled official MCP experiment

The official hosted YNAB MCP bridge remains disabled in the production entry point.
Its OAuth registration rejected our custom callback (`invalid_redirect_uri`).
Its isolated synthetic tests are retained, but it cannot bypass the plan lock or family
profile. Node/npm dependencies are needed only for those legacy experiment tests.

## Ownership and shared wiring

YNAB transport, credentials and scope belong to `home_mcp_server/integrations/ynab/`;
the root `plan_scope.py` module is a compatibility shim. The root server and launcher
are shared wiring coordinated through **Plan home MCP server**. This consolidation
does not modify Trello/Todoist implementation files or `apps/family-pwa/`.

Sources: [YNAB API](https://api.ynab.com/),
[Todoist API v1](https://developer.todoist.com/api/v1/).

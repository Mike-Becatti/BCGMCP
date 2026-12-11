# Home MCP Server

A personal Home MCP Server that runs locally over stdio. The active default backend
is the existing `ynab-local-api`, using its PAT configuration. It exposes exactly three
read tools: `ynab_list_plans`, `ynab_list_categories`, and `ynab_get_month_summary`.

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

## My Budget-only lock

`ynab-scope.json` pins the verified **My Budget** plan by its exact ID. Both Home MCP
and the loopback gateway enforce this policy. Plan listing returns only that plan's
summary. Omitted IDs and legacy `last-used`/`default` aliases always resolve to the
pinned ID; explicit other IDs are rejected before YNAB is called. Tool schemas
advertise only the pinned ID. A missing or invalid policy denies access.

The gateway also rejects all routes outside the plan-summary, category and month
reads. Its source `.env` and the existing API checkout are unchanged. The underlying
PAT may have broader YNAB account permissions; these restrictions are enforced by
our MCP/gateway layer. Treat the scope file as trusted owner configuration.

The experimental official backend is disabled in the production entry point while
this lock is enforced. Its transport tests run in isolation and cannot bypass the
production restriction.

**Local live verification (December 10, 2026): passed.** Tested initialization, the
three-tool read-only catalog, live plans, categories, current-month summary, signed
Available formatting, local rejection of an unregistered write tool, and a final ping
through `run.ps1`. Financial results and credentials were omitted from test output.
The gateway was started with all write methods disabled on `127.0.0.1:8765`.

**Optional official MCP backend: blocked at OAuth registration.**
YNAB rejected the installed `mcp-remote` bridge with HTTP 400,
`invalid_redirect_uri`: `Redirect URI is not an allowed MCP client`.
Synthetic transport tests pass, but this custom bridge has not authenticated with
YNAB. The advertised dynamic-registration endpoint does not imply that arbitrary
MCP clients are accepted. This requires YNAB accepting this client's callback or a
separately chosen integration route; do not reuse another client's registration or
tokens. No budget data was accessed in that OAuth attempt. The local PAT backend
subsequently passed live reads as described above.

Financial tools remain personal-only. Shared family registration requires separately
implemented and approved per-user authorization. The upstream OAuth identity belongs
to the person running this process, not to each downstream caller. The same applies
to the local gateway's PAT.

## Requirements

- Python 3.10 or newer
- Existing `ynab-local-api` source and its configured `.env` with `YNAB_PAT`
- Node.js 20+ and npm only for the optional official OAuth bridge

No third-party Python packages are required for local API mode.

## Run

Start the gateway from this project directory in one terminal:

```powershell
.\run.ps1 -Gateway
```

Then configure your MCP client to launch `powershell.exe -NoProfile -ExecutionPolicy Bypass -File run.ps1`
without `-Gateway`. The launcher sets this project as its working directory. A
credential-free config example is in `examples/mcp-client.json`. This server is now
registered in the owner's Codex configuration as `home`, with `local-api` and
`read-only` explicitly set; no PAT is stored in that registration. The launcher uses an available Python
installation, with this machine's Azure CLI Python as a fallback.

`-Gateway` imports the existing source without changing it or writing bytecode there,
loads its PAT inside the gateway process, forces loopback port 8765 and the official
YNAB HTTPS API, and rejects POST/PUT/PATCH/DELETE. Do not start a second gateway if
port 8765 is already occupied. Stop the foreground gateway with Ctrl+C when finished.

`YNAB_LOCAL_API_DIRECTORY` overrides the existing source/config location (default:
`C:\Users\mbeca\Documents\Personal Project\ynab-local-api`). Home MCP loads only
`LOCAL_API_KEY` from that directory's `.env` when required, or uses an explicit
`YNAB_LOCAL_API_KEY`. The MCP process does not load or forward `YNAB_PAT`.

For an alternate running gateway, set `YNAB_LOCAL_API_URL` (HTTP loopback only) and
the corresponding `YNAB_LOCAL_API_KEY`. `YNAB_LOCAL_API_TIMEOUT_SECONDS` defaults to 10.

## Optional official MCP backend

The npm lockfile pins the OAuth bridge (`mcp-remote` 0.18.1) and its dependencies.
This backend is experimental and currently blocked by YNAB's client registration:

```powershell
npm ci --ignore-scripts
$env:HOME_MCP_YNAB_BACKEND = 'official'
$env:HOME_MCP_YNAB_ACCESS = 'read-only'
.\run.ps1
```

On first tool discovery/call, Home MCP starts the bridge. The bridge handles YNAB
OAuth sign-in and refresh. Choose a default plan and access permission on YNAB's
authorization screen. No PAT is needed. The bridge temporarily opens a loopback
OAuth callback listener on `127.0.0.1`; Home MCP itself uses stdio.

The bridge stores OAuth credentials in its user-local `~/.mcp-auth` cache by default.
Keep that cache private; do not enable bridge debug logging or share it. No sign-in
was performed or credential cache read during this implementation.

## Access modes

These access settings apply only to the optional `official` backend. The active
`local-api` backend is always read-only, regardless of `HOME_MCP_YNAB_ACCESS`.

| Local setting | Tools exposed |
|---|---|
| `HOME_MCP_YNAB_ACCESS=read-only` (default) | Documented read tools returned by YNAB |
| `HOME_MCP_YNAB_ACCESS=read-write` | Documented read/write tools returned by YNAB |

To enable writes, set the local setting and authorize **read and write** in YNAB:

```powershell
$env:HOME_MCP_YNAB_ACCESS = 'read-write'
.\run.ps1
```

Changing the local setting cannot expand a read-only YNAB grant. Restart Home MCP
after changing local access. To change the YNAB permission, revoke the connection in
YNAB and reconnect through the OAuth bridge.

Allowed reads cover plans, accounts, current month, category history, months,
transactions, scheduled transactions, payee search/activity and YNAB guidance.
Allowed writes cover current-month assignments/target snoozing, category creation
and updates, category-group updates, transaction creation/updates, and scheduled
transaction creation/updates. Unknown future tools are blocked until reviewed.

Writes execute when a caller invokes an enabled tool. This prototype does not add
its own human confirmation screen; configure client confirmation as desired. Calls
are forwarded once, without automatic retries. After an ambiguous write failure,
inspect YNAB before retrying.

## Credential-free synthetic example

Tests launch the real `run.ps1` stdio entry point with synthetic upstream peers:

```powershell
& 'C:\Program Files\Microsoft SDKs\Azure\CLI2\python.exe' -W error -m unittest discover -v
```

Tests cover both access modes, pagination, schema/argument/result preservation,
signed Available values, upstream authorization restrictions, unknown tools and
disconnection. No live budget data is read or written. Live OAuth, refresh and the
authenticated live tool schemas still require verification after user sign-in.
One integration test runs the installed `mcp-remote` bridge against a synthetic
HTTP MCP server in isolation; it is skipped if Node.js or the installed package is absent.

An opt-in live check runs through the same launcher and explicitly selects the local
read-only backend. It reads plans, categories and the current month, verifies signed
Available formatting, and checks that an unknown write tool is rejected locally.
It prints status, not financial results:

```powershell
& 'C:\Program Files\Microsoft SDKs\Azure\CLI2\python.exe' tools/verify_ynab_readonly.py
```

Use `--backend official` only to explicitly test the optional OAuth route; it currently
reproduces the registration rejection above.

To verify the actual saved Codex registration rather than a separately supplied
launcher configuration:

```powershell
& 'C:\Program Files\Microsoft SDKs\Azure\CLI2\python.exe' tools/verify_ynab_readonly.py --registered
```

That registered-launcher live check passed December 10, 2026. The current chat's
tool catalog did not yet contain `home` immediately after registration; refresh the
MCP connection in Settings > MCP servers > Restart before the in-chat tool check.

## Advanced settings and legacy gateway

`HOME_MCP_YNAB_TIMEOUT_SECONDS` defaults to 180 (maximum 600).
`HOME_MCP_YNAB_BRIDGE_COMMAND` is a JSON argument array for a trusted replacement
stdio bridge, primarily for offline tests. Never accept configuration from tool
arguments or remote callers. stdout contains protocol messages only.

`HOME_MCP_YNAB_BACKEND` defaults to `local-api`. Setting `official` explicitly selects
the experimental OAuth bridge; no fallback switches authentication automatically.

## Sources and verification

- [YNAB MCP contract and access modes](https://api.ynab.com/#mcp-server)
- [YNAB connection and permission guide](https://support.ynab.com/en_us/mcp-S1wvNaXAMe)
- [mcp-remote OAuth bridge](https://github.com/punkpeye/mcp-remote)
- [Todoist API v1](https://developer.todoist.com/api/v1/)
- [Todoist OpenAPI specification](https://developer.todoist.com/openapi.json)

Public YNAB discovery verified December 10, 2026: resource `https://api.ynab.com/mcp`,
authorization server `https://app.ynab.com`, scope `mcp`, dynamic registration at
`https://app.ynab.com/oauth/register`, authorization-code/refresh grants and S256 PKCE.
The read/write permission choice happens at YNAB consent, not through a guessed scope.

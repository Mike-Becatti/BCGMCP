# Home Family PWA

Private, mobile-first family chat for the existing BCG Home MCP Server. This component
lives entirely under `apps/family-pwa` and preserves the repository's existing stdio
entry points.

## Direct task workflows (feature development)

The My routines and Home board screens browse canonical TaskView projections and
registered operation schemas directly, without invoking OpenAI. Task visibility,
assignment options, permitted actions and all connector effects remain authorized
by the shared dispatcher. UI controls are advisory. The PWA does not parse provider
payloads or infer identity from names, roles or labels.

`GET /api/tasks` and `/api/tasks/options` call the private `home/tasks/*` methods
with the opaque canonical context in reserved MCP metadata. Task changes use
`POST /api/task-proposals`: the shared broker prepares an immutable plan and returns
the canonical human review. Both direct UI actions and prepared chat actions render
all review fields, including existing target/checklist/item names. Confirmation
posts that review's binding SHA-256. Only canonical opaque evidence and the exact
original caller intent reach `tools/call`; effective provider payloads and evidence
never reach the browser. Flagged prepared tools never use static proposal APIs.

The PWA conversation database migrates additively from schema 2 to 3 for
`task_action_ui`, containing only owner-bound UI caches and duplicate-submission
state. The separate canonical database owns proposal claim, execution, outcomes and
audit. A local submitted row becomes ambiguous after restart and cannot execute
again. Canonical status reconciles receipts, including a success whose local write
failed; unknown outcomes are never retried automatically. Recent actions remain
available after refreshing the page. Canonical rejection maps to local cancellation.

All task APIs require the same application session and production signed ingress;
state-changing routes also require the same-origin CSRF header. The read-only
deployment profile refuses task write/options APIs. No generated API client is
used: the browser's small fetch adapter is handwritten. A future feature rollout
must back up the existing complete recovery set and rehearse canonical and PWA
schema upgrades before replacing the clean running baseline. These source features
are not activated by the schema-7 account-onboarding procedure.

## Security boundary

- The only production user ingress is Tailscale Serve HTTPS. The sidecar forwards over
  an internal Docker network to a dedicated signing proxy; the app has no host-published
  port and is reachable only from that proxy on a second internal network.
- Tailscale Serve strips spoofed `Tailscale-User-*` headers. The proxy strips them again,
  maps the verified Tailscale login to the explicit subject/login pair in the canonical
  policy, and replaces any caller-supplied assertion with a fresh, one-request canonical
  `X-BCGMCP-Ingress-Assertion`. The assertion binds method, normalized path, raw query,
  public Host, deployment, family profile, origin, issuer, identity, nonce, and expiry.
- Every production HTTP request, including health and static assets, must consume a valid
  assertion before application logic. The canonical application session remains required
  after the preapproved-email one-time-code flow and is bound to the same verified
  Tailscale subject. A cookie, code, raw header, or assertion is insufficient by itself.
- Production identity, sessions, authorization, and security audit events are delegated
  to the canonical Family Identity & Permissions `SecurityKernel` adapter. Production
  requires both canonical PWA and dispatcher factories plus an explicit shared security
  database path, and refuses to start with the component's development JSON adapter.
- YNAB tool names are rejected by policy, omitted from model tools, and rejected again
  by the MCP client. Never add `ynab_*` rules to family configuration.
- The canonical server-owned `ToolSecurityDescriptor.action` determines whether a tool
  is a read or write. Catalog annotations such as `readOnlyHint` are never authorization.
  Unknown or missing descriptors are denied. The canonical immutable proposal and exact
  arguments must be confirmed by the same user before a single atomic execution claim.
- Context envelopes and proposal evidence are non-empty opaque strings carried only in
  reserved MCP `_meta` keys. The PWA atomically marks its local row submitted to suppress
  duplicate UI requests; only the shared dispatcher may claim the canonical proposal,
  mark it executing, dispatch a connector, or record its authoritative outcome.
- The OpenAI key and upstream service credentials stay in the server container and are
  never returned to the browser.
- Login-code requests only enqueue canonical SQLite outbox work. The web app and its MCP
  child never receive the email provider configuration or AgentMail key. A separate,
  least-privilege worker is the only process that can deliver email. It mounts only a
  purpose-specific delivery database/key, an approved-recipient file, and the AgentMail
  key; it cannot read the canonical identity database, policy, or context-signing key.
- The email worker has only an internal Docker network and cannot resolve or connect to
  the app, ingress proxy, Tailscale sidecar, host PWA port, tailnet, or Internet. A
  secretless proxy on a distinct egress network permits only HTTPS CONNECT to the fixed
  AgentMail API hostname and rejects private, loopback, link-local, reserved, and
  Tailscale-CGNAT DNS answers.
- The service worker caches only application shell resources, never `/api` or health data.

The application-layer YNAB denial is in place now. A separate, coordinated core-server
contract uses `HOME_MCP_PROFILE=family` to omit YNAB at MCP startup for defense in depth.
The PWA's subprocess launcher forces that value instead of inheriting the host profile.
The shared `home_mcp_server` package remains owned by the core workstream.

## Local development

### Bounded read-only chat test on an existing deployment

Keep the existing login-only services running until canonical item visibility,
the matching VIEW-only policy version, and the intended OpenAI project are reviewed.
Do not rerun bootstrap or replace the active data generation. The additive
`deploy/compose.chat-readonly.yaml` overlay is used with `compose.login.yaml` to
replace only `app`, preserving ingress, Tailscale state, databases and session history.
It grants no authority: canonical dispatcher authorization still applies, and this
rollout additionally permits only `todoist_list_daily_routines` with canonical VIEW
action. Snapshot/collaborator tools, writes, Trello and YNAB are excluded from the model.

`config/read-only-policy.example.json` is a synthetic schema/compatibility draft,
illustrating own-task access for both example users and a reserved non-app person
label. It is not the household's selected visibility policy and must not replace
existing real memberships, IDs or mappings. It retains both runtime VIEW descriptors
for exact registry equality but grants only task listing, constrained to the locked
collection and real item ownership. Never infer person-label bindings from email,
role or display name. Deployment needs the explicitly approved scope and trusted
label directory supplied through the canonical security contract.

Run `deploy/prepare-readonly-chat.py --reuse-existing-locked-todoist` from the repository
with its root on `PYTHONPATH` to copy the existing owner-configured Todoist token into
ignored `config/todoist_api_token.txt`. It validates and preserves the same locked
project, writes owner-read/SYSTEM-full read-only ACLs, refuses rotation, and makes no
network call. Only the MCP child receives the token in its allowlisted environment;
the parent Compose environment carries the secret file path. No full root `.env`
is injected into a container.

The deployment owner must obtain the OpenAI project key from the account they explicitly chose. The
agent must not inspect or reuse keys in a different currently signed-in browser
account. Copy the intended key, then run `deploy/save-openai-key.ps1`; it reads the
clipboard in memory, refuses overwrite, verifies Git ignore/untracked state, saves
only `config/openai_api_key.txt` with owner-read/SYSTEM-full ACLs and read-only
attribute, then clears the clipboard. Never paste a key into chat, arguments,
environment variables or terminal history. Saving does not validate billing or
model access and makes no API request.

The existing `OPENAI_MODEL=gpt-5.4-mini` is preserved, not upgraded automatically.
The test overlay limits each turn to 3 model requests, each request to 1,024 output
tokens (including reasoning), 32,000 serialized request bytes and a 30-second wall
timeout. It disables SDK retries and parallel tool calls, sets `store=false`, rejects
overlapping chat/confirmation requests with HTTP 429, and caps all attempted model
requests at 12 per app process, including failures/timeouts. That process budget
resets on restart and is not an account-wide billing limit. Oversized conversation
history or tool results fail before another model request. No incomplete model
response can dispatch a tool. Live account/model availability and per-item Todoist
visibility must still be verified before switching the running app.

Request controls follow the official [Responses API reference](https://developers.openai.com/api/reference/resources/responses/methods/create)
and [Python SDK retry/timeout controls](https://github.com/openai/openai-python#retries),
checked December 12, 2026. The input bound is serialized UTF-8 bytes, not a token
estimate; `max_output_tokens` is the API-enforced output and reasoning token limit.

Requirements: Python 3.12+, Node.js 24+, and the existing repository dependencies.

The feature security dependency closure pins `cryptography==51.0.1`, `cffi==2.1.1`
and `pycparser==2.23`. Canonical encrypted-plan code is owned by the shared security
package and imports crypto lazily; this PWA only supplies its installed runtime.
No additional production key or worker secret mount is needed. The owner-only root
installation remains governed by its separate optional extra.

Regenerate the backend lock from the repository root using a **project-local**
CPython 3.12 environment; never install into Azure CLI or system Python:

```powershell
python -m venv apps/family-pwa/backend/.venv
apps/family-pwa/backend/.venv/Scripts/python -m pip install --require-hashes -r apps/family-pwa/backend/requirements-tools.lock
python apps/family-pwa/deploy/lock_backend.py
apps/family-pwa/backend/.venv/Scripts/python -m pip install --require-hashes -r apps/family-pwa/backend/requirements.lock
apps/family-pwa/backend/.venv/Scripts/python -m pip check
```

The pinned `uv==0.13.15` generator resolves universally for Python 3.12 and includes
distribution hashes for Windows and Linux. It preserves existing runtime versions;
the Linux-only `uvloop==0.24.0` completes the already-declared `uvicorn[standard]`
extra that a Windows-only resolution omitted. Generator configuration and cache
are local; private indexes or ambient service credentials are not inherited.
See [uv lock generation](https://docs.astral.sh/uv/pip/compile/),
[cryptography release notes](https://cryptography.io/en/latest/changelog/) and the
[exact release](https://pypi.org/project/cryptography/51.0.1/). On December 12, 2026,
official release metadata showed no yanked artifacts for the three new pins and
the OSV query returned no matches for the 32-package closure; these are dated
checks, not a guarantee against future disclosures. The lock installs and standard
AESGCM/HKDF synthetic checks must pass on both supported runtime platforms before
a feature image is deployed.

1. Copy `config/dev-users.example.json` to `config/dev-users.json` and replace the sample
   login. This adapter is intentionally restricted to development and test environments.
2. Create a Python virtual environment and install the backend:

   ```powershell
   python -m venv backend/.venv
   backend/.venv/Scripts/python -m pip install -e "backend[test]" -e ../..
   ```

3. Set development configuration. Do not paste real keys into source files:

   ```powershell
   $env:HOME_PWA_ENV = 'development'
   $env:HOME_MCP_PROFILE = 'family'
   $env:HOME_PWA_USERS_FILE = (Resolve-Path 'config/dev-users.json')
   $env:HOME_PWA_DATA_DIR = (Join-Path $PWD 'data')
   $env:OPENAI_API_KEY = '<local-development-key>'
   backend/.venv/Scripts/uvicorn family_pwa.main:create_app --factory --reload --port 8000
   ```

4. In another terminal, install and run the UI:

   ```powershell
   Set-Location frontend
   pnpm install --frozen-lockfile
   $env:VITE_DEV_USER = '<the-login-in-dev-users.json>'
   pnpm run dev
   ```

The development adapter accepts `X-Dev-User` only in `development` or `test`. Production
requires `HOME_PWA_SECURITY_FACTORY=module:function`; that factory must return the adapter
over the canonical immutable `RequestContext`, context envelope, server-owned descriptors,
proposal lifecycle, authorization decisions, and audit sink. The example JSON uses exact
tool/action descriptors and intentionally rejects wildcards and every `ynab_*` name.

Production is intentionally fail-closed until the canonical providers and shared
dispatcher verification are configured. The published factories are:

- `HOME_PWA_SECURITY_FACTORY=home_mcp_server.security.factories:create_pwa_security_gateway`
- `HOME_MCP_SECURITY_FACTORY=home_mcp_server.security.factories:create_mcp_security_runtime`

Neither has a production development fallback.

Passwordless login enqueues a local canonical challenge/outbox record and returns the same
generic response for approved and unknown addresses without waiting for a provider. The
isolated `email-worker` loads the production-ready AgentMail provider, fixed inbox,
ten-second timeout, and read-only inbox-scoped key. It receives no OpenAI, connector, PWA
conversation, or financial credentials. Each delivery is claimed once; failed or
ambiguous dispatch invalidates the challenge and is never automatically retried. The
non-networked `delivery-reconciler` copies terminal delivery outcomes into canonical
security state and never receives AgentMail or connector credentials. The bundled
synthetic recorder remains restricted to tests/development. Login creates a
Secure, HttpOnly, SameSite=Strict `home_mcp_session` cookie; logout revokes the canonical
server-side session before clearing the cookie.

The canonical provider uses a separate security-owned SQLite database configured by
`HOME_MCP_SECURITY_DATABASE`. In production Compose it is mounted at
`/security/security.sqlite3` and shared by the PWA process and its MCP subprocess. Its
schema and migrations belong to the Identity & Permissions workstream. The operations
job snapshots it together with the distinct delivery database and PWA conversation
database so recovery never mixes identity, delivery, and UI state from different sets.

The app and reconciler mount the delivery database at `/delivery/delivery.sqlite3` and
its separate read-only key at `/run/secrets/home-mcp-delivery-key`. The outbound worker
mounts the same delivery volume at `/security`, but has no mount that contains
`security.sqlite3`. The delivery key must differ byte-for-byte from the context key.

All production processes mount the separate activation volume read-only. Before opening
SQLite, the image startup wrapper verifies `/activation/current.json` and its durable
generation record. The signed marker binds one generation, the exact relative paths, and
the sanitized origin digest/size for all three databases. The app verifies both
context-key and delivery-key HMAC domains plus all three databases; the reconciler
verifies canonical and delivery state; the worker verifies only the delivery-domain
signature and delivery files, so it still has no canonical database mount. Mutable
working copies can evolve normally after activation, while read-only origin copies retain
the evidence bound by the marker.

`HOME_PWA_ACTIVATION_MARKER` is mandatory in Compose. If the configured marker is
missing, deleted, unreadable, or fails either required authentication domain, app,
worker, reconciler, backup, and their healthchecks terminate; they never fall back to
legacy base paths. Fresh empty deployments use the explicit operations-only
`bootstrap-activation` service below. Existing non-empty deployments must enter the
generation model through a verified backup/restore, not bootstrap.

Production also mounts the canonical JSON policy at `/security/policy.json` and a
read-only context-signing key of at least 32 bytes at
`/run/secrets/security_context_key`. The corresponding variables are
`HOME_MCP_SECURITY_POLICY_FILE` and `HOME_MCP_SECURITY_CONTEXT_KEY_FILE`.

Trusted ingress additionally requires an explicit deployment ID and a separate read-only
key ring at `/run/secrets/home-mcp-ingress-keyring.json`. The key ring contains one active
signing-key ID, a binding key, and one or more base64url HMAC keys of at least 32 random
bytes. Every ingress key must differ from the context, delivery, backup, AgentMail, and
Tailscale credentials. Only the signing proxy and PWA verifier mount this key ring; the
MCP child, worker, reconciler, Tailscale sidecar, and operations jobs never receive it.

## Docker Compose

For the explicit production login test, use `deploy/compose.login.yaml` instead of the
full chat stack. It sets `HOME_PWA_MODE=login-only`, preserves canonical ingress,
one-time-code/session/cookie/CSRF behavior, and disables chat, action and conversation
APIs. It neither constructs a model/MCP client nor loads model credentials. The signed-in
screen reports that chat and task tools are unavailable. Its app network is internal-only;
there are no OpenAI/connector credentials or email worker/reconciler services in this file.

Both canonical member mappings must validate before startup; login-only never bypasses
an incomplete policy. After approved fresh-state inspection/bootstrap and mapping review:

```powershell
docker compose -f deploy/compose.login.yaml --profile operations run --rm bootstrap-activation
docker compose -f deploy/compose.login.yaml up --build --no-deps -d app ingress-proxy
```

This uses the existing `home-family-pwa` project and persistent volumes and attaches ingress
to the already-enrolled sidecar's private network. Do not remove the sidecar as an orphan
or run `down`. Configure automatic login delivery separately as described below.
Fresh bootstrap refuses old,
partial or non-empty state; never run it to overwrite an existing deployment.

Normal login delivery uses `compose.delivery.yaml` plus `compose.delivery-auto.yaml`:

```powershell
docker compose --env-file deploy/.env -f deploy/compose.delivery.yaml -f deploy/compose.delivery-auto.yaml --profile delivery up -d --no-deps --no-build email-worker delivery-reconciler
```

The existing fixed-origin proxy must already be healthy. This starts only the continuous
isolated worker and network-disabled reconciler; it does not restart app, ingress or
Tailscale. Both use the reviewed schema-compatible image and non-HTTP health checks.
The worker receives the permanent read-only `config/home-mcp-delivery-recipients.json`
containing exactly the two preapproved recipients. It has no canonical DB/context key,
policy, app data or model/connector credentials. The reconciler has no email credential
or network. Preserve this separation when changing deployment configuration.

Each approved user connects through their own Tailscale identity, submits their own
approved email address, and receives the code automatically. They do not need to notify
an operator or obtain separate chat approval for each send. Keep that browser page open
for the matching code-entry challenge. Canonical identity matching, non-enumerating
responses, cooldown/rate limits and expiration still apply. A user cannot request mail
to an arbitrary address. Expired/terminal rows are not resent, and a dispatched failed or
ambiguous delivery is never automatically retried. A new user-requested challenge follows
the normal canonical policy. Provider acceptance does not establish inbox receipt.

The base `compose.delivery.yaml` alone remains a one-batch operational mode for explicit
diagnosis; it is not the normal login workflow. Never replace a user's browser request
with a duplicate direct API request. Preserve outcome metadata without exposing codes.

From `apps/family-pwa`:

1. Write the OpenAI project service-account key to `config/openai_api_key.txt`.
2. Copy `deploy/.env.example` to `deploy/.env` and set the locked family Todoist
   credentials. Compose explicitly injects only the listed Todoist/model values, rather
   than the whole file. AgentMail configuration belongs only to the isolated worker; do
   not put it in `.env` or use the synthetic test provider in production.
3. Provision `config/security-policy.json` through the Identity & Permissions workflow.
   Through an approved secret-management process, create distinct files
   `config/security_context_key.bin` and `config/home-mcp-delivery-key`, each containing
   at least 32 random bytes. They must not match.
   Each active member must also have an explicit `tailscale_subject` and
   `tailscale_login`; these are not inferred from the code-delivery email address.
4. Copy `config/home-mcp-delivery-recipients.example.json` to the ignored
   `config/home-mcp-delivery-recipients.json`, replace the examples with only the exact
   currently approved household login addresses, and make the file read-only. Store the
   approved inbox-scoped AgentMail key alone in `config/home-mcp-agentmail-api-key`.
   Set the approved non-secret sender inbox as `HOME_MCP_AGENTMAIL_INBOX_ID` in ignored
   `deploy/.env`; the worker fixes that value at startup.
   Never commit these files or copy keys/addresses into `.env`, policy, logs, or images.
5. Copy `config/home-mcp-ingress-keyring.example.json` to the ignored
   `config/home-mcp-ingress-keyring.json`, replace every synthetic value through the
   approved secret-management process, and mount it read-only. Put a stable, non-secret
   deployment ID and a non-sensitive Tailscale hostname in ignored `deploy/.env`.
6. Do not create a Tailscale auth key or join the sidecar yet. At action time, obtain
   owner approval for the exact persistent node credential, tag/grant change, hostname,
   and HTTPS/Certificate Transparency disclosure. Store the approved credential only in
   ignored `config/tailscale-auth-key`.
7. On a fresh deployment only, create the empty databases and initial signed generation.
   This command is network-disabled and the bootstrap flag is default-off everywhere
   else. It refuses partial or non-empty legacy state:

   ```powershell
   docker compose -f deploy/compose.yaml --profile operations run --rm bootstrap-activation
   ```

8. After the Tailscale approval gate is satisfied, start the private stack and verify:

   ```powershell
   docker compose -f deploy/compose.yaml up --build -d
   docker compose -f deploy/compose.yaml ps
   ```

No service publishes the PWA port to the host. Open only the HTTPS URL reported by
Tailscale Serve from an authorized tailnet user device. The app, proxy, sidecar, worker,
and reconciler use non-HTTP container healthchecks; no healthcheck mints or reuses an
ingress assertion. These checks do not send email or make paid/OpenAI/connector calls.
Monitor redacted terminal outcomes separately. Never copy the AgentMail key into the
app/reconciler service, MCP environment, `.env`, policy, database, or logs.

## Tailscale Serve

Compose builds from the official `ghcr.io/tailscale/tailscale:v1.106.4` image pinned by
multi-platform manifest digest and adds a static Go JSON health checker. Its Go builder
is also digest-pinned. The checker requires a running backend, exactly HTTPS 443,
exactly `/` forwarding to `http://ingress-proxy:8081`, and no enabled Funnel destination.
Compose mounts `deploy/tailscale/` as the Serve configuration directory.
Serve terminates HTTPS on 443 and forwards only to `ingress-proxy:8081`; Funnel is absent.
The named `tailscale_state` volume preserves node identity across restarts. The sidecar
has its own control-plane egress network and shares only the internal ingress network with
the signing proxy.

The following official guidance was revalidated on 2026-12-11:

- Docker parameters, persistent `TS_STATE_DIR`, directory-mounted `TS_SERVE_CONFIG`, and
  container health semantics: https://tailscale.com/docs/features/containers/docker/docker-params
- Serve identity-header injection and spoof stripping:
  https://tailscale.com/docs/features/tailscale-serve
- HTTPS, MagicDNS, and Certificate Transparency disclosure:
  https://tailscale.com/docs/how-to/set-up-https-certificates
- Official v1.106.4 GHCR manifest digest:
  https://github.com/tailscale/tailscale/pkgs/container/tailscale

Restrict the node and TCP 443 destination to the intended family identities with tailnet
grants. Never enable Tailscale Funnel. The actual hostname, credential, HTTPS enablement,
and grant change are live tailnet mutations and require fresh action-time approval.

The Docker-ready network drill uses only synthetic app/ingress/Tailscale peers and no
credentials or data volumes. It proves the worker network cannot resolve or connect to
those peers, their direct bridge addresses, the host PWA port, or `100.64.0.1:443`, then
optionally checks that the worker can reach the allowlisted email proxy path. The default
drill makes no AgentMail connection. It retains its synthetic project for inspection:

```powershell
./deploy/run-network-isolation-drill.ps1 `
  -SyntheticDisposableEnvironment `
  -AllowImageBuildsAndPulls
```

Add `-AllowExternalAgentMailConnectivityCheck` only when that optional TLS connection is
approved. It sends no email and mounts no API key.

The local synthetic publication drill uses `compose.crash-drill.yaml` and public fixture
bytes from `prepare-crash-fixtures.py`, never production config. Prepare a new disposable
`home-pwa-synthetic-crash-fixtures` volume by running that script in the built image with
`HOME_PWA_ENV=test`, networking disabled, and the volume mounted at `/data`. Then run
`run-crash-durability-drill.ps1` with `-ComposeFile deploy/compose.crash-drill.yaml`,
`-RecoveryRoot /backups/crash-fixtures/backups`, `-BaselineRecoverySet recovery-baseline`,
`-CandidateRecoverySet recovery-candidate`, and `-SyntheticDisposableEnvironment`.
The drill injects process exit at 14 publication boundaries and remounts volumes in a fresh
container before verification and idempotent retry. It retains all volumes; it does not
simulate physical host power loss or disk-controller cache failure.

## Backups and restore

Stop or quiesce the app, email worker, and delivery reconciler, then create one
coordinated, HMAC-authenticated recovery set containing safe SQLite snapshots of the PWA
conversation database, canonical security database, and purpose-specific delivery
database:

```powershell
docker compose -f deploy/compose.yaml --profile operations run --rm backup
```

Provision `config/backup_hmac_key.bin` with at least 32 random bytes through an approved
secret-management process. It is mounted read-only and must remain outside `backups/`.
The backup job enforces owner-only permissions in its Linux runtime and retains the newest
14 recovery sets by default. Copy the recovery sets to an encrypted, access-controlled
destination. A raw copy of any live SQLite file is not an acceptable backup.

Restore while the app, MCP child, worker, and reconciler are stopped. The operations
container mounts all three database volumes plus the activation volume; runtime services
mount activation read-only. A bounded printable reason is mandatory and is audited in
both security databases:

```powershell
docker compose -f deploy/compose.yaml --profile operations run --rm restore `
  /backups/recovery-YYYYMMDDTHHMMSSffffffZ `
  /data/family-pwa.sqlite3 `
  /security/security.sqlite3 `
  /delivery/delivery.sqlite3 `
  --reason "scheduled recovery drill"
```

The restore verifies the HMAC before per-file SHA-256 and SQLite integrity checks and
stages the canonical and delivery copies together, and invokes the canonical offline
sanitizer. Sanitation revokes all restored sessions, invalidates every unconsumed
challenge (including succeeded-but-unconsumed codes), cancels pending/claimed/executing
delivery, and writes matching restore markers plus a redacted audit event.

The sanitized files are copied into a deterministic, initially unreferenced generation
directory in each volume. Each has a read-only origin plus a mutable working copy. After
all six files and the signed durable generation record have been flushed, one atomic
replacement of `/activation/current.json` activates all three paths together. A crash
before that replacement leaves the previous marker and generation selected; a crash
afterward selects the complete new generation. Repeating the same restore cleans an
incomplete unreferenced generation, resumes a durable-but-unactivated generation, or
recognizes an already-active generation. Never delete the previous generation until the
new one has passed startup and recovery verification.

Restore only all three files from the same version-2 recovery set; older two-database
sets are intentionally rejected because they cannot establish delivery-state consistency.
PWA `submitted` rows remain conservative UI evidence and must be reconciled with
canonical proposal/audit and connector state before an owner retries work.
Perform a synthetic-key restore drill before relying on backups and after any schema or
deployment change.

When Docker is available, the prepared process-kill/remount/restart harness exercises
every durable boundary with two synthetic recovery sets and a separate Compose project
per boundary:

```powershell
./deploy/run-crash-durability-drill.ps1 `
  -BaselineRecoverySet recovery-SYNTHETIC-BASELINE `
  -CandidateRecoverySet recovery-SYNTHETIC-CANDIDATE `
  -SyntheticDisposableEnvironment
```

The drill injects exit 97 only when both `HOME_PWA_ENV=test` and the explicit drill flag
are present, remounts the named volumes in a new container, verifies one complete
generation, and reruns the restore idempotently. It intentionally retains the disposable
project volumes for inspection. Never point it at production recovery sets or projects.

## Proxmox migration

Use a small Linux VM with Docker Engine; Tailscale remains inside the same Compose stack:

1. Take and verify a final application backup.
2. Copy this repository checkout, `deploy/.env`, and server-side secrets to the VM
   through an encrypted administrative channel.
3. Start the unchanged Compose project (app, isolated email worker, and reconciler) and
   restore the coordinated database volumes.
4. Restore the persistent Tailscale state only through the approved migration procedure,
   or approve provisioning a replacement sidecar identity and grants.
5. Verify `/health/ready`, authenticated family identities, authorization denials,
   confirmation behavior, and negative LAN/public reachability before switching users.

## Health semantics

- `/health/live` and `/health/ready` remain user-visible diagnostics, but production
  requests to them require a fresh signed ingress assertion like every other HTTP path.
- Docker does not call those endpoints. The app's non-HTTP check verifies PID 1, the
  selected signed database generation, origin digests, and SQLite integrity.
- The worker/reconciler healthchecks inspect only process liveness and local SQLite/file
  prerequisites. They have no network probe and cannot attest that AgentMail is available
  or that a recent delivery succeeded. The provider is never loaded by `/health/ready` or
  the web request path.

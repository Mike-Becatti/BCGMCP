> For the current five-person setup, use [Connect the family Google calendar](family-google.md). The earlier setup notes below describe development stages.

# Windows Docker operator package

**Default is PREVIEW: no Docker action.** Actual local execution requires
`-Execute` and separately reviewed code/images/procedure. That flag grants no
permission: actual OS ownership, stopped writers, ACL/history, backup and Root
checks remain mandatory. Automated tests use only a fake engine and public files;
no real rollout or Google connection is claimed here.

This is an unbuilt packaging checkpoint, not a working Calendar connection or a
deployment change. The image's actual command contract is only
`python -s -B -m home_mcp_server.google_calendar_operator initialize|connect|refresh|reconnect|prepare-sharing|apply-sharing`.
Root operator implementation, protected volume provisioning and source activation
must be independently reviewed before use. Initialize explicitly invokes reviewed storage provisioning; filesystem-ready is not Google connected. Prepare-sharing produces metadata, not an applied policy. No readiness, policy apply, reconnect or activation command is supplied.

## Image and source

Build later from an exact reviewed clean Git archive, with its real commit and
archive SHA supplied as `SOURCE_REVISION` and `SOURCE_ARCHIVE_SHA256`. Do not build
the working tree. The Dockerfile allowlist excludes unreviewed files even inside
the Root namespace; update that list only after reviewing a new required module.
No credential/configuration files belong in the context.

The immutable parent is the previously verified local app index
`sha256:79e5e2a44bad3e7b76872c2d8ff05f427f321fc8d1e588b142bdaa96a809a6e2`,
whose Root source was built at `bd46430b783aa3fc8cba6b7c74850733045a19c0`.
Resolve and verify that exact local artifact, its platform/config IDs and inherited
dependency hashes before a build. The resulting operator source is a new selected
snapshot, not automatically that parent revision. Parent reuse provides existing
cryptography51.0.1, tzdata2026.6 and the pinned Linux timezone database. The reviewed
operator lock selects14 SDK distributions on CPython3.12; the inherited image has
other installed packages, so fourteen is not the total image package count.
There is no pip/apt upgrade or new default-family dependency group.

Runtime is UID0:GID10001 with no capabilities, no-new-privileges and a read-only
root. The entrypoint clears the parent's baked family/OpenAI/provider environment.
It does not start the app. `CMD []` means no automatic connect. No daemon, schedule,
health worker, Docker socket or extra framework is introduced.

## Fixed storage prerequisites

Three fixed distinct Linux named volumes are required; only explicit initialize may create missing labelled volumes; do not substitute Windows bind mounts and claim their mode bits are
the reviewed Linux protection boundary.

| Mount | Required contents and ownership |
| --- | --- |
| `/operator-private` | root:10001 parent0750; `operator.json`, `desktop-client.json`, `connection.json` in the actual protected-reader profile; `tokens/`0700 and token/lock files0600 |
| `/operator-key` (RW only for initialize; otherwise RO) | root:10001 parent0750; `token-key`0440, exactly32 raw bytes, independent of the token volume |
| `/source-read` (RO for prepare-sharing; otherwise RW) | root:10001 directories0750; `specs.json` and versioned `access/` files in the approved0440 reader profile |

The private and key volumes must be absent from every family service. A later
reviewed family overlay mounts the **whole source directory RO**, using
`/source-read/specs.json` and `/source-read/access`. Do not bind only the mutable
registry file: atomic replacement needs directory visibility. No family overlay
or source flag is enabled here. Never place private policy candidates or client
registration material in that shared volume.

Fresh named volumes can inherit image mountpoint ownership through normal Docker
copy-up. Existing mismatches must fail closed, not trigger recursive repair or a
capability increase. Actual metadata and mount isolation still need native proof.
External-volume declarations prevent Compose from silently provisioning them;
the launcher checks names, local driver, no driver options and exact namespace/role labels before a run. Neither is a transaction against
concurrent Docker-administrator changes.

AES-GCM protects token-file contents. A separate client JSON, a named volume or a
Base64 bearer file is not thereby encrypted. The independent KEK and private
account data must remain outside family mounts; host/Docker administrators remain
trusted. No actual client JSON, key or credential value was imported, created or displayed during packaging. Future explicit initialize invokes the reviewed protected provisioning procedure; native Windows input compatibility remains a separate prerequisite.

## Launcher status and callback

The launcher requires existing PowerShell7. `Invoke-GoogleOperator.ps1 -Preview` validates command/image/volume names and emits
metadata-only argument arrays without calling Docker or reading file contents; input-taking commands still validate host path/ACL metadata.
Use the independently reviewed immutable operator image reference, not the parent
app image or a floating tag. The launcher uses a fixed local Docker Desktop Linux
engine pipe, a clean Docker configuration directory and a sanitized environment;
it never inherits remote contexts, provider variables or registry credentials.
For Compose calls only, its temporary credential-free Docker configuration contains
one `cliPluginsExtraDirs` entry: the physical `resources/cli-plugins` sibling of
the resolved `resources/bin/docker.exe`. The exact `docker-compose.exe` leaf and
both executable ancestries must exist without reparse points; missing or mismatched
installation metadata fails before a process starts. No ambient Docker config is
copied, and the task-created config file is removed during local cleanup.

Refresh has no published port or listener. It requires an already built local
image and existing protected volumes. The Root protected loader must reject
missing/unprovisioned files. Initialize, connect and prepare-sharing attach directly to the private human terminal.
Refresh has no TTY, interactive stdin or human-console guard: it can be invoked by
a later approved noninteractive job, but no schedule is installed here. Both disable
Docker logging. Refresh concurrently drains stdout/stderr, retaining at most4096
UTF16 characters per stream and discarding overflow. Only exit0 plus the exact
single success line `access_published_activation_not_verified` and empty stderr
can emit that fixed status. Unknown output, stderr, overflow or failure emits only
the wrapper's fixed failure; raw output is discarded. No connected/verified claim
or automatic retry follows. Metadata preflight output is separately bounded.
An uncertain interrupted operation needs canonical-state inspection by the real
operator before another request.

For connect, the actual reviewed Root command may show its authorization URL once
in that private terminal; the person opens it in their own browser and performs
consent manually. This intentional local interface is not chat/model output.
There is no browser IPC, output parser or automatic browser launch. Do not copy
the authorization URL, callback code, tokens or client secret into chat. Do not
enable a terminal transcript, crash-local capture or SDK DEBUG logging. Do not run
the actual launcher through an agent/model tool. Redirected terminal streams fail
before Docker preflight for initialize/connect/prepare-sharing; refresh permits redirected streams. Preview
is safe for public synthetic validation. Actual
operator execution remains foreground until it exits; Root owns callback/provider
bounds. The wrapper does not detach a timed-out container or retry it. Exact
Root prompts and statuses are pinned to frozen reviewed operator R2; no
credential result is serialized or parsed by this wrapper.

The fixed connect mapping is HOST `127.0.0.1:8765` to container port8765. The
actual callback uses explicit contained `0.0.0.0` mode while retaining the external
redirect `http://127.0.0.1:8765/oauth/callback`, exact Host/path/state and PKCE.
Bind/publish before begin; no dynamic fallback. Browser and Docker must be on the
same Windows host. Refresh never inherits these ports. With Compose, use only
`run --rm --no-deps`; connect additionally needs `--service-ports`. Use an explicit
nonsecret operator metadata env file; never resolve this template with the actual
family deployment env file or an implicitly discovered `.env`. Do not use
`up`, `down`, host networking or a tailnet/public callback. Docker mapping remains
unverified, and connecting Google still requires the separate setup release.

The direct bridge route is a proposed one-shot operator profile, not proof of
approved Google egress. Existing email proxy and family ingress are not reused.
No live route, firewall, certificate or account acceptance is established.

## Policy and release boundaries

The existing public Compose templates single-file-bind the policy into app,
signer and reconciler. A later approved atomic Windows policy publication must
recreate those consumers to rebind the selected file; restart alone is not a
mount-refresh proof. Retain the reviewed coordinated3DB backup/activation/history
protocol and expected-old-hash/Windows-ACL publication mechanism. Private Google
operator mounts never include the canonical database, context key or delivery key.
Actual canonical startup/seed is UID10001 through public authority, not root
operator writes or fresh bootstrap. Policy changes deliberately revoke sessions.

Current last-verified deployment is c956/image4ca, not this source snapshot.
No builds, containers, volume creation, services, policy/session/role/grant/flags,
keys, provider calls or actual deployment configuration were changed by this
checkpoint. Static/synthetic package checks are not native image/consent/phone
acceptance. Source RPC process retirement was rejected separately; no periodic
family restart, pin eviction or lifecycle automation is introduced.


## R3 command and input contract

| Command | Interaction/network | Private | Key | Source | Host inputs, all RO |
| --- | --- | --- | --- | --- | --- |
| initialize | private human TTY; network none; no ports | RW | RW | RW | policy and Desktop client JSON |
| connect | private human TTY; bridge; HOST1278765 only | RW | RO | RW | none |
| refresh | no TTY/stdin/ports; bridge | RW | RO | RW | none |
| prepare-sharing | private human TTY; network none; no ports | RW | RO | RO | policy and current managed manifest if present |

Use only a PRIVATE LOCAL PowerShell7 terminal, outside chat/model tools. Pass
`-PolicyFile` for initialize/prepare-sharing, `-ClientFile` only for initialize,
and `-ManagedFile` for prepare-sharing whenever a current deployed managed
manifest exists. Never select an unapplied candidate as current input. Fixed
container targets are `/operator-input/security-config.json`,
`/operator-input/desktop-client.json` and `/operator-input/calendar-managed.json`.
Private outputs remain `/operator-private/operator.json` and
`/operator-private/sharing-review.json`. No key/token host exchange is provided.

Input validation is METADATA ONLY: absolute physical fixed-drive leaf, no reparse
point in ancestry or target, protected ACL owned by the current user, SYSTEM or
trusted local Administrators, only explicit allowed ACEs for those identities,
and explicit current-user read access. Inherited, other or deny ACEs fail. The
launcher never opens/parses/prints input contents or chmods/chowns them. It
rechecks metadata before Docker opens RO single-file binds. Actual current-policy
selection comes from the trusted OS operator, not a path string or flag. NTFS
Linux mode/UID projections confer no authority. Host/Docker administrator races
and writes through the host are not prevented by a RO bind or this preflight.
Root performs its own bounded fixed-path parsing and protected Linux copying.

The three fixed names are `home-google-operator-private`,
`home-google-operator-key`, `home-source-reads`. They require local driver, no
options, and exactly `home.mcp.operator.namespace=home-google-operator-v1` plus
`home.mcp.operator.role=private|key|sources`, respectively. Only initialize may
create missing volumes. Existing unlabelled/foreign/ambiguous volumes fail with
NO adoption, deletion or recursive repair. Partial creations remain for deliberate
operator inspection; no automatic retry or cleanup. Labels are provenance
checks, not permission or cryptographic authority. Backend filesystem checks
remain mandatory. No actual volume/image/NAT/TTY acceptance is proved here.

Initialize success is `storage_initialized_connection_not_verified`.
Prepare success is `sharing_prepared_NOT_applied`, with numbered human
normal/private choices and default Hidden. No policy/registry/token apply follows.
Current packaging is unbuilt; native bootstrap compatibility, policy publication,
consumer recreation, manual reconnect and expired-pending recovery remain separate.

The validating launcher is the primary entry point. Compose is a declarative
configuration aid and cannot run Windows ACL/label preflights. Its prepare-sharing
service describes first setup without a managed manifest: if a current manifest
exists, use the launcher with `-ManagedFile`. Do not invoke Compose directly to
bypass these requirements. External volumes remain external; use explicit public
dummy env inputs for config tests, never real deploy.env or implicit .env.
All commands retain --rm/pull-never/log-none/read-only/cap-drop-ALL/nnp/env-i.
Private and key volumes remain absent from family mounts; a later approved family
source-directory RO mount is separate. No deployment or actual provisioning is
performed by the packaging tests.

## Stopped-window source initialization and opt-in family overlay

`python -m family_pwa.verified_start source-read-init` is a narrow normal-user
operation for a separately authorized STOPPED-family window. It first uses the
existing `apply_active_publication('app')` signed-generation selector. It then
requires Linux UID:GID10001:10001, family profile, the same canonical MCP factory
used by normal Root, Google read-only mode and a valid independent HA mode.
It requires an existing signed generation and three distinct existing selected
databases: canonical schema8 with complete history1..8, PWA3 with its public core
tables, and delivery1 with history1. The packaged public canonical/delivery
migration filename chains must also remain exactly8/1. Read-only SQLite checks
include existing WAL; they never use immutable mode, create a database or migrate.
Missing, old, future or inconsistent state fails before the actual runtime call.
This is not proof of a real deployment's current history, nor a migration helper.

The operation calls PUBLIC `load_family_runtime` with the actual canonical
factory and selected canonical database. Trusted closed handlers/bindings are
built before that factory; configured/runtime descriptor semantics and canonical
resolver equality are checked before Store construction. Normal canonical seed
performs an intended policy update and old-session revocation. Later source
connection/final object-identity checks still apply: a post-seed failure may leave
the MATCHING policy seeded and sessions revoked. All family consumers must remain
stopped on any failure; no assertion says every startup failure has zero DB effects.
No Root/security seam, PWA-only gateway seed or direct database writer is added.
The sole success line is `source_runtime_initialized_NOT_ready`: this is not a
claim of restarted services, available calendars or provider verification.

`deploy/compose.source-reads.yaml` is EXPLICIT opt-in, absent from the default
family stack. It requires independently reviewed immutable app and ingress image
references via HOME_PWA_SOURCE_APP_IMAGE / HOME_PWA_SOURCE_INGRESS_IMAGE; a future
wrapper must validate actual digests/revisions, not accept a floating tag. It adds
only app Google read-only mode and fixed `/source-read/specs.json` plus
`/source-read/access`, mounting the WHOLE external `home-source-reads` directory
RO. It does not set HA, other feature flags, menus, roles or permissions. Existing
HA mode is preserved. No private/key/exchange mount is added to family services.
Other existing commands, networks, security, database/activation mounts, worker,
reconciler and email/sidecar settings are preserved by merged-config tests.
No actual source flags or deployment configuration have been changed here.

The future Windows wrapper must physically quiesce all writers and use the
EXISTING signed backup on complete frozen copies, refusing unknown history.
Do not add a separate backup framework or reuse the schema7-to8 task upgrader.
After reviewed export/publication and this normal-user initialization, recreate
ALL policy single-file bind consumers: app, ingress-proxy and delivery-reconciler.
Restart alone does not rebind an atomically replaced host file. Start the delivery
worker only after the canonical seed succeeds; preserve unrelated services and
signed generation. Mixed base/candidate pairs stay stopped for deliberate exact
new-pair completion from retained validated exports, never automatic old-policy
or database rollback. Actual Windows orchestration/apply, coherent native volume
proof and real current-schema acceptance remain unimplemented/held in this slice.


## Read-only check and partial sharing primitives

The closed `verified_start source-read-check` operation uses the SAME signed app
publication selector, normal10001/canonical-family checks and current8/3/1 full
history preflight as initialization. It permits valid OLD Google-off mode and
never loads Root runtime/PWA gateway or seeds. It rejects canonical claimed/
executing proposals, local submitted actions and claimed/executing email through
aggregate-only read-only queries. Missing/inaccessible/WAL-SHM metadata stays
unavailable; no immutable/write fallback exists. Its success is only
`source_stores_checked_NOT_ready`. Run before downtime, then again after physical
quiescence in a future completed wrapper. Actual production history is UNKNOWN;
selected source or image version does not prove it.

The apply plan is networknone/noports/noTTY, keyRO/privateRW/sourceRW with current
policy/current managed RO and private host exchange RW. The only exchange files
are candidate-policy.json/candidate-managed.json. This shape does not itself
establish stopped services. The launcher contains an independent fresh selected
Docker metadata reader: exact project/roles, images, policy bind, fixed database
mounts, exited owned app/ingress/reconciler/worker and no other running RW data or
source mount/overlapping bind. No Config.Env/command/file contents are requested.
Ambiguous/multiple role/rollback identities, unsupported host-path translation,
unknown mounts or oversized inventory fail. No caller maintenance flag is accepted.
It is currently tested with FAKE Engine metadata only. The incomplete-apply barrier
still blocks execution even when that metadata would pass.

The sharing script currently contains ONLY publisher/library primitives. On public
Windows dummy files tests exercise private DACLs, single-link handle metadata,
bounded no-reparse readback, expected-old hashes, same-directory fresh stages,
flush-to-disk, atomic PER-FILE replacement, absent-only managed creation, retained
old/stage evidence, exact replay and partial-pair failure without rollback. These
are not filesystem CAS, pair atomicity, directory-durability/powerloss or real
protected-mount acceptance. The primitive JSON check is bounded/duplicate-rejecting
and closed at top level; FULL nested policy/manifest/compiler authority belongs to
Root's actual validated export, not the structural dummy fixtures or this helper.
Never call publisher functions directly as an alternative apply procedure.

A future completed wrapper must bind validated Root exports/current expected
policy and managed identity, independently verify stopped writers at each effect
boundary, use EXISTING normal10001 signed DB backup, preserve additional OS-protected
configuration/image/generation evidence honestly, publish the exact reviewed pair,
run source-read-init, and recreate ALL policy bind consumers. HMAC backup currently
covers three database snapshots ONLY, not the extra OS context. It must reuse the
same signed generation, with no new backup journal/service or policy-generation
mechanism. Unknown/mixed pairs remain stopped for deliberate exact-new-pair
completion from retained validated exports; no automated repair or DB/policy rollback.
NONE of this orchestration has been implemented or proved in this checkpoint.

Reconnect uses connect's private TTY/HOST1278765 plan. Root R4 is a separately
frozen text contract (manifest e0db24bd, source81430186), independently code-reviewed
per Chief; no runtime source import/composition proof is asserted in this checkpoint. Refresh now
filters ONLY fixed access-success or these exact rc0 neutral outcomes with empty
stderr and no overflow: expired_effect_reconciled_new_attempt_required and
expired_unpublished_reservation_burned_new_attempt_required. A neutral result means
state reconciliation with NO new credentials/provider operation; a new explicit
user command is needed. No automatic second operation follows. Apply's output
filter accepts ONLY sharing_exported_NOT_restarted, never those neutral statuses.
The floating Docker syntax directive was removed as an isolated one-line build
gate change; builtin frontend support still requires later actual build proof.


## Guarded workflow source (review required before real execution)

The Windows sharing command now has a fixed code path for check -> owned stop ->
check again -> existing signed backup -> Root export -> protected pair -> normal
source init -> recreate app/ingress/reconciler -> start same worker -> health and
mounted policy/generation readback. It accepts only explicit immutable image refs,
a protected EnvFile passed directly to fixed Compose files (never captured), the
fixed actual policy/current managed targets, and a private work directory. No
caller-supplied Compose files or maintenance permit are accepted. Default/Preview
(including Preview with Execute) returns data before Engine or filesystem effects.
Only the future approved local -Execute selects execution; it does not prove any
state or replace any check. Direct operator commands likewise default to plans.

Before downtime the actual existing read-enabled app-private/app-egress network
names and noninternal owned app-egress metadata must match. A login-only/internal
app is rejected, not silently widened. Existing direct Google HTTPS is preserved;
AgentMail's proxy is never broadened. This metadata gate is not DNS/TLS/provider
acceptance. New one-off check/init profiles have network none/no ports. Check's
DB directories are RO and its secrets are limited to existing context/delivery
verification keys, with scalar provider keys blanked. Init retains the required
family configuration but never makes a provider/model request. Build fallback is
removed from generated image overrides; existing approved cached images only.

All keys stay mounted in purpose-specific containers. Policy/managed/actual images
and copied activation marker are retained as private OS-protected evidence. The
existing backup uses the actual OLD app image and a fresh private destination;
its HMAC covers DB snapshots only. The wrapper does not claim that extra context
is HMAC-authenticated or that mere completion proves recovery/powerloss behavior.
Root full policy/manifest validation remains authoritative; host structural checks
are not a replacement. A mixed pair or any post-stop failure has no old-policy/DB
rollback or provider retry. Cleanup only attempts to stop freshly proven owned
roles; if Engine metadata is lost, stopped state cannot be guaranteed and must be
verified manually. Unknown rollback containers are never deleted or adopted.

Successful source execution returns only
sharing_services_healthy_sign_in_again_Google_unverified. This means observed
service image/health/sourceRO/policy-hash/same-generation checks, not genuine
login, Google data, route/certificate acceptance or user-interface validation.
Same-function fake tests exercise success and failed preflight/backup/export/
init/health paths; cryptographic checker/Root/backup effects remain doubles in
that cohort. Source checker/Root native proofs are separate. No live Execute was
run by the agent. The earlier partial-checkpoint descriptions above are retained
historical context; this section describes the subsequently wired source.

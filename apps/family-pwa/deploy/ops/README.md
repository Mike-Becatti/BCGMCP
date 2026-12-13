# Offline Linux and Proxmox operations package

This is preparation, not a deployment or a running backup schedule. Source reviewed:
BCGMCP `c956d002af8f0034eba889c15038b37fbafd4cba`, remote default `main` at
the same revision when this package was prepared. The package adds no dependency,
runtime service, permission, database, integration, account, or credential. It has
not connected to a Proxmox host or verified a target VM. Recheck the selected
release, host installation instructions and exact image availability at execution.

Use a dedicated Linux VM with Docker Engine and Compose v2 as the existing
portable deployment plan describes. Do not assume Docker-in-LXC works unchanged:
nesting, UID mappings, filesystem durability and device permissions need separate
host review. This package assumes ordinary rootful Linux Docker and image users
`10001:10001`; it does not configure Docker, Proxmox, rootless mappings or Windows.

## Ready, connected and verified mean different things

Copy `readiness.example.json` to an operator-owned, ignored file and replace the
deliberately invalid revision/image placeholders. Use generic host paths for your
target installation; never put credential values or a security-policy body in this
metadata document. The example is not deployable as supplied.
`image_digest` identifies the planned app image only; other role images and
commands must retain their separately reviewed immutable identities. It is not
permission to update the whole Compose project to one image or rebuild on startup.

```sh
python3 apps/family-pwa/deploy/ops/readiness.py /private/operator/operations.json
# On the actual Linux target, later, with explicit host access:
python3 apps/family-pwa/deploy/ops/readiness.py /private/operator/operations.json --check-files
```

The first command checks only the document. It can report `planned`, not connected.
`--check-files` performs lstat, POSIX permission and ACL-name checks on declared
paths; referenced files are never opened. It rejects missing files, symlinks in
the ancestry, writable ancestors, unsupported ACL metadata, broad file permissions
and unreadable UID/GID mappings. It cannot validate key entropy/distinctness,
credential validity, encrypted destination contents, signed marker authenticity,
the actual image, effective Docker mounts, provider access or live health.

`configured` means only the declared metadata and Linux file checks passed.
Connectivity and application verification always remain `not_checked` in this
utility. Disabled Calendar, Home Assistant and family finance remain `disabled`;
the checker rejects enabling them in this release. A provider file's existence
never means the provider is connected. A healthy process never proves that email
was delivered, an OpenAI model is available, or a Todoist/Trello operation works.
Use separately approved, redacted evidence to record connected and verified stages.

The checker is advisory operator tooling, not canonical authorization or a
replacement for effective Compose/security/publication validation. It never runs
Docker, a shell, HTTP, SQLite, email, a scheduler, or a provider.

## Target layout, permissions and isolation

- Keep source/image artifacts separate from private configuration, volume data,
  activation and backups. Do not bake secrets or personal policy into an image.
- Container database directories need the exact runtime owner `10001:10001`,
  private directory permissions (for example `0700`), writable backing storage
  and durable fsync/atomic rename support. Runtime activation mounts are read-only;
  only the reviewed offline publisher may write activation. Secret/policy files
  are regular, read-only mounts into their designated roles.
- Example Linux secret ownership: an operator-owned file with group `10001`, mode
  `0440`, in an operator-controlled non-writable-by-others ancestry. `0400` owned
  by UID `10001` is another layout. Review host-account/group access explicitly.
  Do not apply these examples blindly to existing files, expand ACLs, run recursive
  chown, or assume Windows owner/SYSTEM ACLs translate to Linux modes. Extended
  ACLs or rootless/user-namespace mappings require a separate review.
- The signed activation marker is a protocol artifact, not a secret key. Its
  native mode may retain owner write permission for offline publication. The
  application's activation volume is still read-only. Never edit its JSON.
- Keep backup HMAC material outside all backup storage. Context, delivery,
  backup and ingress key domains remain independent. Transfer/provisioning and
  in-memory distinctness checks require their own approved secret handling.
- App has no host-published port. Only persistent Tailscale Serve HTTPS 443 to
  `http://ingress-proxy:8081`, no Funnel, reaches the signing proxy. Every production
  HTTP request still needs canonical signed ingress; application sessions remain
  necessary. Do not use unsigned HTTP health probes or manufacture assertions.
- App and signing proxy use their private internal network. Email worker has only
  delivery DB/key, approved recipient file and AgentMail key on a disjoint private
  network, with only the fixed-origin egress proxy as its path out. It has no
  canonical DB/context key, app data, model or connector credentials. Reconciler
  has canonical+delivery inputs but `network_mode: none` and no provider key.
  Do not mount Docker's socket in any runtime role.

The example mount domains express boundaries, not permission grants. Verify actual
mount source/target/RW flags, no-new-privileges, dropped capabilities, read-only
root, network separation and immutable image IDs against the selected reviewed
Compose configuration before allowing startup. Keep effective configuration
private: do not publish raw Docker inspect/environment output.

## Current schema and image compatibility

| Store | Selected release history | Current version |
| --- | --- | --- |
| Canonical security | Ordered numbered SQL 0001 through 0008; no gaps | 8 |
| PWA | Empty fresh schema or supported version 2 to 3; arbitrary unversioned/older/future files are rejected | 3 |
| Isolated delivery | Independent delivery migration 0001 | 1 |
| Recovery set | HMAC manifest with all three stores | format 2 |

Canonical migrations 1–3 establish identity/policy history, 4 retains the retired
queue for upgrade compatibility, 5 isolates delivery and restore state, 6 adds
trusted-ingress binding, 7 adds task scopes/person mappings and 8 adds prepared
plans/directories. The older paragraph mentioning version 7 in the migration
README is historical; its appended version-8 section is the current chain.
PWA startup terminalizes interrupted submitted rows conservatively; it does not
establish that a provider write failed. Preserve terminal proposal/audit truth.

The routine release does not change these versions or policy/grants. A compatible
previous schema-8/PWA-3/delivery-1 image can be an app-only rollback if its exact
code/config was reviewed. Retain its immutable image locally. Never point a
schema-7/PWA-2 image at current working databases. Historical
`task_feature_maintenance.py` is specifically 7/2/1→8/3/1 with policy 4→5;
`chat_maintenance.py` and onboarding helpers also have historical preconditions.
They are not generic current-release migration/backup wrappers.

## Coordinated backup and restore

Reuse [the tracked backup/recovery instructions](../../README.md#backups-and-restore),
the [historical upgrade protocol](../TASK_FEATURE_MAINTENANCE.md), and the actual
`family_pwa.backup`, `family_pwa.restore`, `family_pwa.publication` and
`family_pwa.verified_start` authorities. Do not implement a second signature or
pointer format in an operator wrapper.

1. Record exact running image/OCI revision, schemas, policy and recipient hashes,
   generation, source/volume mappings and writer processes. Stop/quiesce app and
   its MCP child, email worker and reconciler. Check claimed/executing proposals,
   local submitted work and in-flight delivery; unresolved work needs canonical
   outcome reconciliation, never a blind retry. Preserve sidecar identity/state.
2. Freeze the complete three data directories and activation into protected,
   **writable scratch**, retaining WAL/SHM, generation working copies and origins.
   Source mounts stay read-only; verify source bytes did not change. Do not copy
   only `.sqlite3` or omit a nonempty WAL. Do not open mutable/live files immutable.
3. Use the exact **source-matching old image**, network none, with copied folders
   at the same internal `/data`, `/security`, `/delivery`, `/activation` paths.
   Invoke `python -m family_pwa.verified_start backup`. This resolves the signed
   active generation before the existing SQLite backup API snapshots all three
   stores. Mount `/backups` writable and only backup/context/delivery keys read-only;
   no model/email/connector keys. Do not assume the bare generic Compose backup's
   read-only source mounts handle a closed WAL-mode source on every platform.
4. Authenticate format-2 manifest HMAC, every file hash/size and SQLite integrity.
   Bind protected matching policy, recipients, exact old/new images and runtime
   provenance into the retained recovery record as the reviewed maintenance
   procedure does. The three-DB HMAC manifest alone does not contain these extra
   configuration files or all service images. The old-image path must work on
   actual copied data before any real schema upgrade.
5. Backup output is **plaintext authenticated data**: HMAC is not encryption.
   An encrypted, access-controlled off-host destination and independent recovery
   of its encryption credentials must be provisioned/reviewed before relying on
   it. Encryption/upload tooling is not chosen, installed or run by this package.
   Keep the HMAC and encryption keys outside backup storage and separate from
   each other; never place secrets in shell arguments/logs. Retention must not
   delete the only verified off-host recovery copy; existing local default is 14,
   minimum 2. No cleanup is authorized by these templates.
6. Rehearse restore on isolated copies first. Existing `python -m family_pwa.restore`
   requires recovery set, three absolute base destination paths, `--reason`,
   backup HMAC key, canonical context key, delivery key and activation marker.
   Use the source-matching image and the existing Compose restore role's network
   and credential isolation. It verifies snapshots before canonical staged
   sanitation and publishes a **new complete signed generation**. It revokes
   restored sessions, invalidates unused challenges, cancels stale delivery and
   terminalizes nonterminal proposals while preserving terminal outcomes.
7. All consumers must stay stopped until verified publication succeeds. Never
   sequentially replace service DB files, manually switch `current.json`, restore
   two stores only, downgrade working DBs or fresh-bootstrap over existing state.
   Keep the previous complete generation until independent recovery verification.
   A schema-changing rollback uses matching-old policy/recipients/image and all
   authenticated old snapshots through sanitation to a **new generation**, never
   old binaries against upgraded files.

SQLite backup snapshots are safe per-file, but cross-store coordination depends
on the operator quiesce/freeze protocol. Re-run a source-matching synthetic drill
after storage/schema/deployment changes. Process-kill/remount proof does not prove
physical power-loss/controller-cache durability or a real off-host disaster recovery.

## Migration to a Proxmox Linux VM: blocked execution checklist

The owner must supply/approve target Proxmox host and administrative access, VM
resources/storage/OS, backups destination/encryption/recovery access, exact release
image transfer, private configuration transfer channel and cutover window. Nothing
here creates a VM, connects SSH, grants Docker access or copies credentials/data.
Accurate host time and a reviewed time-sync configuration are prerequisites for
signed ingress, OTP expiry and server-derived routine days; this package changes
neither the clock nor timezone services.

Prepare and test the Linux layout and exact image offline first. Restore the final
coordinated recovery set into the stopped destination before consumers start.
Transfer private policy/recipients and keys only through the approved protected
channel; do not reconstruct identities from email/display names. Do not clone a
running Tailscale state directory or run two hosts with the same persistent node
identity. Decide between a controlled state migration and an explicitly approved
replacement enrollment; key creation, HTTPS/CT disclosure and any grants are
separate live actions. Never change tailnet policy automatically.

After approved cutover, verify process/publication health without HTTP, then real
tailnet DNS/strict TLS, canonical identity login/logout and authorized/denied task
visibility through normal user actions. Write confirmation remains separate. An
old source heartbeat, an image build or a successful VM boot is not deployment
acceptance. Keep the source host and authenticated rollback evidence until cutover
is independently verified; do not delete volumes or retained test artifacts.

## Health diagnosis and schedule templates

Non-HTTP checks already exist: app `python -m family_pwa.verified_start verify app`,
worker `verify email-worker`, reconciler `verify delivery-reconciler`; signer and
egress proxy have their own `--health` entry points. Use the configured healthcheck
for each actual role; do not replace a worker check with inherited app HTTP.
These checks establish local liveness/publication prerequisites only. They do not
show provider connectivity/delivery, current task truth or model affordability.
Inspect redacted stage/reason counts; never dump raw logs/DB rows/tokens/cookies.

The `.example` service/timer files are deliberately non-installable as a complete
solution: no Install section, service `ExecStart=/usr/bin/false`, no secret values,
and no service/schedule has been installed. The proposed UTC window is a placeholder,
not a request to create an automation. A later reviewed site wrapper must handle
exclusive maintenance, quiesce, WAL-aware frozen copies, old-image authenticated
backup, encryption, off-host verification, restart/recovery and failure alerts.
Do not replace the fail-closed service with a bare unquiesced backup invocation.

## Local synthetic checks

```sh
python3 -m unittest discover -s apps/family-pwa/deploy/ops -p test_readiness.py
```

This discovers only this new single test file, never root/held tests. Public fixture
checks validate boundary metadata, failure behavior and no secret reads/network.
Existing recovery tests can separately be selected explicitly for a synthetic
restore/sanitation/tamper check. This package does not assert target Linux filesystem,
Proxmox, encryption, scheduler, network or live restore success from Windows tests.
Calendar/HA remain OFF, with no active source, grant or extra database in the recovery
set. Adding one needs a separately reviewed schema/ownership/recovery contract.

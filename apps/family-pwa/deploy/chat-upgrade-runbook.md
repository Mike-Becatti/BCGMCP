# Existing login deployment to bounded read-only chat

Status: prepared plan; no production upgrade, policy change or backup is performed
by this document. Do not run fresh bootstrap, delete volumes, remove orphans or
restart the Tailscale sidecar. Commands below assume the existing
`home-family-pwa` Compose project and Docker `desktop-linux` context.

## Gates and preserved state

Before maintenance, require the approved task visibility choice and exact trusted
person-label bindings, final shared migration/filter review, and the explicitly
chosen OpenAI account's protected key. The synthetic own-only example is not an
approval for household policy. Retain the reviewed `gpt-5.4-mini` configuration;
do not infer model access or change models based on the browser's other account.

Record the actual running app image ID, proposed image ID, policy version/hash,
activation generation and canonical/PWA/delivery schema versions. Read metadata
only. Keep a protected ignored copy of the old policy and its backup-key HMAC,
alongside the three-database recovery set; never store the key in backup storage.
Retain the old image by ID. Preserve all principals, memberships, roles, ingress
mappings, audit/proposal/conversation history and existing node state. Higher
policy versions can revoke sessions; that is the canonical behavior, not a reason
to weaken session checks.

## Ordered maintenance

1. Recheck app/ingress/sidecar health, both prior test sessions revoked, no pending
   delivery/proposal execution. Stop continuous email-worker and delivery-reconciler
   cleanly and verify they exited; completed one-shot containers stay preserved. If
   anything is executing or ambiguous, stop and resolve its disposition first.
2. After the final rollout gate is satisfied, stop **only app** gracefully. Keep
   ingress, the fixed-origin email proxy and Tailscale running; users receive maintenance failure instead of
   making writes during snapshots. Keep email workers/reconcilers stopped. Check
   that no remaining process can write any of the three active databases.
3. **Do not run old-image backup directly against read-only WAL-mode service
   volumes.** The exact retained schema-6 image's publication/SQLite read-only
   opening fails when WAL-mode DB headers have no WAL/SHM sidecars. Do not work
   around that by adding `immutable=1` to a live/mutable database or ignoring WAL.
   Instead, after every writer has exited, mount all three source volumes and
   activation volume read-only in a one-shot `network_mode:none` copy/backup
   process. Copy each complete frozen database directory and activation directory
   into a new protected writable scratch volume, preserving relative generation
   paths, origins, marker/history and **all existing WAL/SHM files**. Do not copy
   just the `.sqlite3` files when any WAL exists. Record and compare source file
   digests before/after copying to prove that the frozen recovery set did not
   change. If writers cannot be proven stopped, files change, or a hot rollback
   journal/unknown recovery state is present, stop; do not proceed by assumption.
   Scratch must be accessible only to the dedicated backup UID, with directories
   mode 0700 and files mode 0600; it must never be mounted into app or a worker.
4. In that protected writable scratch, run the **old running image** with
   `python -m family_pwa.verified_start backup`, pointing the three base DB paths
   and activation marker to their scratch copies. The old SQLite library may
   create SHM, recover/checkpoint copied WAL and use its backup API there; the
   frozen originals remain read-only. Supply context/delivery keys read-only for
   generation authentication and the backup HMAC key read-only outside backup
   storage. Give it no policy/ingress/AgentMail/OpenAI/Todoist credential. Mount the
   protected ignored backup destination writable. Use retention greater than the
   current recovery-set count so this operation deletes none. Keep the scratch
   and evidence until separate cleanup approval; they contain sensitive copies.
5. Verify the new format-2 manifest HMAC, exact three file names/digests/sizes and
   each immutable SQLite snapshot's integrity. Record success without private
   rows. Use read-only `mode=ro&immutable=1` for completed snapshots; do not create
   WAL/SHM sidecars inside them. Independently preserve and authenticate the exact
   old policy file. No upgrade starts until both recovery inputs verify.
6. In another network-none disposable environment, mount **copies of the verified
   snapshots**, the proposed ignored policy and existing context/delivery keys.
   Invoke the final image's canonical
   `home_mcp_server.security.bootstrap.initialize_security_stores_from_environment`
   against those copies. This reconciles the complete canonical 1–7 chain and
   delivery schema 1 and seeds the approved monotonic policy. Verify integrity,
   unchanged principal/membership IDs, retained audit/conversation/proposal counts,
   person-label directory, exactly two VIEW descriptors and no snapshot/write
   grants. Treat any unexpected count or policy difference as a stop condition.
   Never mount these rehearsal paths into production or replace live databases.
7. Apply only the reviewed ignored policy revision. Its member/mapping fields must
   exactly equal the preserved policy. In a one-shot network-none container with
   canonical+delivery volumes writable and marker read-only, first call
   `family_pwa.publication.apply_active_publication('delivery-reconciler')`, then
   `initialize_security_stores_from_environment()`. This selects the actual active
   generation before offline migration/seeding. It is an upgrade of existing
   stores, **not** `bootstrap_activation` and not a fresh generation. Give this
   process only canonical DB/policy/context and delivery DB/key inputs. On failure,
   leave app stopped; do not run the old image on a partially migrated store.
8. Recheck canonical schema 7, PWA schema 2, delivery schema 1, approved policy,
   unchanged IDs/history and verified activation. Start only app using
   `compose.login.yaml` plus `compose.chat-readonly.yaml`, `up -d --no-deps app`.
   Never use full-stack `up`, `--remove-orphans`, `down`, or `down -v` for this step.
   This replaces app while preserving ingress, sidecar, activation and all volumes.
9. Verify non-HTTP container health, unchanged private HTTPS route, zero published
   ports, family profile, restrictive model/tool limits and exact secret/network
   isolation. Resume the automatic delivery overlay only after all stores are
   verified: each approved user's canonical signed-ingress login-form submission
   authorizes their own code delivery without an extra per-send chat approval.
   Paid model smoke and Todoist GET tests remain within their current test scope.
   No mutation tool or snapshot
   may appear, and another user's task must never reach model input or response.

The repeatable `run-old-image-backup-drill.ps1 -SyntheticDisposableEnvironment
-OldImage <exact-local-sha256-image-id>` checks this before maintenance, without
pulling an image or mounting production state. It retains synthetic evidence and
volumes. Its closed-WAL/no-sidecar case exercises the exact old
`verified_start backup` on read-only sources, then validates the writable-scratch
procedure. Its second case terminates a synthetic writer after commit while data
is still in a nonempty WAL. Both scratch backups must retain the committed rows
in all three databases and pass HMAC, digest, size and SQLite integrity checks;
source-file digests must remain unchanged. Run it only with a local retained image
that supports canonical schema 6; a schema mismatch fails the drill.

## Rollback

Before any migration or policy seed, rollback is simply restarting the retained
login-only image against unchanged policy/state. After migration, never decrement
schema versions, edit SQLite files manually, reactivate a mixed generation or point
an old image at schema 7.

Keep app and all writers stopped. Verify the preserved format-2 recovery set and
authenticated old policy. Use the **retained old image matching that backup's
canonical schema** and its existing `family_pwa.restore` CLI, with all three base
destination paths, the existing signing keys, and a bounded maintenance rollback
reason. That CLI verifies the HMAC/digests, stages copies, invokes the corresponding
canonical restore sanitizer, and publishes a new complete signed generation using
the restart-safe marker protocol. Do not copy snapshots over service paths or
manually edit `current.json`. Sanitation revokes restored sessions and invalidates
every unconsumed code; it cancels outstanding delivery work and records matching
restore markers. Preserve recovery evidence and any failed upgrade generation.

Restore the authenticated old policy before starting the retained login-only app,
then verify schema/policy/activation, health and zero resurrected sessions/codes.
Do not resume pending/submitted/ambiguous actions automatically. A rollback loses
post-backup activity; quiescing all writers before the coordinated backup limits
that loss. No rollback or restore is triggered automatically by a health failure.

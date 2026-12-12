# Offline task-feature maintenance

This is a separate maintenance slice, not an extension of the earlier schema-6
chat upgrade or schema-7 account-onboarding helpers. Keep the reviewed application
source unchanged. These new files need their own execution review.

No command in this procedure creates users, credentials, email, model requests or
connector effects. All five identity/role records and the five-recipient directory
remain unchanged. Only an exact reviewed policy 5 and clean committed feature
image may be used. Never launch a migration from a moving working tree.

## Inputs and authenticated evidence

Mount protected reviewed JSON under `/policy`:

- `old.json`: actual policy 4; `candidate.json`: exact reviewed policy 5.
- `recipients.json`: the current permanent five-recipient file, unchanged.
- `feature-runtime.json`: `{image_id,commit,runtime_sha256}` from the actual clean
  image. `runtime_sha256` covers every packaged Python/SQL source and static web
  asset. Python/SQL line endings normalize CRLF to LF to match Git archive content.
- `plan.json`: exact SHA-256 values under `base_policy_sha256`, `candidate_sha256`,
  `recipients_sha256`, `feature_runtime_sha256`; exact `old_image`, `feature_image`
  SHA-256 IDs and full `feature_commit`. Compare these with the independent review
  record before execution. A plan file is operator input, never a policy authority.

The helper authenticates the complete plan and image proof inside its HMAC-bound
record, together with old runtime fingerprints, the signed active generation and
only column names/counts/row digests. It separately authenticates policy 4 and
recipients. Backup storage must not hold the external backup HMAC key. Mount the
already provisioned context/delivery/backup keys read-only; no email, OpenAI,
Trello or Todoist credential belongs in a maintenance container.

## Capture and copy rehearsal

1. Verify actual old image, schemas canonical 7/PWA 2/delivery 1, policy 4,
   generation, exact input hashes and all writer mounts. Quiesce app, worker and
   reconciler. Do not remove containers/volumes or stop the Tailscale sidecar.
   Claimed/executing proposals, submitted local actions or in-flight delivery
   block capture. Proposed/confirmed and terminal ambiguous proposals are retained
   as history; they are not reclassified as successful.
2. Use the exact old image with `--network none`. Mount complete frozen source
   volumes read-only as `/source/{data,security,delivery,activation}` and fresh
   private writable `/scratch` and `/backups`. Mount this helper and its unchanged
   `chat_maintenance.py` dependency under `/drill`. Run
   `HOME_PWA_MAINTENANCE_APPROVED=1 python /drill/task_feature_maintenance.py capture`.
   It copies entire directories including WAL/SHM, resolves the signed generation,
   calls the old image's verified backup, checks HMAC/digests/integrity and confirms
   frozen bytes did not change. Never use immutable SQLite on mutable sources or
   drop nonempty WAL. Only completed backup snapshots are opened immutable.
3. Run `rehearse` in the exact feature image, network disabled, using those
   authenticated snapshots and a fresh private `/rehearsal` volume. The canonical
   offline bootstrap API applies migrations 1–8 and policy 5; PWA `Database` applies
   2→3. No operational gateway, provider or connector is constructed.
4. Require unchanged old-column row digests/counts for every existing table.
   Old permission/label/schema-version rows are compared through their original
   version; new policy/schema rows are additive. Only documented mutable columns
   are excluded: household policy version, membership session version and session
   revocation fields. Membership session versions must increase exactly once;
   active sessions must be revoked for the policy bump and already-revoked rows
   must remain byte-equivalent. Old proposal states/opaque metadata are unchanged;
   the sole added proposal column must default to `legacy`. New prepared-plan/UI
   tables must be empty. Read back exact target grants and connector directories.

The one current-metadata cache exception is `tool_descriptors`: canonical seeding
updates its definitions, active flags and timestamp as the registry expands.
It is not a history table. Its active rows must match the candidate's exact
descriptor projection, and its total ID set must equal old IDs plus candidate IDs;
no unknown insertion/deletion is accepted. All proposal/audit/history tables retain
the stricter old-column digest checks. This exception does not relax runtime
descriptor equality or authorize execution through database metadata.

Canonical offline bootstrap deliberately avoids operational proposal expiry/audit
purging. After service restart, canonical expiry may normally expire stale pending
proposals; that is different from altering terminal success/ambiguity history.

## Live apply and failure handling

No live capture, stop, configuration publication or migration is implied by a
synthetic drill. After exact candidate/image/rehearsal execution closure, mount the
same actual active volumes at their ordinary paths, original marker read-only and
the authenticated backup/inputs. `upgrade` additionally requires
`HOME_PWA_TASK_FEATURE_LIVE_APPROVED=1`; it refuses generation/data/image/input
drift before invoking the same migration authorities. It does not fresh-bootstrap,
replace an activation pointer, downgrade a database or seed extra identities.

Keep all writers stopped across offline canonical/PWA migrations and protected
policy publication. Databases do not form a cross-file transaction: a terminated
migration is a maintenance failure, not success. Old code refuses upgraded schema
versions; do not replace it with new services until every verification completes.
On failure, retain evidence and use the reviewed matching-old-image recovery path,
not hand edits or a restart against partially upgraded files.

Rollback uses authenticated policy 4, recipients and all three snapshots with the
**matching old image**. Its offline sanitizer must run before complete signed
publication to a **new generation**. Preserve the old complete generation and all
evidence. Restored sessions/challenges are revoked/invalidated; stale proposals
remain bound to revoked sessions. Preserve terminal proposal truth rather than
inventing effects. Verify app and delivery-only worker publication paths and both
restore markers before starting consumers. Never copy three snapshots sequentially
into service paths, point old code at schema 8 or change `current.json` manually.

## Public synthetic drill

`run-task-feature-drill.ps1 -SyntheticDisposableEnvironment -OldImage <sha256-id>
-FeatureImage <sha256-id> -FeatureCommit <40-character-commit>` uses only public
fixtures and network-none disposable containers. It checks the feature image's OCI
revision label, fingerprints its actual contents and binds all new helper/test
hashes into a retained receipt. The old fixture includes committed WAL, one active
session, pending/confirmed and terminal succeeded/failed/ambiguous proposals,
conversation/message/local pending history and audit. It exercises authenticated
capture, real canonical/PWA copy migration, and old-image sanitized new-generation
rollback. All containers/volumes remain for review. No production volume/key is
mounted. Do not claim a runtime drill passed until its final receipt exists.

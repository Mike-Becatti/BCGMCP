# Google access publication

The reviewed refresh path implements ordered publication of an **already encrypted**
`PUBLISH_PENDING` access result. The initial data-only extension below can plan
new inactive sources, but is not a setup command, OAuth flow, provider
request, settings compiler/apply tool, policy activation or new
secret service. There is no entry point, environment/configuration discovery,
runtime registration, background schedule or default activation. Real account,
credential, key and provider work remains outside chat and model arguments.

## Small public API

```python
prepare_refresh_publication(
    snapshot: ReadSpecDocumentSnapshot, *, identity: GoogleTokenIdentity,
    published_access_version: int, reserved_access_version: int,
) -> AccessPublicationPlan
# frozen/redacted: reference, registry_bytes, registry_sha256

publish_pending(
    lease: LockedGoogleTokenFile, *, registry_path: str,
    mounted_secret_root: str, expected_identity: GoogleTokenIdentity,
    clock: Callable[[], datetime], enabled: bool = False,
) -> PublishedAccess
# version and generation only; not a grant or reusable permission
```

The trusted operator supplies fixed canonical absolute Linux paths and a current
UTC clock, plus an independently approved account/client/scopes identity. No UI/
model path, reference, endpoint, account assertion or credentials are accepted.
The caller must already hold the **actual** `GoogleTokenFile.locked()` lease.
Class identity is not proof of operator/producer/mount authority: a separately
reviewed trusted command and OS layout must establish those facts.

The pure planner uses the public complete registry snapshot/codec. It requires a
nonempty EXISTING Google account with matching household/stable provider subject,
one consistent mounted full reference at the previously published version, a
strictly higher reserved version, and available account/binding/generation range.
It changes ALL specs for that account, including inactive entries: credential
version, account_version+1 and binding_version+1. Every other spec, sharing/owner/
custodian, source identity, interpretation, transport and active flag is retained.
The whole document advances exactly one generation. No source or member is added;
new/re-added connections must later receive fresh source UUIDs rather than reuse
labels, absent catalog IDs or old grants.

`publication_digest` means SHA-256 of the exact deterministic public-codec bytes
of that complete next registry, including its terminal LF. The trusted caller
plans first, then persists that digest and the access credential under the token
lease BEFORE any public filesystem write. No extra candidate/journal/state field
is needed for this refresh-only case: the base can reconstruct the same candidate.
Client/scopes are compared exactly with the trusted token identity. The registry
contains provider-sub/account/household facts, not OAuth client/scopes fields;
this function does not invent those fields or re-verify Google provenance.

## Ordering, protection and recovery

Default disabled and unsupported platform reject before lease load/writes.
Enabled publication requires Linux effective UID0/GID10001 and protected root-
owned directory FD walks with no symlinks, group/other write, special bits or POSIX
ACLs. Published directories are root:10001 `0750` (a `0550` protected directory
may be readable but the OS can deny writes); files are new root:10001 `0440`,
regular, single-link and nofollow. The family mount remains read-only and has
read/traverse permission as10001; the operator has a separate writable host view.
There is no existing permission, mount, ownership or actual file modification by
merely importing this module. New-file mode fixing applies only to its own files.

The function loads the encrypted record through the public lease, requires
PUBLISH_PENDING and previously published version>=1, validates identity and access
expiry, and freshly snapshots the registry. It supports only two observations:

1. Exact recorded base generation/raw SHA: reconstruct the candidate and require
   its digest to equal the stored pending digest; never repair a wrong digest.
2. Exact candidate digest at base generation+1: validate the current account/full
   reference and acknowledge the same intended publication without another
   registry rename or access-version allocation.

Anything else stops. `READY`, uncertain `REFRESHING`, missing account, first-time
version0/creation, conflict or exhausted versions require outer operator handling.
There is no source/settings/policy fallback or automatic OAuth retry.

Write the NEW access full-reference filename with O_EXCL/nofollow, bounded
short-write loop, file fsync and directory fsync. Actual bearer syntax/length must
fit the existing Google transport (<=8192 bytes). Base64 is encoding, not file
encryption; only the private token file is encrypted. An existing filename is
accepted only as exact protected readback of the SAME intended reference/payload;
it is fsynced and never overwritten. A partial/conflicting existing file is not
deleted or repaired silently. Old versions are never modified or removed.

After bearer durability/readback, freshly recheck the base, write/fsync an exclusive
same-directory registry temporary, recheck path/base/expiry, atomically replace
CURRENT and fsync its directory. A pre-existing temporary collision is NOT deleted.
The function verifies exact candidate bytes/generation, rechecks current expiry,
then uses public `lease.replace(expected_record_version=..., next_record=...)` to
acknowledge READY, advance the published counter and clear pending. It samples
the clock again before returning. All reservations were already persisted; this
function never reuses or silently resets a version/pin counter.

Expiry requires issued_at<=now<expires_at. If the result expires during recovery,
no success is returned and pending may safely remain for operator attention.
If expiry crosses during acknowledgement, state may already be READY but the
function still returns no success. There is no atomic wall-clock/expiry guarantee
or local bearer lease: the unchanged mounted store itself carries no expiry.

Failure after bearer creation can leave that intended immutable file. Failure at
or after registry rename can mean the candidate is already visible. The encrypted
record stays pending unless acknowledgement actually committed; reload under the
same lock and reconcile base/candidate. A token-file ambiguous acknowledgement may
already be READY; the caller reloads and handles that state, not blindly reruns
this pending-only function. No provider request occurs during any reconciliation.
Raw filesystem errors are replaced with fixed errors without raw path/token causes.
Token-file/registry public errors propagate; global failure never becomes success.

ALL cooperating token/registry writers must hold the SAME fixed token lease; no
second lock, SQLite journal, transaction service or generic vault is introduced.
Advisory lock/type/path checks do not defeat an uncoordinated privileged writer or
prove mount origin. Ordered file fsync+rename is not cross-file/Google exactly-once,
filesystem CAS, rollback-resistant backup restoration or arbitrary-root protection.
Directory bind mounts must expose atomic replacement, not stale single-file binds.
Ordinary supervised quiescent lifecycle/headroom before1024 mounted reference pins
remains an operator prerequisite, not automatic eviction/restart in this function.

## Evidence boundary

Focused tests exercise the actual reviewed token lease and AES-GCM, public complete
codec/registry and actual publication functions with an in-memory POSIX FD model
and public dummy key/credentials. They cover account-wide inactive updates/foreign
preservation, identity/expiry/version/digest failures, O_EXCL conflicts, short/zero
writes, rename and acknowledgement recovery, collision retention and private path
guards. Socket/DNS calls are blocked. This is not native Linux permissions, flock,
fsync/rename crash durability, real key-reader/mount, OAuth, account or deployment
proof. A separate independent native proof and trusted command/wiring are required.
No policy/context/source grant or existing family read behavior is changed.

## Initial connection: protected identity metadata and inactive candidates

New public data APIs in this same module are:

```python
InitialConnectionCandidate(operation_id, expected_registry_generation,
                           expected_registry_digest, candidate: ReadSpecDocument)
ConnectionProfile(identity: GoogleTokenIdentity, pending_initial=None)
encode_connection_profile(profile) -> bytes
decode_connection_profile(raw, *, expected_household_id, expected_client_id,
                          expected_scopes) -> ConnectionProfile
read_connection_profile(fixed_path, *, expected_household_id, expected_client_id,
                        expected_scopes, enabled=False) -> ConnectionProfile
write_connection_profile(lease, profile, *, fixed_path, expected_raw_sha256,
                         expected_identity, enabled=False) -> str
plan_initial_publication(snapshot, *, identity, choices, selected_calendar_ids,
                         custodian_principal_id, source_sharing_scope,
                         source_owner_principal_id, week_start,
                         reserved_access_version=1) -> AccessPublicationPlan
```

ConnectionProfile is distinct from the OAuth client's profile. Its only wire
fields are schema_version, identity (household/account UUID, client ID, subject,
approved scopes) and nullable pending_initial (operation/base generation/raw
digest/complete candidate JSON object). No token, key, nonce, verifier, client
secret, filesystem path or arbitrary callback/endpoint selector is accepted.
The complete candidate includes existing typed SecretReference metadata and
unrelated source metadata; it contains no credential values. This is sensitive
operator metadata, never model/UI output or a connection proof.

The strict UTF-8 closed codec rejects duplicate keys at every depth, nonfinite/
float/wrong types/unknown fields, noncanonical UUIDs and full candidate fingerprint
drift. The whole wrapper, including LF, is <=1MiB, with no escaped whole-document
string or truncation. A valid near-limit candidate can exceed the wrapper bound:
fail the whole operation rather than omit unrelated entries or widen the reader.
Existing public protected-file reading enforces the root:10001 0440/0750 profile;
the directory is absent from family mounts. The separate token directory remains
0700/0600 and its independent key is never described by this metadata.

The actual future trusted operator creates a fresh UUID4 account intent BEFORE
constructing the real Flow, and copies ONLY actual verified finish_callback public
fields. The planner requires that absent account UUID4, matching complete
CalendarChoiceBatch account/household/sub/version1, nonempty explicit exact calendar
IDs and no aliases/duplicates. It generates fresh UUID4 source handles checked
against ALL current specs. Random UUID shape is not evidence of provider identity
or permanent-history uniqueness; the real command must never reuse a removed
connection's IDs. No _Grant/private seal is imported, constructed or read here.

New AccountBinding/bindings start at version1, use the existing fixed Google
transport/parser/query profiles and approved IANA time zone/week start. The
custodian principal UUID must come from actual approved local operator config;
this planner's UUID type check is not a membership/role grant. Caller MUST choose
the typed HOUSEHOLD/ownerNone combination explicitly; other source ownership
profiles fail. No Google ACL, ownership, email or credential custodian is treated
as the source owner. Account and sources are INACTIVE, preserving every old spec
exactly. No policy/member grant is created: initial family access remains Hidden.

The same actual token lease serializes descriptor writes. Missing-only creation
uses expected_raw_sha256=None; updates require exact current raw SHA and unchanged
identity. Existing unexpected metadata or orphan metadata without a matching
encrypted record stops; no overwrite/switch-account fallback. The writer uses
exclusive temp+fsync+atomic replace/readback and fixed errors. Unknown/disabled
platforms do not silently relax file protection. Like existing publication this
is cooperating-writer serialization, not filesystem CAS/privileged-writer defense.

After actual Google verification and under the lease, persist the descriptor
BEFORE creating the encrypted v1 PUBLISH_PENDING record. An absent record is
allowed only for initial metadata staging; metadata alone can never publish.
Its identity supplies expected AAD to construct GoogleTokenFile on restart, but
only successful real-key AEAD load authenticates the matching stored record.
Wrong/tampered subject or client/scopes fails. Orphan descriptor requires operator
attention/reconsent, not an unverified JWT parse, old account or automatic request.

`publish_pending(..., connection_profile_path=fixed_operator_path)` accepts
published_access_version0 ONLY for the initial branch. It reads the actual
protected profile, compares identity/operation/base/digest with encrypted pending,
requires the fresh account/version1 bindings/inactive HOUSEHOLD ownerNone shape,
then uses the same immutable bearer/registry/ACK ordering. Normally reservation1;
a higher already-reserved positive version after explicit recovery is honored
consistently, never reset or reused. UTC issued/expiry must be the ORIGINAL actual
Flow result, not completion/verification/selection time; this slice imports no Flow.

When CURRENT equals the base, every original spec must remain exactly equal and
only that new account's specs may be added. When CURRENT already equals the
candidate and original base bytes are gone, recovery authenticates the ORIGINALLY
prepared candidate using encrypted pending SHA+generation/new-account shape and
identity. It does NOT independently re-prove historical old-spec preservation.
Expiry/conflict returns no success; no extra Google operation is issued.

Only after encrypted READY may the profile be replaced with pending_initial=None;
identity metadata stays for the next process's AAD bootstrap. An old candidate
left over after READY is not a refresh fallback. Matching pending digest alone
cannot omit old entries, activate sources or bypass the explicit initial shape.
The existing refresh path and original15 test methods are preserved.

The implementation remains an internal operator primitive: no CLI/listener,
actual client registration file loading, callbacks, policy/settings apply or
default flags exist in this delta. The intended host is existing Windows/Docker
with Linux protected volumes and host127.0.0.1-only callback mapping; no resource
was created and NTFS bind permissions are not claimed. Later activation must
stop family reads, review/compiler-apply the matching active source/policy config
and canonically reinitialize; existing household sessions may be revoked and need
login again. Native filesystem, mounted provenance, actual OAuth and end-to-end
operator wiring still require independent validation.

## Whole inactive-account activation metadata (R3)

This additional seam prepares and publishes only source registry metadata. It
does not apply policy, start services, grant a role, accept a maintenance boolean
as permission, rotate an access token or prove that a source was never active
in its history. Actual trusted operator review and the real stopped-family
lifecycle remain caller preconditions.

`prepare_calendar_activation(snapshot, identity=..., source_ids=...,
published_access_version=...)` returns a frozen `PreparedCalendarActivation`.
The explicit nonempty UUID tuple must be sorted and match **all** current
sources for that account. The account and every target binding must currently
be inactive; active/mixed states and partial selection are unsupported. This
prevents an implicit partial restore or enabling an omitted disabled target.
All unrelated, foreign and inactive sources outside that complete target set
remain exact. Current inactive rows are approved by the user's local review,
not inferred from labels, earlier grants or a class instance.

The account/source UUIDs, Google identity, HOUSEHOLD owner-None classification,
fixed endpoint/transport/interpretation and exact mounted credential reference
are validated. Account and binding versions increment from their **current**
positive values; full fingerprints follow those new versions. Credential
refresh while sources remain inactive is supported: an account/binding at
version 2 with published credential 2 activates at account/binding version 3,
still using credential 2. The planner never resets versions to 1 or burns a
credential version merely to activate. The existing closed full-document codec
validates and bounds the complete candidate; no weaker document parser exists.

The retained bounded plan contains the full base snapshot/raw digest and exact
canonical higher-generation candidate bytes/digest, with identity, selected IDs
and published access version. This is data for exact settings preparation and
replay, not an authorization receipt. No new persistent journal or plan-file
format is introduced. A future static protected review artifact can retain it;
that format and its actual operator provenance are separate work.

`publish_calendar_activation(actual_lease, plan, registry_path=...,
mounted_secret_root=..., expected_identity=..., clock=..., enabled=True)` must
run under the same actual encrypted token lease. Before writing, it authenticates
a READY record with no pending operation, exact fixed identity, current
published access version and an unexpired UTC access lease. It deterministically
reprepares the plan and accepts only the exact full base or exact full candidate.
It validates the same complete SecretReference and reads the already-existing
immutable bearer, comparing its RAW bytes with the authenticated record's
existing access payload. A missing or conflicting bearer fails; it is never
created, repaired, deleted or overwritten by activation.

The protected same-directory O_EXCL temporary registry writer reuses the module's
FD/no-follow/mode/ACL/inode checks, completes writes, fsyncs the file, rechecks
the current encrypted record/base/bearer/expiry, atomically replaces and fsyncs
the directory, then reads back the exact candidate. Clock checks also run after
readback, so expiry during final I/O rejects success. No token-record write or
SecretValue is returned. Exact candidate replay with the retained base plan is
idempotent and does not replace the registry again. Another generation, source
change, credential rotation, phase change or altered candidate rejects.

A rename or fsync failure may leave the candidate already published. The error
is fixed `google_setup.activation_uncertain`, with no successful fallback. Keep
services stopped and reconcile using the same complete plan and fresh valid
record. Expired recovery requires an explicit new refresh and newly reviewed
current activation plan; no expiry bypass or stale candidate activation exists.
These operations do not provide filesystem CAS, distributed atomicity, Google
exactly-once, restart rollback resistance or actual service-stop provenance.

Before any family activation, the caller must prepare the reviewed per-member
normal/private policy against **this exact ACTIVE candidate**, then publish the
coherent registry/policy under actual stopped-family maintenance. Current policy
is a single-file bind: recreate app, signer and reconciler consumers rather than
assuming a restart changes their inode. Existing normal UID10001 Root startup
must validate the complete configured graph before its public seeding/session
revocation path. This metadata seam does none of that orchestration and is not
called by the separately frozen operator command yet.

Validation extends only the owned publisher test module: original 30 cases and
their function bodies are preserved, with focused new activation cases using
the actual AEAD lease and codecs plus public synthetic POSIX FD metadata on
Windows. No SDK/operator, provider, actual configuration/key, native Linux,
mount producer, browser, container or deployment proof is claimed.

## Explicit expired-pending recovery metadata (R4)

These NEW helpers are not wired into the operator or any server/CLI. They have
no provider calls, new token/key, expiry renewal, source/policy activation or
TokenFile schema change. The original publisher and activation expiry checks
and their function bodies remain unchanged. An OS-controlled actual lease is
required; typed metadata and status enums are not operator authority or grants.

`reconcile_expired_pending(lease, registry_path=..., mounted_secret_root=...,
expected_identity=..., clock=..., connection_profile_path=None, enabled=False)`
loads the actual authenticated PUBLISH_PENDING record internally and requires
actual UTC now at/after its ORIGINAL expiry. It checks full fixed identity,
counter/highwater/reservation consistency, complete current raw registry SHA and
generation, all account copies/full credential references and existing RAW
immutable bearer envelope/value. Public codecs/FD checks remain strict. It
never installs, overwrites, deletes or repairs registry/bearer files.

- Exact candidate already present: acknowledge only the ORIGINAL reserved effect
  through the existing storage PENDING-to-READY transition. Published counter
  becomes that reservation, pending clears, record version increments once.
  Token values, issued_at, expires_at and highwater stay unchanged. Ciphertext
  necessarily changes for bookkeeping. Return enum value
  `expired_effect_reconciled_new_attempt_required`.
- Exact base still present: validate the original planned digest against that
  base (or authenticate the initial profile template), then record
  BLOCKED/AMBIGUOUS while retaining the EXACT old pending, published counter,
  highwater, tokens and timestamps. An existing exact intended orphan bearer
  may remain; unknown/conflicting content rejects. Never publish the expired
  candidate or reuse its reservation. Return enum value
  `expired_unpublished_reservation_burned_new_attempt_required`.
- Neither exact state, missing candidate bearer, wrong identity/digest/ref,
  unsupported state, overflow or unbound initial profile means attention.

The enum is NEVER PublishedAccess, Connected, ReadReady or credential-use
authorization. Metadata ACK to internal READY does not make expired access
usable. Existing UTC guards still reject it. Full registry/bearer and authenticated
record are rechecked under the same cooperating-writer lease before and after
bookkeeping, with exact readback. Cross-file/hostile-writer atomicity and lost
base-history reconstruction are not claimed. A late failure may already have
updated bookkeeping and must remain attention, not roll back a counter.

Access expiry alone does not prove a refresh token invalid. After either neutral
status the user must explicitly choose a NEW operation, never replay the old
POST/code. A recorded durable PUBLISH_PENDING response can support a new ordinary
known-account refresh, with a NEW operation and highwater+1 reserved BEFORE one
POST and normal fixed subject/client/scope/new-response validation. Reconcile
does not perform or automatically schedule that call. A generic AMBIGUOUS label
alone does not prove the latest rotated response was recorded; lost REFRESHING
response may require real same-account re-consent. Known INVALID_GRANT or
BINDING_MISMATCH remains unsupported/attention under the existing transition
model; never relabel it as ambiguous, fabricate READY or extend storage silently.

## Identity-preserving next-operation plan

`prepare_reconsent_publication(lease, expected_snapshot, registry_path=...,
expected_identity=..., clock=..., connection_profile_path=None, enabled=False)`
returns the existing AccessPublicationPlan metadata ONLY. The future actual
operator first obtains a public complete producer snapshot; this helper freshly
reads protected current bytes and requires exact equality with that snapshot.
The caller therefore has the same real generation/raw SHA needed for a future
REFRESHING reservation. This snapshot is an observation, not an input permit.

The actual AEAD record must be READY or supported BLOCKED/AMBIGUOUS, with enough
record-version headroom for reservation/new pending/ACK and highwater+1 available.
Unresolved PUBLISH_PENDING, REFRESHING, known failure states and substituted
snapshots reject. The helper does not reserve, mutate a token record, accept a
Grant/JSON/token value or return one. For a published account it delegates the
existing refresh planner, preserving all source IDs, scope, interpretation and
active/inactive flags with current versions incremented normally.

For pub0, the retained original ConnectionProfile candidate must authenticate
against the OLD actual encrypted pending digest/operation/base BEFORE any new
reservation. Only that account's initial sources are extracted. Their UUIDs,
provider calendar IDs, ownership/sharing, transport/interpretation and inactive
account/binding version1 are preserved. The credential reference alone advances
to the new reservation. The complete candidate is built atop FRESH current base
foreign/unrelated records, not stale foreign rows from the old profile. Source-ID
collision or a current duplicate account/subject rejects; no UUID is regenerated.

Future explicit consent/refresh orchestration must reserve its new operation
BEFORE the actual one POST, verify the real provider result and complete selected
calendar/identity requirements, then persist PUBLISH_PENDING with original actual
issued_at/expiry and the exact new plan digest. This helper supplies no provider
proof or authority to skip that ordering.

## Initial-profile crash reconciliation

`reconcile_initial_connection_profile(lease, registry_path=...,
connection_profile_path=..., expected_identity=..., clock=..., enabled=False)`
is metadata-only and accepts pub0 NEW PUBLISH_PENDING with an actual candidate
digest. For the exact current base it deterministically reconstructs the higher
reference candidate from retained source templates and current foreign rows. For
an exact already-current candidate, the new encrypted digest authenticates that
complete candidate; it does not independently re-prove a lost original base.

Only after the reconstructed SHA equals the actual NEW encrypted pending digest,
with matching identity/op/base/reservation/initial shape, may it call the existing
PUBLIC expected-old-hash ConnectionProfile writer. Exact repeat is idempotent.
No TokenFile/private crypto helper or fabricated Grant/record is used to create
an authentication claim. The fixed status is
`initial_profile_reconciled_publication_still_required`; the existing expiry-
enforcing publisher is a separate operation and can still refuse expired access.

A crash after pub0 REFRESHING reservation but BEFORE new PUBLISH_PENDING is
explicitly NOT automatically recoverable: the required new publication digest
does not yet exist, and the old template is no longer authenticated against the
new operation. Keep operator attention; do not silently trust the old template,
reset counters, create a journal or invent a new storage phase to hide that gap.
Same-account interactive orchestration remains separate operator work.

Validation adds only focused new recovery cases with actual AEAD leases, public
codecs and synthetic POSIX FD storage. The prior45 cases are retained with
unchanged function ASTs, not claimed freshly rerun as a cohort. One critical old
expiry regression is explicitly rechecked alongside the new cases. No SDK,
operator, actual user/config/key/provider, native filesystem or deployment proof
is claimed by this recovery-only slice.

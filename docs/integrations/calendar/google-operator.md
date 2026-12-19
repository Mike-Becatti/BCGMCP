> For the current five-person setup, use [Connect the family Google calendar](family-google.md). The earlier setup notes below describe development stages.

# One private Google Calendar operator program

This program composes the reviewed real SDK Flow, fixed Google setup HTTP
transport, one-shot callback receiver, encrypted token file, complete registry
codec and immutable bearer publisher. It is not a family RPC, an administrator
permission, a credential provisioning interface or an activation service.

The program is `python -m home_mcp_server.google_calendar_operator` followed by
`initialize`, `connect`, `refresh`, `reconnect`, `prepare-sharing` or `apply-sharing`. These commands are intended for the separately reviewed, short-lived
Linux operator container on the existing Windows/Docker host. They have not
been executed against an account. No resources, mounts or credentials are
provisioned by importing the module or constructing its default-disabled class.
The explicit program entry point disables process logging before optional SDK
acquisition. It must never be invoked inside the family server process.

## Fixed protected inputs

The trusted launcher supplies these Linux filesystem locations; neither command
accepts paths, endpoints, subjects, credentials or environment selectors:

| Location | Purpose |
| --- | --- |
| `/operator-private/operator.json` | Closed schema 1: `household_id`, configured `custodian_principal_id`, ISO `week_start` |
| `/operator-private/desktop-client.json` | Google Desktop `installed` client export, including its internally protected client secret |
| `/operator-private/connection.json` | Protected connection identity and optional initial registry candidate |
| `/operator-private/tokens` | Existing encrypted token file and stable lock, mode 0700 directory / 0600 files |
| `/operator-key/token-key` | Independently provisioned 32-byte encryption key, outside the family mount |
| `/source-read/specs.json` | Complete protected source registry, all unrelated/inactive entries retained |
| `/source-read/access` | Immutable, exact-reference access-token versions |

The operator requires Linux UID:GID 0:10001 and private process logging disabled
before it reads inputs. Existing public protected readers enforce no-follow FD
walks, root ownership, restrictive modes, inode consistency and ACL rejection.
The client/config files use the protected 0440/0640 file and 0550/0750 parent
profile. Private token storage uses its stricter 0600/0700 profile. Python class
types and metadata are not OS permission or trusted producer provenance.

The Desktop decoder rejects web clients, duplicate keys, floating/nonfinite
numbers, unexpected fields, other token/certificate endpoints and malformed
client secrets. It accepts the two Google authorization URI spellings in Desktop
exports; the actual reviewed Flow always uses the fixed v2 authorization route.
The callback is fixed at `http://127.0.0.1:8765/oauth/callback`; no port fallback.
The callback receiver's container mode binds internally on 0.0.0.0. The launcher
must independently enforce host **127.0.0.1 only** port publication. The Python
program cannot verify that external mapping. Refresh has no callback listener.

Running initialization and supplying its client export remains a separate trusted
private operator action; this development task has not run it against real files. No
credential, consent code, client secret, token or secret-file attachment belongs
in model/chat/tool arguments. The consent URL is shown only in the local operator
terminal, never automatically opened or collected by an application logger.

## Connect

`GoogleCalendarOperator.connect(present_consent=..., select_calendars=...)` is an
internal trusted local IO composition API. The actual command supplies its own
terminal adapters. Callability does not establish their provenance. Asynchronous
adapters are rejected before protected reads.

An existing connection descriptor, including an orphan, blocks initial connect rather
than being overwritten. A new UUID4 account is allocated, the real callback
listener binds before consent presentation, and the actual Flow verifies the
PKCE/state/OIDC exchange and returns a complete bounded CalendarList batch. The
operator selects numbered calendars locally. No user supplies hashes or token
versions. Source ownership is explicitly HOUSEHOLD with owner None; the configured
credential custodian is a separate principal, not inferred from Google ownership.

The operator copies only public fields of the actual Flow result, including its
original pre-POST `issued_at`, effective expiry and monotonic deadline. It never
constructs a replacement Grant or accesses another module's private seal/context.
The full registry initial plan creates fresh source UUIDs and keeps the new account
and sources inactive. Under the actual token lease, it writes the protected
connection descriptor before the first AEAD pending record. A descriptor alone
does not prove consent or a connected account; subsequent loading must authenticate
the encrypted record against the same fixed identity/client/scopes and key.

It persists PUBLISH_PENDING before publishing any bearer or registry replacement.
The publisher creates the immutable bearer with O_EXCL, fsyncs, atomically replaces
the complete higher-generation registry and acknowledges READY in the encrypted
file. READY here is an internal token-file phase, not family read readiness.

## Refresh and recovery

`GoogleCalendarOperator.refresh()` reads the fixed connection identity and then
authenticates the real encrypted file under its stable nonblocking lease:

- PUBLISH_PENDING resumes the original publication without an OAuth POST.
- A preexisting REFRESHING record becomes BLOCKED/AMBIGUOUS and requires operator
  attention; the program never automatically replays an uncertain exchange.
- READY or a supported RETRYABLE record plans the complete next registry, reserves
  a new positive version and durably writes REFRESHING **before** one actual
  `refresh_known_account` call using the authenticated subject/scopes/refresh token.
- The actual returned fields are persisted as PUBLISH_PENDING before publication.

Any refresh exception conservatively leaves REFRESHING. This version does not
infer `invalid_grant` from error prose, automatically schedule retries, discard
an uncertain rotation, reset pins, delete old bearer files or overwrite a
conflicting immutable version. Future explicit recovery policy can distinguish
provider failure types only after a separately reviewed public typed contract.

Original UTC and monotonic expiry are checked before storage and throughout the
same-process publisher's clock callbacks. A monotonic deadline is not recreated
after restart: pending restart recovery enforces the stored UTC lease, existing
identity/digest/version checks and no new provider POST. A rename followed by a
failure can already have published the candidate; encrypted pending state remains
for exact base/candidate reconciliation. There is no Google/local exactly-once,
CAS, rollback, mount-origin or cross-process anti-rollback claim.

The only successful command status is
`access_published_activation_not_verified`. It never says Connected or read-ready.
Initial inactive sources still need reviewed per-member normal/private settings,
matching policy and stopped-family activation. The new prepare-sharing command
prepares that prospective ACTIVE catalogue and settings but does not publish them.
Refresh preserves existing active/inactive flags and cannot perform activation.
Actual app/signer/reconciler single-file policy consumers must
be recreated for a new bind inode; normal UID10001 Root initialization validates
the complete descriptor graph and seeds/revokes sessions. None of that lifecycle,
service recreation, policy apply or deployment is implemented here.

## Limits and validation

The existing setup transport bounds one token POST, optional one public certificate
GET and at most four complete CalendarList pages / 64 choices, with its existing
10-second request / 60-second aggregate admission budget. These are not hard
network cancellation guarantees. Registry/candidate and connection wrapper caps,
full identity/fingerprint equality and immutable publication checks remain the
reviewed implementations. The family reader's 1024 per-process pinned-version
limit still needs supervised quiescent lifecycle handling; this program does not
silently reset or evict pins or assume the long-lived Root child is per-request.

The operator image must include a reviewed IANA timezone database. The existing
isolated SDK environment on Windows has no tzdata installed; tests explicitly
use the already approved backend tzdata **data directory** through PYTHONTZPATH,
without modifying either environment.

The focused new tests use actual SDK/Flow signature verification, callback HTTP
parsing, AEAD lease, public registry codec and publisher. Public dummy POSIX FD
metadata and lowest HTTPS/socket wires are substituted; this is not native Linux
permission, real browser, Docker host mapping, Google account, TLS acceptance,
provider or deployed composition proof. Existing public synthetic fixture classes
are reused; their old test methods are not rerun or counted. No actual input,
credential, key, session, account, policy or deployment is read or changed.

## Initialize: explicit local storage command

`GoogleCalendarOperator.initialize(select_custodian=...)` is default-off and checks
the explicit enabled flag, Linux UID0:GID10001 and disabled process logging before
input capture or the real reviewed `provision_google_operator_storage` call. It
never runs on import, construction, help, connect, refresh or prepare-sharing.
The actual user command may provision local protected storage later; automated
tests call it only with public dummy in-memory POSIX operations. Writing this
future callsite is not evidence of actual provisioning or permission to run it.

The actual bootstrap owns key generation, fixed Desktop-client import, token
directory creation, empty registry creation and their validation. This program
does not duplicate those effects. Initialize separately captures the actual
fixed family policy input, uses the PUBLIC canonical configuration loader and
shows numbered active configured human members. It maps the chosen number to
the exact principal UUID; labels, email, role names and Python classes do not
grant authority. New `operator.json` is the existing closed schema with fixed
household/custodian, week_start 1 and the already fixed code-level port8765.
Existing valid configuration is kept byte-for-byte without reprompting; unknown,
foreign-household or no-longer-configured custodian data fails without overwrite.
The safe result is `storage_initialized_connection_not_verified`.

Initialize needs a separately reviewed RW key-volume execution context. Existing
connect/refresh runtime key mounts are correctly RO and cannot run initialize.
The packaging/launcher must explicitly supply the new command and context before
use; no Docker configuration is changed by this source delta.

## Capturing fixed policy input

`/operator-input/security-config.json` is the fixed current family policy input;
`/operator-input/calendar-managed.json` is optional only when the trusted current
managed manifest exists. A Windows single-file RO bind does not prove Linux
ownership, modes or ACLs. This input capture therefore makes **no** such claim:
it walks the fixed input directory with no-follow descriptors, bounds regular
single-link content to 1MiB and verifies inode, size, timestamps and parent binding
after reading. It never chmods/chowns input or relaxes the shared protected reader.
Actual fixed real-policy path, user/SYSTEM Windows ACL and RO mount provenance
remain requirements of the future trusted Windows launcher. No JSON field or
receipt proves them.

Only the captured bytes are passed through private temporary snapshots to the
PUBLIC canonical loader/settings preparer. The fixed input is captured again
after local prompts and before persistent metadata output; drift rejects the
operation. These temporary snapshots contain sensitive metadata, live in private
temporary directories and are removed; they contain no Google credential values.
All persistent private config/review/key/token files retain their strict Linux
protected-file profiles.

## Prepare sharing: reversible data, never apply

`GoogleCalendarOperator.prepare_sharing(select_rows=...)` authenticates the actual
AEAD READY record with fixed identity, no pending publication, current published
access reference and UTC expiry. Expired access returns the explicit local
instruction to refresh first. It never issues a hidden Google retry. The whole
currently inactive account is planned through the reviewed public activation
planner. Mixed/partial active state is rejected. If every target account/binding
is already active, the review represents `no_change`: no registry candidate is
encoded or written at the same generation, and the actual original raw SHA is
preserved even for noncanonical whitespace. A typed base document is included
for interpretation, never asserted to reconstruct the original raw bytes.

The local matrix displays configured members and protected calendar labels,
offering Hidden/Busy/Titles/Details for normal and private events. Defaults are
Hidden; private must not exceed normal. The actual public settings preparer and
compiler validate the exact prospective catalogue and current policy/managed
manifest, preserve existing unmanaged rules and produce candidate policy data.
No actor, RequestContext, admin API or permission callback is fabricated.

One fixed private `/operator-private/sharing-review.json` contains schema1,
identity metadata, published access version, full base document/generation and
actual raw SHA, explicit activation candidate or no-change metadata, policy and
managed-manifest candidates/digests, current input hashes and the human row
review. It contains no access/refresh token, client secret, key, callback code or
path selectors. Its whole UTF8 limit is conservatively **1MiB**, narrower than
the 8MiB design ceiling so the existing public protected reader can verify it.
Oversize or more than64 active human members fails whole; sources remain bounded
at64 and the real compiler's4096 matrix-row limit applies. No truncation exists.

The artifact is deterministically encoded and validated through full source
codecs and the actual PUBLIC settings compiler, including nested closed schemas,
manifest ownership and row/grant consistency. Exact repeat is idempotent. A valid
same-identity older artifact can be replaced after a fresh local matrix even if
normal refresh or a prior policy apply made its old base stale. Unknown schema,
wrong identity or concurrent artifact byte drift fails without overwrite.
The writer uses fixed destinations only, protected root-owned no-follow parent
FDs, private modes, O_EXCL temporary creation/fsync/readback. Absent-only install
uses an atomic hard-link operation; replacement checks expected old bytes under
the same token lease and atomically renames. This is not filesystem CAS against
a hostile privileged writer or a cross-file transaction. Interrupted writes may
require operator attention; no credential or unknown artifact is deleted/repaired.

The only prepare success is `sharing_prepared_NOT_applied`. The actual registry,
policy input, current managed manifest and encrypted token record remain unchanged.
The complete apply must validate current raw base hashes and stop/recreate the
actual consumers through the trusted Windows wrapper and normal canonical
startup/session revocation. The Root export portion is described below; static
review metadata is not an apply permit.

The explicit same-account reconnect and expired-pending handling are described
below. Known unsupported failure states and an unbound initial REFRESHING crash
still require attention, never a fake clock, expiry bypass, version reset or key
deletion. Windows launcher provenance, composed native acceptance and actual
stopped-family apply orchestration remain separate readiness work.

## Apply-sharing: validated export and activation metadata only

`GoogleCalendarOperator.apply_sharing()` and the explicit local `apply-sharing`
command require the actual trusted Windows caller to have physically stopped and
backed up the relevant services first. This method cannot inspect Docker and
does not prove service stop. There is no maintenance boolean, path selector,
role, permission token or class instance that substitutes for that caller's OS
authority and actual actions. Do not invoke this command directly against an
active family deployment. No such real invocation occurred in this work.

The method reads the existing protected sharing review and revalidates its exact
closed schema, full source codec/fingerprints, row catalogue and nested policy
and managed manifest through the real PUBLIC compiler. It authenticates the
fixed connection identity against the actual AEAD READY lease with no pending
publication, current published access version and UTC expiry. The current full
reference and the existing mounted credential are checked through the PUBLIC
MountedVersionedSecretStore; its private raw-version pins and exact returned
payload must agree with the authenticated record. No SecretValue is returned or
exported. No new access version, token, key or OAuth operation is created.

Current RO policy and managed inputs must be a coherent pair:

- Both exact reviewed BASE hashes: recompile the actual PUBLIC settings preparer
  on the exact prospective catalogue and stored human rows; both output byte
  strings and digests must equal the review. The candidate policy counter is
  exactly current+1; fixed household and Desktop client/subject/scopes also match.
- Both exact CANDIDATE hashes: permit exact replay after the stored review's
  public-compiler self-check. Export the SAME candidate version. Do not apply a
  newly incremented policy or claim independently reconstructed old base bytes.
- A mixed base/candidate pair, stale policy counter, unknown identity or other
  content fails before activation/export. There is no generic partial-policy
  repair or old-policy rollback.

The current source registry must be exact reviewed base or exact active candidate.
Base semantic comparison uses the public canonical codec while retaining the
actual original raw SHA. Activation calls the existing PUBLIC
publish_calendar_activation under the same real lease. Its whole-account,
immutable credential, full base/candidate, expiry, FD/fsync/readback and replay
checks remain intact. `no_change` does not write/re-encode the current file or
advance its generation, including noncanonical whitespace.

The only host exchange outputs are fixed:

- `/operator-exchange/candidate-policy.json`
- `/operator-exchange/candidate-managed.json`

Both are preflighted **before activation**: each must be absent or already contain
the exact intended validated bytes. Unknown content, symlinks, hard links,
oversize, missing exchange mount or inode inconsistency reject. There is no
whole-review/connection/client/key/token export or extra receipt/event protocol.
Policy and managed output bytes are bounded by the existing 1MiB whole review
and per-file caps; no partial/truncation success exists.

This directory may be an actual Windows NTFS RW bind. The fixed directory and
file FD walk uses no-follow, regular/single-link/size/stable inode+timestamps and
bounded readback. It intentionally makes NO Linux UID/GID/mode/ACL protection
claim for that transport. The trusted launcher must prove the exact host path,
user/SYSTEM-only Windows ACL and the intended mount; none is inferred from JSON
or an exit code. Private Root config/review/token/key readers remain unchanged
and strict; no shared protected-reader relaxation exists.

Output is absent-only O_EXCL, bounded full writes, file/directory fsync and exact
readback. An existing exact file is replayed without replacement. The method
rechecks lease/version/expiry, pinned credential, source registry, policy,
managed input and protected review before activation, between export steps and
after all I/O. An exception after activation or one export can leave those
effects complete. Unknown partial output is never overwritten, repaired or
deleted. The caller must remain stopped, preserve evidence and use a fresh
verified private exchange or explicit operator attention. There is no atomic
two-file transaction, filesystem CAS or automatic old-state rollback.

Only after successful validation, activation/no-change and both exports does
Root return `sharing_exported_NOT_restarted` / exit0. Expired access yields the
existing fixed need-refresh instruction / exit1; other failure gives fixed
operator-attention / exit1; invalid command is2. No Root message says that host
policy was applied, services restarted, sessions revoked or calendars available.

The future Windows wrapper owns expected-old host hash and ACL checks, exact
publication of BOTH validated policy files, app/ingress-proxy/reconciler RECREATE
for single-file binds, actual full source-runtime startup at normal UID10001,
canonical graph validation before existing store seeding and intended session
revocation. It must preserve existing coordinated database activation/history
guards. Mixed host pairs after partial publication can only be completed to the
EXACT reviewed new pair from retained validated exports under explicit local
review; unknown/missing exports stay stopped. Do not restore an old policy or DB.
No Windows wrapper, source-read-init operation, manual SQL, provider call,
service action, source flag or deployment is implemented by this operator delta.

The adopted BootstrapR3 code distinguishes its single kernel-readonly incoming
Desktop JSON transport from strict Linux protected copies. Consumer unit models
now exercise ST_RDONLY/fstatvfs/lseek and a projected0777 incoming file copied
to private0440. This is explicitly a new frozen dependency, not a modification
to the peer helper or native Windows acceptance. Its independent/native receipt
status is recorded separately in the handoff. Existing initialize/connect/
refresh/prepare function bodies and their prior tests remain unchanged.

## Explicit recovery and same-account reconnect (R4)

The publisher's independently reviewed recovery helpers are now consumed by
`refresh` and `reconnect`; they perform no hidden provider operation. Initialize,
initial connect, sharing preparation and apply method bodies are unchanged by
this delta. No TokenFile phase/schema, source/member grant, service, flag or
deployment is changed by implementing these commands.

An actual PUBLISH_PENDING record is always handled before a new request. If it is
pub0 with a stale initial sidecar, the public metadata-only initial-profile
reconciler first validates/rebuilds that sidecar using the actual encrypted new
candidate digest. This also works when access expired after the new PENDING was
durably recorded. It does not hydrate a Grant or publish expired access.

If the original pending access is expired, call the public expired reconciler
and RETURN one of the exact neutral statuses:

- `expired_effect_reconciled_new_attempt_required`
- `expired_unpublished_reservation_burned_new_attempt_required`

That invocation performs ZERO provider POSTs. Token values and original expiry
remain unchanged. A fresh still-valid pending operation resumes publication,
also with zero provider POSTs and without opening consent. It does not silently
perform a new operation even if the user chose reconnect. A separate explicit
command is required for any new request.

### Ordinary new refresh

READY may perform a new ordinary known-account refresh after a new higher
reservation. BLOCKED/AMBIGUOUS is eligible only with an actual retained durable
PENDING digest and exact current expected-base generation/raw SHA, not merely
that phase label. For a published account the previous candidate digest is
recomputed against the actual base; pub0's public planner additionally
authenticates the retained initial template. A lost REFRESHING response without
a digest is not blindly retried. Existing supported RETRYABLE behavior remains
the prior published-account path; this code does not create or infer that state
from generic provider errors.

The public planner freshly checks the complete protected snapshot and actual
highwater. The program durably writes a NEW REFRESHING operation before one real
`refresh_known_account` POST. It checks the actual returned fixed account,
subject/client/scopes and original UTC/monotonic expiry; actual new replacements
are persisted PUBLISH_PENDING before any bearer/registry write. For pub0, the
new encrypted digest binds the rebuilt initial profile, preserving existing
source UUIDs and inactive interpretation/ownership before normal publication.
No forced consent is inferred solely from expired access; no old POST is replayed.

### Reconnect means new explicit consent for the SAME account

`GoogleCalendarOperator.reconnect(present_consent=...)` and the closed private
`reconnect` command load and authenticate the existing connection/AEAD record
under the same real lease. They never delete a key, clear a descriptor, create a
replacement account or accept another subject. The real GoogleSetupFlow is
constructed with the ORIGINAL configured `expected_sub`, same client/scopes,
account UUID and household; no synthetic Grant, private seal or hydration is used.

For a published account, unknown REFRESHING can be durably classified
BLOCKED/AMBIGUOUS before this explicit fresh consent. The new public planner
then preserves current source IDs, exact provider calendar IDs, sharing/owner,
transport, interpretation, member grants and active flags while reserving a
higher reference. Pub0 requires its old template to authenticate against the
retained actual pending digest before it is replaced by a reservation.

The actual one-shot callback receiver binds on the fixed contained port before
the authorization URL is shown once in the private local terminal. The real
SDK produces fresh state/PKCE/nonce; the browser returns a fresh one-use code.
After consent presentation and a fresh complete-base check, the new REFRESHING
record is committed BEFORE `callback.receive()` performs its one POST. This is
new user consent, not a retry of the old exchange.

The real verified result must match original subject/account/household/client/
scopes. Its actual complete CalendarChoiceBatch must contain ALL existing
selected provider calendar IDs. A missing selected calendar rejects the whole
operation. Extra calendars or changed provider labels/timezones do not add,
drop, rename, reinterpret or rebind existing sources. The result's actual
replacement access/refresh values and original pre-POST issued_at plus UTC and
monotonic expiry are stored PUBLISH_PENDING before publication. A public
digest-checked pub0 sidecar reconciliation follows if needed; then the existing
expiry-enforcing publisher runs. The success status remains only
`access_published_activation_not_verified`.

Wrong subject, scope change, incomplete selected-calendar coverage, late expiry
or other unknown post failure leaves REFRESHING for explicit attention. There
is no automatic provider retry or fabricated fallback credential. Known
BLOCKED/INVALID_GRANT and BLOCKED/BINDING_MISMATCH remain unsupported by the
existing storage transition model; neither ordinary refresh nor reconnect may
relabel them or invent READY. Pub0 REFRESHING without a new publication digest
also remains attention with no automatic consent/template recovery or journal.

The actual user opens the URL themselves, only in their private local terminal.
No callback code, token, client secret, SDK debug output or complete SDK stdout
is sent to chat or printed as a result. Refresh has no callback port or prompt;
reconnect requires the same private interactive port/context as connect. The
separate Windows launcher must explicitly support that new command before use;
no packaging or real execution was performed in this source delta.

New tests exercise actual SDK Flow/OIDC signature verification, LocalCallback,
AEAD lease, reviewed domain recovery/planner/profile helpers and publisher with
only public dummy POSIX and lowest HTTPS/socket boundaries. They check neutral
zero-POST recovery then a separate new ordinary refresh, pub0 stale-profile
expiry without deadlock, actual pub0 known refresh and fresh consent, new
reservation before exchange, replacement persistence before publication, exact
source preservation, wrong-subject/scope and partial-choice rejection, original
monotonic expiry, known blocked-state refusal and the unbound pub0 crash limit.
The combined affected module includes the prior39 cases because refresh/main
are shared changes; unrelated SDK suites are not repeated or added to counts.
No actual private input, credential, browser/account, provider or deployment
acceptance is established by these synthetic cases.

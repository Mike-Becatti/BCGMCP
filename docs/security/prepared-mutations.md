# Canonical prepared mutations

Status: implementation in the uncommitted feature overlay over local baseline
`02968ac5ff38204680dcf0717a1e5aac7b6e767f`. No live policy, user database, or
connector effect is authorized by these APIs themselves.

## Resource and policy contracts

`SharingScope.PRIVATE` / `HOUSEHOLD` is independent of assignment. A shared card
may have an owner. `ResourceRef` appends `sharing_scope` (PRIVATE compatibility
default) and `target_kind` (EXISTING default). Trello must still establish explicit
visibility from trusted metadata before constructing a target; the default never
classifies legacy cards. Unknown/conflicting facts deny at the domain/runtime
boundary. Category selection only narrows.

`OwnershipScope.SELF` matches the actual assignee, either private or shared.
`SHARED` matches explicit HOUSEHOLD visibility, owner optional. `ASSIGNED` matches
a non-null known owner for separately named management grants. `ANY` is retained
for historical compatibility, not new family Trello grants. Exact principal,
action, operation, resource type, collection, policy and session checks still
apply. Role names grant nothing implicitly.

## Trusted connector directories

Existing policy JSON may contain `connector_directories`:

```json
[
  {
    "connector_audience": "trello",
    "collection_id": "synthetic-board",
    "people": [
      {"kind": "member", "external_id": "member-a", "principal_id": "00000000-0000-4000-8000-000000000001"},
      {"kind": "assignment_label", "external_id": "person-b", "principal_id": null}
    ],
    "visibility": [
      {"external_id": "private-marker", "scope": "private"},
      {"external_id": "shared-marker", "scope": "household"}
    ],
    "categories": [{"external_id": "category-marker", "category_key": "example"}]
  }
]
```

These are inert synthetic examples. Actual approved IDs belong only in ignored
deployment policy. IDs are exact and scoped to connector audience plus locked
collection; no shortlink/caller-ID fallback exists. Duplicate/conflicting
identifiers, cross-role label-ID overlap, and unknown principals reject config.
Null bindings recognize people without app access without granting an identity.

`kernel.connector_directories.for_collection(audience, collection_id)` returns an
immutable `ConnectorResourceDirectory` or None. Its mappings are
`person_by_member_id`, `person_by_label_id`, `visibility_by_label_id`, and
`category_by_label_id`. Existing `kernel.person_labels` remains available for
Todoist. Directory snapshots are immutable within each policy version; changes
require a higher version and existing session invalidation.

## Immutable prepared plan

`home_mcp_server.security.mutation_plans` exports:

```python
TargetFacts(resource: ResourceRef, revision: str | None, facts_sha256: str)
CanonicalPreparedMutation(
    tool_name, operation, intent_arguments, effective_payload, primary,
    affected, confirmation_summary, revision_digest, resolved_at,
)
```

Original closed validated intent and provider-ready effective payload are separate,
normalized, deeply frozen mappings. Each target is trusted upstream fact data,
never a wire-deserialized client claim. Affected policy targets must match the
same registered descriptor resource type/action/operation. Ancestor/destination
IDs and revisions of other types are domain-validated structural facts committed
to digests, not fabricated card references or implicit metadata grants.

`confirmation_summary` is exactly
`{schema_version: 1, summary: <nonempty string>, changes: <object>}`. Domain produces
authorized human-facing values, excluding provider fields/IDs. Security validates
and freezes this exact shape; it does not reconstruct model prose. Intent is
bounded to 32 KiB, effective payload to 64 KiB, preview to 16 KiB, affected targets
to 32. Plans are not emitted in logs or public status.

`security.proposals.canonical_task_digest(mapping)` computes
SHA256 of the fixed `bcgmcp-task-mutation-facts-v1` domain separator followed by
existing canonical JSON bytes. Inputs include schema version and purpose. This
commitment is not authentication. `arguments_sha256` remains the existing
`arguments_digest` of ORIGINAL intent, never effective payload.

## Coordinator APIs and discovery

The existing `SqliteProposalCoordinator` exposes:

- `authorize_preflight(context, tool_name, intent_arguments, *, now)` returns a
  `PreflightAuthorization`, not an AuthorizedToolCall. It grants only bounded
  internal fact resolution, requires exactly one permitted collection, and requires
  an exact Trello directory. Durable granted/denied audit commits before returning
  any token; audit failure fails closed.
- `validate_preflight(context, token, tool_name, intent_arguments, *, now)` checks
  the short-lived, purpose/session/policy/intent-bound preflight artifact.
- `authorize_prepared(context, prepared, *, now)` returns `PreparedAuthorization`
  with canonically authorized primary/affected calls and requires observations no
  older than 30 seconds, never future-dated.
- `create_prepared(context, prepared, *, now, lifetime=5 minutes)` persists an
  immutable encrypted plan and returns `ProposalPreview`; maximum lifetime is
  10 minutes and cannot exceed session expiration.
- `get_preview(context, proposal_id, *, now)`,
  `confirm_prepared(context, proposal_id, expected_binding_sha256, *, now)`,
  `get_status(context, proposal_id, *, now)`, and
  `cancel_prepared(context, proposal_id, *, now)` require durable same-principal,
  same-session, current-policy context. Frozen targets are reauthorized for
  preview/confirmation/cancellation; status reveals only the restricted receipt.
- `load_prepared_for_dispatch(context, evidence, tool_name, intent_arguments, *, now)`
  verifies confirmed evidence and original intent, returning the internal plan.
- `claim_prepared(context, evidence, current_prepared, *, now)` atomically compares
  freshly resolved facts and the full binding before returning a server-only
  `PreparedProposalLease`. Only one claim succeeds.
- `mark_executing(lease, *, now, current_prepared)` requires another fresh matching
  plan and current authorization; cached lease facts alone cannot execute.
- `validate_before_effect(context, lease, current_prepared, *, now) -> None` is
  the final synchronous callback after all Domain GETs/checks and immediately
  before the single provider write. It verifies the existing EXECUTING lease,
  durable active session/current policy, exact deadline, fresh primary/affected
  authorization and full binding in one transaction, committing its audit before
  return. It creates no claim/retry permission. Failure before IO records
  failed_before_effect through the existing outcome lease. A deadline reached at
  this authenticated pre-effect gate commits known-no-effect cleanup; ordinary
  expired in-flight housekeeping remains conservatively ambiguous.
- `record_prepared_outcome(lease, state, *, now, created_resources=())` records the
  known terminal result. A narrow HMAC outcome lease allows truth to be recorded
  after in-flight revocation; it never authorizes dispatch. Replays cannot execute
  again or change a terminal result.

`ToolSecurityDescriptor.requires_prepared_mutation` and its exact policy JSON field
must be true for new dynamic writes and match the runtime registry. Catalog
discovery uses audited preflight only. Static gateway authorization/proposal
fallback rejects flagged descriptors, and legacy store confirmation/claim/
transition methods cannot act on prepared rows. Generic `record_result` rejects
prepared leases; provider 2xx alone is not verified creation success.

## Wire and PWA adapter

Core owns non-model control methods `home/proposals/create`, `/preview`, `/status`.
Task lists/options remain under `home/tasks/*`. Create accepts only tool intent
plus the existing opaque context metadata, not a prepared plan or supplied facts.
PWA confirms the immutable preview fingerprint through the canonical gateway's
`confirm_prepared`; it cannot claim a proposal. Gateway `preview_prepared`,
`status_prepared`, and `cancel_prepared` use the same canonical store. Fresh
ingress/cookie/CSRF enforcement remains mandatory at the PWA HTTP boundary.

Preview fields: proposal_id, tool_name, action, operation, state, expires_at,
binding_sha256, arguments_sha256, preview. Confirmation fields: id, tool_name,
action, arguments_sha256, binding_sha256, opaque evidence. `tools/call` repeats
ORIGINAL closed intent; only the canonical effective payload is executable.

Public status contains proposal_id, state, updated_at, expires_at,
retry_allowed=false, and created_resources. Created resources expose only
resource_type, resource_id, parent_resource_id. Owner UUIDs, internal verification
digests, provider payload and generic full receipt dumps are excluded.

## Planned creation and actual receipts

`make_planned_create_target` constructs an operation-specific same-type target
with `target_kind=PLANNED_CREATE` and `resource_id=new:<exact operation>:<digest>`.
The digest commits to intent, effective payload, trusted initial owner/sharing/
collection, destination facts and initial facts. Core uses
`destination_facts_sha256=prepared.revision_digest` and
`initial_facts_sha256=TargetFacts.facts_sha256` so the coordinator can recompute it.
No provider ID is invented. Identical intended creations may share a planned
target, but separate canonical proposal IDs/nonces supply once-only execution.

`validate_target_resource_id` permits planned targets only for CREATE and rejects
the reserved namespace as an actual ID for all other operations. Existing-parent
checklist/item creation may authorize its real parent card and bind new child
ancestry/payload instead. No per-item ACL registration follows creation.

After one provider effect, Domain validates returned actual IDs and collection,
parent, injected classification/assignment facts through response/readback before
producing `CreatedResourceReceipt`. Security stores full receipts encrypted and
projects a restricted `CreatedResourceSummary`. Missing/mismatched receipts or
uncertain acceptance become ambiguous_after_dispatch with no retry. Unverified
provider IDs never become verified receipt/grant authority.

## Storage, restore and limitations

Migration 0008 preserves the complete 1–8 chain, expands ownership CHECK values,
adds versioned directory snapshots, prepared-row kind and encrypted-plan storage.
Bootstrap and staged restore validate schema 8; delivery remains schema 1. Restore
revokes sessions/codes, terminalizes pending/claimed proposals as failed-before-
effect, executing proposals as ambiguous, and removes all prepared ciphertext
inside the attached sanitation transaction, without external delivery or crypto.

Crypto is lazy-imported only for prepared-plan encryption: pinned `cryptography`
AESGCM with a 256-bit HKDF-SHA256 subkey derived from the canonical root using the
fixed `bcgmcp-prepared-plan-aead-v1` information label. Each encryption gets a fresh
96-bit nonce. AEAD associated data binds immutable row identity, context,
descriptor/operation, policy, dates, intent/resource commitments and aggregate
binding. No custom cipher and no crypto dependency on owner/legacy/bootstrap/
preflight paths. Core/PWA own dependency and generated hash-lock updates.

Ciphertext is removed at expiry or 15 minutes after a terminal update, on bounded
request processing. Every requested proposal also gets an exact deadline check
independent of the global 100-row sweep, before any decryption or confirmation.
Expired requested-row cleanup commits before denial; terminal status uses a fresh
validated transaction so a later error cannot restore purged data. Redacted audits
remain 30 days. Missing crypto, wrong key,
tampering, row swapping, unavailable audit or invalid context fail closed.

Core re-resolves facts before claim and execution; Domain revalidates again before
its one provider write. These reads reduce but cannot eliminate external TOCTOU;
use provider conditional revisions when available. Unknown effects remain
ambiguous and are not retried automatically. No live grants, memberships, task
changes, or activation occur merely by installing this implementation.

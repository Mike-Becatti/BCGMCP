# Read-only task ownership seam proposal

Status: the isolated schema/API is implemented in the uncommitted security overlay.
Chief aligned the minimal list/item target shape below. Runtime/connector/PWA
integration and the user's visibility decision remain separate release gates.
No live deployment-policy change is delivered by this document.
Reviewed against remote `origin/main` base
`a77a75c7bc0d181768c8be8766b549e468c89402` and the shared uncommitted overlay.

## Canonical authority and domain facts

The canonical package owns approved principal mappings, grants, exact operations,
policy versions, and session invalidation. The task connector resolves real task
labels, project membership, and ownership from trusted upstream data. Core obtains
that metadata from the canonical security dependency and enforces authorization
before any response is serialized or sent to the language model. PWA consumes the
same policy; neither UI allowlists nor caller-supplied owner fields grant access.

Existing `ResourceRef.owner_principal_id` is insufficient: current `PolicyRule`
does not compare ownership, and its task ID selector cannot independently constrain
a task's parent collection/project. Exact registry validation remains mandatory.

## Proposed configuration and metadata API

Add a top-level `person_labels` directory to canonical policy configuration:

```json
[
  {"label": "Person Alpha", "principal_id": "00000000-0000-4000-8000-000000000001"},
  {"label": "Person Beta", "principal_id": "00000000-0000-4000-8000-000000000002"},
  {"label": "Person Gamma", "principal_id": null}
]
```

Examples are synthetic. Actual labels and existing principal IDs belong in the
ignored approved deployment policy. The directory must contain every recognized
household person label, including people without active application membership.
`null` reserves a known label without creating a principal or grant. Display names,
relationship strings, roles, and email addresses do not imply label ownership.

Export immutable `PersonLabelDirectory(entries: Iterable[tuple[str, UUID | None]])`
as `kernel.person_labels` with:

```python
known_labels: frozenset[str]
label_for_principal(principal_id: UUID) -> str | None
owner_for_person_labels(labels: Iterable[str]) -> UUID | None
```

Normalize labels using NFC, trim, and casefold. Reject blank labels, duplicate
normalized labels, multiple label bindings to one non-null principal, and references
to an unknown principal. An absent directory or absent binding cannot establish
ownership. This is metadata, not a permission grant, and is not caller editable.

The domain owner must reject mixed person labels, even when a second label belongs
to a person represented by `null` or an inactive member. For this milestone,
unlabeled/unknown ownership is denied. Non-person task tags are not themselves
person labels; the connector owns their classification. An unknown would-be person
label must not be silently reclassified as an innocuous tag. Core must not derive
ownership by comparing only against active app users.
`owner_for_person_labels` accepts the domain-classified person facts only; zero,
multiple distinct, unknown, or null-bound labels return `None`. The core must drop
such tasks before invoking `batch_authorize`, even for an explicit `any` grant.

## Proposed ownership and collection matching

Append these optional fields without changing existing positional arguments:

```python
ResourceRef.collection_id: str | None = None
PolicyRule.collection_id: str | None = None
PolicyRule.ownership_scope: OwnershipScope = OwnershipScope.ANY
```

`self` matches only when the domain-resolved owner is non-null and equals the
verified context principal. A specified collection ID must exactly match the
resource's trusted parent project/collection. All existing principal/role,
action, exact operation, resource type, individual ID, expiry, and household
constraints continue to apply. No super-admin or adult role creates implicit
ownership access. Legacy `any` preserves historical semantics; new task grants
must set their intended ownership and exact collection explicitly.

A named-principal own-task grant therefore requires an exact VIEW operation,
resource type, collection ID, and `ownership_scope=self`. Household viewing, if
approved, uses a separate explicit named-principal VIEW allow with
`ownership_scope=any` and that same exact collection constraint. It is not a
role-wide grant. Existing deny precedence remains unchanged.
In Python, use exported `OwnershipScope.ANY` / `OwnershipScope.SELF`, not raw strings.
The JSON parser accepts the enum's string values. `SecurityFactoryConfig` appends
`person_labels` with an empty-directory default; factories pass it unchanged to
the kernel. No new environment variable or deployment file is required.

## Required Core and Tasks target agreement

The initial tool target and every returned item must use compatible descriptors
and resource types. `batch_authorize` currently accepts one registered tool
descriptor and rejects resource-type mismatches. Do not treat a whole project as
caller-owned merely to make its list tool visible.

One minimal compatible option is a registered `todoist.task` VIEW list descriptor
whose initial target is a server-created virtual task view:

```python
ResourceRef(
    household_id=context.household_id,
    resource_type="todoist.task",
    resource_id="collection:<configured-project-id>",
    owner_principal_id=context.principal_id,
    collection_id="<configured-project-id>",
)
```

The canonical descriptor JSON expresses that same target using
`target_scope="self_collection"`, `collection_id="<configured-project-id>"`,
and `resource_id="collection:<configured-project-id>"`. This resolver is VIEW-only
and ignores caller arguments; an unknown scope or inconsistent collection fails.
This provides PWA catalog parity; it does not replace Core's response filtering.

That owner describes an own-filtered view, not ownership of the project. It is valid
only if Core and the connector enforce the view: resolve each candidate task's real
owner and collection, batch-authorize the individual task resources, and serialize
only permitted items. A whole-project target has no personal owner and cannot
match `self`. A caller cannot turn an unfiltered read into this virtual view.

Core may instead choose separate collection/list and task/read descriptors, but
must publish how the registered per-item authorization operation is selected and
how PWA catalog authorization resolves the same targets. Identity must not choose
this shared runtime seam unilaterally. The exact descriptor ID/version/action/
operation/type/audience set must still match between configured and runtime
registries; do not weaken the factory equality gate to bypass a mismatch.

Filter before model context and response construction. Counts, project metadata,
sections, labels, parent/subtask details, pagination, errors, and nested task
references must not leak another person's data. Domain validation rejects mixed,
unknown, or ambiguous ownership independently of a household-wide grant. A metadata
snapshot needs a separate explicitly approved operation/grant.

## Persistence and migration proposal

Add `0007_task_resource_scopes.sql` after the complete existing 1–6 chain:

- Add `ownership_scope TEXT NOT NULL DEFAULT 'any' CHECK (...)` and nullable
  `collection_id` to `role_permissions` and `permission_overrides`.
- Add `policy_person_labels`, keyed by household, policy version, normalized label,
  with a nullable principal foreign key and uniqueness for non-null principal
  bindings within one snapshot. The directory is household and policy bound.
- Include directory entries and all new rule fields in current-snapshot equality
  checks. A same-version change must fail before seed mutation.
- Seed atomically with the existing `BEGIN IMMEDIATE` transaction. A higher policy
  version preserves history and triggers existing session-version increments and
  session revocation. Old contexts/proposals cannot acquire new grants.
- Update bootstrap, restore sanitation, schema/history validation, and migration
  tests together. Delivery schema remains unchanged. Do not add a migration file
  without updating restore's explicit canonical schema-version guard.
- Bind the full resource (including owner/collection/sensitivity/household) into
  a durable proposal digest. Existing pre-v7 proposals retain their history but
  cannot claim with an empty legacy digest; create and confirm a fresh proposal
  if a separately authorized non-VIEW workflow is resumed later. This milestone
  adds no write grants.

Missing metadata defaults to no ownership knowledge, not an inferred mapping. No
migration grants access to anyone or edits actual deployment memberships.

## Proposed approved-policy version 3 rollout

Policy version 3 and SQLite schema version 7 are independent version numbers.
First obtain the visibility decision. Then coordinate the exact server registry
with Core and use only its actual VIEW descriptors. The currently reported six-
descriptor policy versus two-descriptor runtime mismatch must be resolved by
removing active write descriptors and grants, not by relaxing registry equality.
Do not grant project metadata snapshots unless separately approved.

PWA writes only the approved ignored policy: full person directory, exact named-
principal VIEW grants, exact approved collection, and the chosen own/household
scope. No create, update, delete, complete, control, or administer grant is part of
this milestone. Connector and financial behavior remain outside this proposal.

Required evidence before activation includes self versus other-person denial,
missing owner, wrong project, same-role different principal, unapproved metadata,
mixed labels with inactive/unbound people, duplicate/unknown directory entries,
same-version metadata drift, upgrade/rollback/concurrent startup preservation,
stale sessions, forged owner arguments, catalog/cached-call denial, and no forbidden
data reaching serialization or model context.

## Next decision and ownership

Chief routes the user's visibility choice and the delivered API to Core/Tasks/PWA.
Identity owns the isolated metadata/scoping API, migration, and negative tests.
Tasks owns upstream classification and response shaping; Core
owns runtime dispatch/filter enforcement; PWA owns its adapter and approved ignored
configuration. No live database, policy, or membership was changed during implementation.

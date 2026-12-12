# Typed household task adapter

`home_mcp_server.integrations.tasks.domain.TaskDomainAdapter` owns provider facts,
classification, payload preparation and one-write transport. It does not grant
permissions or persist confirmations. Core supplies verified request context and
performs canonical collection authorization before invoking any provider read.

## Construction and reads

Constructor keyword arguments: `todoist`, `trello`, `directory`,
`canonical_digest`, and optional `context`. Supply one canonical
`ConnectorResourceDirectory` for one collection and Identity's
`canonical_task_digest` function. Construction performs no IO. Context is required
for mutation execution and default self-assignment. No role or display name
establishes ownership.

- `list_targets(*, cursor=None, label=None) -> TaskTargetPage` returns immutable
  candidate facts and an internal continuation cursor. Core signs/binds wire
  cursors to caller context and filters; it authorizes every actual item.
- `get_target(view_tool_name, target_id) -> TaskTargetFacts` accepts the routine
  list or card list VIEW operation and resolves the actual item.
- `project_authorized(facts)` is called only after item authorization. It omits
  collection/member metadata and includes only validated task/checklist display
  data. Checklist children inherit the authorized card; divergent advanced item
  assignments fail closed in this version.
- `get_option_facts(tool_name, target_id=None)` returns typed candidate assignee
  and column options. Core authorizes them before exposing their display fields.
  Option output is not a permission grant.

The directory uses `connector_audience`, `collection_id`, `person_by_label_id`,
`person_by_member_id`, `visibility_by_label_id` and `category_by_label_id`.
Trello visibility and single assignment are independent: a shared card can have
one known assignee, or no assignee. A private card requires a known assignee.
Conflicting visibility, unknown labels/members, unbound or multiple assignees,
and label/member disagreement hide the item. Existing cards are never retagged.

## Mutation bridge

`get_intent_schema(tool_name)` returns the original closed caller schema. An
assignment uses `assignee_option_id`, a configured assignment-label ID; it never
accepts a principal UUID. Omitted creation assignment defaults to the verified
caller. Explicit null means unassigned and is valid only for a shared task.
Nullable fields use JSON Schema `anyOf`; the transport validator must enforce it.

1. `resolve_target(tool_name, intent) -> TaskTargetFacts` performs GET-only
   preflight after Core's collection gate. Ancestors, list membership, explicit
   visibility, assignments and relevant metadata are bound into the digest.
2. Core authorizes the actual primary and affected resources.
3. `prepare_mutation(tool_name, intent, facts) -> PreparedTaskMutation` is pure.
   It returns immutable original intent, complete server-derived provider payload,
   a versioned human-readable preview, and a revision commitment.
4. Core creates and confirms a canonical proposal with the complete prepared
   binding. The preview omits provider IDs, principal IDs and provider payloads.
5. `revalidate(prepared)` recomputes facts and payload using GETs. A changed
   commitment requires a fresh proposal and confirmation.
6. `execute_once(prepared, *, before_effect)` requires Core's synchronous trusted
   in-process `Callable[[PreparedTaskMutation], None]`. It repeats final GET
   revalidation, verifies write mode, materializes request arguments, and invokes
   the callback with the fresh plan immediately before the one provider mutation.
   Core rechecks the canonical executing lease, session and policy at that point.
   No pre-effect network or slow work follows the successful callback. Omitted,
   invalid, asynchronous or denying callbacks cannot dispatch. Failure returns
   `failed_before_effect`; failures after dispatch remain ambiguous. Optional
   GET readback occurs only after the effect. The adapter never retries.

A new root card/task has `TaskResourceFacts.resource_id=None`; Core must use
Identity's `make_planned_create_target`, never invent a provider ID. New checklist
children retain the existing parent card as primary. Manager assignment and
visibility operations expose source and resulting ownership as affected resources
under the same exact operation; Core authorizes both.

`TaskMutationOutcome` contains `state`, `effect`, `created_resource_ids`,
`safe_result`, and `created_receipts`. The latter is a tuple of canonical
`CreatedResourceReceipt` objects populated only after actual response/readback
validation. Core forwards these as `created_resources` to the coordinator.
Receipts record facts, not authority. Test cleanup selects only exact validated
IDs from that test run's receipts; a title prefix is never cleanup authority.

Preflight failure returns `failed_before_effect`. A lost response, failed readback,
or missing/conflicting metadata after dispatch returns `ambiguous_after_dispatch`
without receipts. Provider APIs do not provide a general atomic conditional write
across all these operations, so the final GET/write race remains a limitation.

## Bounded version-one behavior

Todoist root tasks only: parent/subtask collateral effects are denied. Creation
and schedule changes support date-only `every day` with explicit English parsing;
timed creation is deferred until its timezone contract is defined. Existing timed
recurrence is preserved when closing. A verified recurring close reports
`occurrence_advanced` and its next due value, not permanent completion/deletion.
Owner/project/labels cannot be edited through ordinary routine intent.

Trello supports card create/edit/move/due-completion, checklist/item creation,
item edit/toggle, and separately authorized assignment/visibility changes. Every
target validates board/list/card/checklist/item binding. There are no ordinary
delete, archive, bulk move or list-structure operations. Marker-label provisioning
and any live tests remain separate reviewed operator work.

Personal routines in another app are not migrated, duplicated or claimed to sync.
Deployment and live user confirmation evidence must be recorded separately from
synthetic adapter tests.

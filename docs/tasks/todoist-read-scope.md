# Todoist read scope contract

Status: connector reads validated; caller visibility integration pending Chief handoff.

Examples are synthetic. Deployment identities, project IDs and live verification
evidence belong outside this technical contract. Source implementation and
deployment evidence must be verified separately before activation.

## Connector scope

The connector locks reads to the configured routine project. The project identity
and configured name must match before tasks are returned. This contract contains
no live household inventory or personal label directory.

`TodoistClient.list_tasks(label: str | None = None)` returns
`{"project": dict, "tasks": list[dict]}`. Every task must have a valid unique
stable ID and the locked project ID. A supplied label is applied both in the
upstream GET query and by exact, case-sensitive membership in each returned
task's `labels` array. Categories can narrow results; they cannot authorize access.
The client rejects malformed task labels for filtered reads, repeated pagination
cursors, and redirects. Provider bodies and network exception reasons are suppressed.

## Canonical interface observed before adapter integration

| Tool | Action | Operation | Resource type | Resolver resource ID | Inventory key |
| --- | --- | --- | --- | --- | --- |
| `todoist_list_daily_routines` | `view` | `todoist.task.list` | `todoist.task` | configured project ID | `tasks` |
| `todoist_get_daily_routines_snapshot` | `view` | `todoist.project.snapshot` | `todoist.project` | configured project ID | none |

Both descriptors use audience `todoist`, version `1`, and ID
`home-mcp.<tool_name>`. `runtime.py` currently owns their registration.
Each resolver has signature `(RequestContext, Mapping[str, Any]) -> ResourceRef`.
It currently ignores arguments and constructs a project-level resource using
`context.household_id`. The handler receives `AuthorizedToolCall` but passes
only its tool name and arguments to `call_todoist_tool`.

`server.py` verifies context and authorizes catalog entries. For list output,
it reconstructs each item as a `ResourceRef` containing its task ID, then calls
`kernel.list_authorized_resources(context, tool_name, resources, now)`.
These item resources have no `owner_principal_id`. The current policy matches
principal/role, action, operation, resource type and optional exact resource ID;
it does not infer ownership from a label or from `owner_principal_id`.

Therefore a broad `todoist.task.list` allow with no resource ID authorizes all
tasks. Project-only grants may expose the tool but return no items, because item
authorization uses task IDs. Neither behavior implements person visibility.

## Agreed domain helper contract

```python
from home_mcp_server.todoist import classify_todoist_task_person_labels

facts = classify_todoist_task_person_labels(task, kernel.person_labels.known_labels)
owner = kernel.person_labels.owner_for_person_labels(facts) if facts is not None else None
```

The helper signature is `(task: Mapping[str, Any], known_labels: frozenset[str])
-> tuple[str, ...] | None`. It uses Identity's canonical
`normalize_person_label` (NFC, strip, casefold) and accepts only exactly one
known person label occurrence. Malformed/empty/unknown/multiple/duplicate labels
return `None`. A known person with no app principal produces a fact, but the
canonical directory returns no owner, so Core must hide that task.

No trusted category allowlist exists for this milestone. Any unknown raw task
label hides the item, including a potential category. Categories cannot be
distinguished from unknown person labels yet. Category narrowing is deferred.
The domain helper contains no policy matching or principal configuration.

## Required handoff before user testing

The project coordinator must confirm intended visibility before grants are applied.
Personal routines remain scoped to their verified owner; broader scope must be
separately authorized and must not be inferred from a role.
Recommended initial person mapping is verified principal -> exact configured
person label, with missing mappings, unassigned tasks and multiple person labels
denied. Display names, roles and model-selected labels must not establish identity.

Core/Identity own the trusted mapping and canonical grants. Core first authorizes
a virtual own-filtered collection target through the same task VIEW/list
descriptor, then performs mandatory item batch authorization with task ID,
`collection_id` equal to the locked project ID, and the real canonical owner.
Filter before constructing structured output, text, or metadata. A role or
display name must never establish the owner, and project metadata is omitted.

Use the locked `client.list_tasks()` result for classification. Do not pass
`directory.label_for_principal()` directly as an upstream query: it returns a
normalized label, while the upstream label and connector query filter use exact
spelling. Normalize facts locally for ownership. Caller category arguments must
not broaden the authorized scope. Core owns their safe handling or rejection
until trusted category metadata exists.

The project snapshot includes collaborators and project metadata. Keep it denied
for the bounded own-task test unless that separate scope is explicitly authorized.
Set the family connector access to `read-only`; deny all mutation operations in
canonical policy as well. PWA owns environment/model/chat wiring, Core owns
dispatcher bindings, and changes to those seams go through Chief.

Before declaring user testing ready, verify PersonAlpha and PersonBeta each see only their
authorized task contents through chat, a forged other-person label cannot broaden
results, unassigned/multiple-person tasks are hidden, all write tools are absent
and rejected, and PersonBeta's logged-out session cannot call the connector.

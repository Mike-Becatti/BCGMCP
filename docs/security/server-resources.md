# Explicit actual-resource handlers

Canonical descriptor configuration supports `target_scope: "server_resources"`
for real internal handlers that authorize trusted actual resources after resolving
provider facts. It supports source and multi-item VIEW operations without inventing
a single event, virtual collection, dummy `AuthorizedToolCall` or permission engine.

This scope accepts only `action: "view"` and `requires_prepared_mutation: false`
(omission defaults to false). Tool/descriptor identity, resource type, exact
operation, audience, risk and freshness retain the existing descriptor contract.
The keys `resource_id`, `collection_id`, `sharing_scope` and `sensitivity` must be
**absent**, even when their values would be null or empty. No target resource is
constructed or defaulted by this branch. Existing `static` and `self_collection`
configuration and their resolver behavior remain unchanged.

The branch installs this exact public function:

```python
from home_mcp_server.security.resource_resolution import reject_single_target_resolution

def reject_single_target_resolution(context, arguments) -> NoReturn:
    raise PermissionError("tool.actual_resources_required")
```

The function never inspects context or arguments and never returns a target.
Ordinary single-target kernel resolution fails closed, including for callers
with otherwise sufficient grants. The canonical factory registry validator
requires the canonical function's **object identity** in both configured and
runtime descriptors whenever either one uses it. Wrappers, lambdas, copied
names, annotations or equivalent exceptions cannot stand in for that function.
Manually marked non-VIEW/prepared descriptors also reject. This identity is an
explicit resolver contract, not proof of trusted dependency/factory provenance.

Canonical SQLite bootstrap/reseed recognizes only this exact function and stores
SQL `NULL` in `tool_descriptors.static_resource_id` without calling it. That column
has been nullable since migration `0001`; no schema or migration is changed.
Other resolvers retain their existing metadata seeding behavior and actual IDs.
An invalid marked action/prepared flag rolls back the whole seeding transaction.
Policy evolution continues through existing version/session invalidation rules;
a target-free metadata row grants nothing.

The resolver alone is **not an executable handler, implementation, grant or
permit**. Core must pair each descriptor with a real hidden RPC handler and
validate the exact descriptor-to-real-handler union before policy load. Orphan
descriptors must fail startup. The legacy `tools/call` dispatcher must deny these
non-model bindings, and `tools/list` must omit them. This checkpoint adds no
runtime table, RPC route, model tool, descriptor registration or policy grant.

The actual handler must verify the opaque caller envelope before private
configuration, credentials or provider reads. It obtains server-owned current
facts and uses the same canonical coordinator's `authorize_resource` or
`authorize_resources` APIs with real `ResourceRef` values. Those existing APIs
do not invoke a single-target resolver: they validate durable current context,
policy, exact descriptor/type/operation and resource facts and commit audits.
Global context/policy/audit failures still abort; empty batches still validate.
Caller-authored serialized resources, ownership and metadata are not trusted facts.

For Calendar, source VIEW permits only independently authorized source metadata
and reads. It does not grant event details, summary or free/busy. Each actual event
requires its own current canonical decision. A method-selected projection ceiling
only narrows that decision. Supported capabilities are not user grants. Secret
selection continues through canonical pinned SourceReadAuthority, and the actual
broker's per-read and final publication gates remain required. Root must recheck
after response wrapping before output, and PWA must recheck the real current
session after child I/O before HTTP publication. This resolver supplies none of
those gates and cannot replace them.

The default family registry/profile/policy and owner entry points are not changed.
Any optional enabled registry requires its own separately approved matching policy
and real-handler composition. No policy migration, target ID, new role, schema,
provider/account configuration, source grant or financial access is added.

Focused validation uses the new explicit
`tests.security.test_server_resources_resolution` module and proportionate existing
parser/factory cases. Synthetic inputs and a temporary canonical SQLite store
prove malformed scope/action/target rejection, exact helper identity, legacy
single-target denial, unchanged static/self targets, and independently granted
actual-resource single/batch authorization with revoked-context denial. Runtime
binding/dispatcher, optional registry activation and deployed behavior require
separate Core integration tests; they are not established by parser unit tests.

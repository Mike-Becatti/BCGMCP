# Durable current VIEW batches

The existing canonical coordinator now exposes:

```python
SqliteProposalCoordinator.authorize_resources(
    context: RequestContext,
    tool_name: str,
    resources: tuple[ResourceRef, ...],
    *,
    now: datetime,
) -> tuple[ToolAuthorizationResult, ...]
```

This is a trusted in-process interface for server-resolved facts, not wire
deserialization, source selection, a secret permit, or a new policy engine.
Core must supply its verified FAMILY context and fresh trusted time. Domain/Core
establish actual source/entity/event classifications before calling. No target
resolver, provider, secret, network, descriptor registration, policy table or
schema change is included.

Only a registered current VIEW descriptor is supported. Controls, administrative
operations, prepared-only descriptors, aggregate `.snapshot` operations and
family-disabled financial descriptors fail globally. Authentication freshness is
a global prerequisite. Inputs are an exact tuple of at most 256 exact actual
`ResourceRef` objects. Wrong type, foreign household, malformed/noncanonical text
or UUID metadata, planned targets and reserved `new:`/`collection:` identities
invalidate the whole batch. The same qualified identity may not occur twice,
even with different owner/sharing claims. Collection is part of that identity.

There is no rule-derived collection allowlist. A well-formed ungranted collection
or owner/private classification may yield an ordinary policy denial, using the
same canonical kernel as existing single-resource authorization. This does not
verify provider facts or permit caller-authored collection/owner assertions.

One `BEGIN IMMEDIATE` transaction validates current durable session, membership,
role, principal, household and policy, validates the entire request, obtains
kernel decisions, and commits all per-item authorization audits. Ordinary policy
denials return `ToolAuthorizationResult(decision, None)`; allows include the real
registered descriptor/context/resource call with empty immutable arguments.
Order and tuple length match the input. No reason-string classification is used
to turn global failures into per-item results.

Invalid context, descriptor, structural input or changing policy/registry is a
global failure: a redacted denial audit commits, then
`PermissionError('authorization.resource_batch_denied')` is raised without any
results. Invalid initial contexts audit anonymously; unknown tool and denied
target IDs are not recorded. Database/audit failure rolls back and propagates,
including failure after earlier staged item audits. Nothing is returned until
every audit commits. Audits retain exact registered operation/risk, no arguments,
provider body, state, secret or owner data; retention remains 30 days with bounded
expiry cleanup on this path.

Even `resources=()` must validate current durable context, supported descriptor
and freshness and commit `resource.batch_empty` before returning `()`. It selects
no actual resource and establishes no source/collection or transport permission.
Empty, all-denied and successful tuples are not portable authorization artifacts.

Consumers may use ordinary denied entries to hide/lower a projection. They must
abort on global exceptions, never mask revoked context, policy/audit/database
failure as an ordinary item denial or availability-shaped success. Source access,
current source/account/binding and full interpretation fingerprints, cache/cursor
checks, per-page gates and final read-publication validation remain separate
Core/provider requirements. Repeat gates between batches and before publication.
Results describe checks at the supplied time, not future authority or an atomic
snapshot of external providers. Existing mutation confirmation/claim/final-effect
gates and single-resource authorization behavior remain unchanged.

Focused synthetic tests use temporary canonical SQLite and no live inputs:

```powershell
& 'C:\Program Files\Microsoft SDKs\Azure\CLI2\python.exe' -B -Werror -m unittest tests.security.test_resource_authorization_batch
```

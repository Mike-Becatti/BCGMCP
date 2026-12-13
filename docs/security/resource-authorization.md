# Actual-resource authorization

The existing `home_mcp_server.security.factories.SqliteProposalCoordinator`
exposes:

```python
authorize_resource(
    context: RequestContext,
    tool_name: str,
    resource: ResourceRef,
    *,
    now: datetime,
) -> AuthorizedToolCall
```

This is a trusted in-process interface. Core verifies the opaque dispatcher
context envelope for the FAMILY profile and constructs the resource from its
approved connector facts. Owner-profile contexts are not accepted by this facade.
Never deserialize a wire resource, owner, callable, descriptor, or authorization
result into this method. It performs no connector I/O, target resolution, secret
lookup, account provisioning, or dispatch.

The coordinator uses its existing kernel and server-registered descriptor. One
`BEGIN IMMEDIATE` transaction validates the current durable session, principal,
membership, role, session version, household status and policy version, evaluates
the existing exact action/operation/type/resource policy, and commits a redacted
authorization audit. Unknown tools, invalid contexts, foreign resources, and
ungranted targets deny. A denial is raised only after its audit is committed;
audit or database failure returns no authorization. Invalid-context events are
anonymous, and denied resource IDs and unknown tool strings are not recorded.
Audit retention remains 30 days, with bounded expiry cleanup on this path.

This interface accepts actual `EXISTING` resources only. Planned-create and
reserved `new:`/`collection:` identities and aggregate `.snapshot` operations are
outside this facade, even if an aggregate rule exists elsewhere. A CONTROL
descriptor must require prepared mutation. Multi-instance actual targets are
authorized directly; the method does not invent a collection target or require
the task preflight's exactly-one-candidate collection selection.

A returned `AuthorizedToolCall` is a decision for this observation, not an opaque
wire capability, session replacement, credential grant, execution lease, or
proof that external facts remain current. Its arguments are empty and immutable.
CONTROL authorizes preparation only: the existing immutable proposal,
confirmation, atomic claim, executing state, fresh-plan reauthorization and
`validate_before_effect` gate remain mandatory before any effect. A provider
requiring state for its preview must separately obtain VIEW permission.

Core must re-resolve current provider identity and binding facts and repeat
durable resource authorization before public read projection. Changes after the
transaction can invalidate the decision. This does not make external reads or
device effects atomic with SQLite, check provider registry freshness, or supply
rate limits, interlocks, emergency disable, or a production connector transport.

No schema migration, factory configuration, descriptor registration, grant,
startup profile, RPC, or deployment change accompanies this method. Existing
task preflights, proposals, mutations and lazy cryptography imports retain their
behavior. New providers remain off until their own integration is reviewed.

Focused synthetic validation:

```powershell
& 'C:\Program Files\Microsoft SDKs\Azure\CLI2\python.exe' -B -Werror -m unittest tests.security.test_resource_authorization
```

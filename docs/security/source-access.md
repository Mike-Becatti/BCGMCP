# Source read-access prototype

This in-process composition is unregistered and has no production registry,
secret backend, source configuration, transport, account, descriptor or grant.
It does not activate a provider or expose a browser/MCP route. The existing
canonical coordinator owns all durable identity, policy and authorization audit.

The new module is `home_mcp_server.security.source_access`:

```python
SourceReadAuthority(
    coordinator: ResourceAuthorizer,
    registry: SourceBindingRegistry,
    secrets: SecretStore,
    *,
    read_tools: Mapping[str, str],
    clock: Callable[[], datetime],
)

authorize_source_read(context, connector_audience, source_id,
                      *, expected_fingerprint=None) -> SourceReadAccess

resolve_read_credential(context, connector_audience, source_id,
                        *, expected_fingerprint: str) -> SecretValue
```

Core must inject its real canonical coordinator and a trusted current registry.
A protocol-shaped authorizer or registry is not proof of durable authorization
or freshness. The immutable `SourceBindingSnapshot` is deliberately not a
current-registry implementation. No filesystem loader or fallback is supplied.

`read_tools` is a copied, closed server-owned mapping, not request metadata. It
can select only these exact VIEW contracts, with their registered tool names:

| Audience | Operation | Resource type |
| --- | --- | --- |
| calendar | calendar.source.read | calendar.source |
| home_assistant | instance.read | home_assistant.instance |

No descriptors or policy entries for these operations are created by this code.
Missing/mismatched mappings, actual registered calls or inactive source/account
bindings deny. Source UUID, household, audience and the full current fingerprint
must match. The actual returned call must bind the same context/resource/tool,
exact VIEW action/operation/type/audience, decision policy/risk metadata and empty
arguments. An empty mapping leaves both audiences unavailable.

`SourceReadAccess(binding, fingerprint, call)` is frozen and redacts its repr. It
describes one observation. It is not a portable authorization/credential token;
the credential method accepts neither it nor an arbitrary `AuthorizedToolCall`
or `SecretReference` as proof. These objects are never wire-deserialized.

Credential resolution independently looks up the source/account and selects
only that exact versioned reference. It compares the expected full fingerprint,
then calls the canonical audited `authorize_resource` with a fresh clock **before**
`SecretStore.resolve`. After secret lookup, it repeats current registry lookup,
fingerprint comparison and durable canonical authorization/audit with a fresh
clock. A change or revoked context returns no secret and tries no other version,
account, source or ambient/latest credential. Account custodian and permitted
caller may differ; only canonical source policy grants access.

The expected full binding fingerprint includes the required server-derived
interpretation fingerprint. Core must first bind the complete trusted read
specification (including Calendar interpretation limits/profile/zone/scope or
HA approved identity manifest), not merely HTTP shape or a caller digest.
Interpretation drift during lookup therefore denies return even when account,
credential, endpoint and binding versions are unchanged.

The façade neither reveals nor serializes the value. It returns only an exact
`SecretValue` to the future trusted Core read-transport factory. Secret-port
exceptions and wrong return types become the stable
`SourceAccessError('source.credential_unavailable')` without provider/reference
text. Returned coroutines are closed and rejected. Canonical authorization,
audit, registry and database exceptions are outside that catch and propagate;
they must abort a read, never become item hiding, Unknown, a weak fallback, or a
successful availability-shaped response. The canonical coordinator commits each
source authorization audit; no independent audit authority is added here.

This is a source-level credential-selection gate, not complete provider access.
It does **not** enforce entity/event/admin prerequisites, endpoint scope,
credential-account provenance, or final publication on its own. Before calling
it, Core's future factory must check all known entity/admin requirements and
construct only a fixed-source/account read-only transport. Per-event privacy may
be known only after an authorized source acquisition and must still be filtered
and audited before publication. Providers and UI must receive no SecretStore,
raw reference, secret resolver, caller URL or Authorization-header capability.

Every provider page/read must have a required synchronous gate outside provider
availability catches. Recheck current source/binding and durable permissions on
cache hits, between pages and after all I/O immediately before any public output.
Rotation/revocation or endpoint/reference/source/account changes invalidate old
fingerprints, transports and cursors. The current registry's real freshness and
rollback behavior and the secret backend's exact immutable version semantics
remain future contracts. No local check makes secret access or provider I/O
atomic with a later external change; final read/effect gates remain mandatory.

No effect-credential method, batch authorization, mutation lease, network call,
retry, OAuth flow, or write path is implemented. Source VIEW is never control or
dispatch authority. Existing proposal/claim/executing/final-gate semantics remain
unchanged. There is no new role, permission parser, policy table or schema.

Focused tests use real temporary canonical SQLite plus synthetic registry and
secret ports, and no active configuration or credentials:

```powershell
& 'C:\Program Files\Microsoft SDKs\Azure\CLI2\python.exe' -B -Werror -m unittest tests.security.test_source_access
```

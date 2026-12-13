# Source-binding metadata

`home_mcp_server.security.source_bindings` contains pure frozen registration
metadata, a fingerprint function, and an in-process current-registry Protocol.
It performs no filesystem loading, secret resolution, policy evaluation,
database access, provider calls, descriptor registration, or activation.

`AccountBinding(account_id, household_id, connector_audience, provider_kind,
account_version, credential, provider_account_key=None, active=False)` binds one
logical account to its exact `SecretReference`. `SourceProvider.GOOGLE` and
`ICLOUD` use audience `calendar`; `HOME_ASSISTANT` uses `home_assistant`. These
typed enum values must be constructed explicitly. The secret reference's
`provider` names a secret backend, independently of the connector provider.
Exactly one typed principal/service-account custodian is required. An active
account requires an explicit provider account key; that metadata's presence is
not proof that an actual provider account or credential has been verified.

`SourceBinding(source_id, account, binding_version, resource,
provider_source_key, endpoint_policy_id, endpoint_policy_version,
transport_fingerprint, interpretation_fingerprint, active=False)`
binds that account to a canonical actual source resource. The resource household
must match the account. Its type is `calendar.source` or
`home_assistant.instance` for the corresponding audience; its ID and collection
are the canonical source UUID. Private sources require a typed owner; shared
sources may retain an owner or have none. An active source requires an active
account. No users obtain access because metadata is shared or active.

Flags are exact booleans, IDs non-nil UUIDs, versions exact integers in
`1..2**63-1`. Opaque strings are bounded, UTF-8 encodable and already NFC, with
no surrounding whitespace or control characters. Noncanonical opaque text is
rejected instead of silently normalized into another identity. Endpoint policy
IDs are bounded ASCII identifiers and transport digests lowercase SHA256 hex.
The models cannot verify that a custodian belongs to a household, a provider key
is genuine, or a transport digest describes a secure endpoint; a future trusted
loader and reviewed integration must establish those facts.

`source_binding_fingerprint(binding) -> str` commits versioned, domain-tagged
canonical metadata: source/resource/household/account identities, owner/sharing/
sensitivity, provider kind/account/source keys, both active flags and versions,
the entire secret reference including custodian/version, and endpoint-policy ID
and endpoint policy version/transport digest plus interpretation digest. Secret values are neither read nor hashed. Ordering is
canonical; null and text remain distinct. Same-version secret-reference or
endpoint substitution changes the digest. The digest is internal metadata, not
a permission, secret permit, encryption, or proof of current configuration.
Core must derive and verify the transport digest from the full approved endpoint
policy, including its version. This metadata module only validates digest format;
it neither constructs a network policy nor proves the supplied policy is safe.

`interpretation_fingerprint` is required exact lowercase 64-hex metadata. Core
must derive it from the complete closed, trusted read/interpretation specification,
not a caller value or an HTTP-request digest alone. For Calendar that includes
zone, parser/query limits, profile and scope; for HA it includes the approved
identity manifest. The security model validates the digest's format and commits
it, but does not construct or verify that specification. Even a same-version
interpretation change invalidates the full binding fingerprint.

This addition uses canonical payload `schema_version=2` and purpose
`connector-source-binding-v2`; there is no v1 fallback. Older constructors missing
the field fail closed. No active persisted source bindings exist, so no database
migration or active-configuration edit accompanies this change. Future consumers
must use the reviewed constructor and derive the trusted interpretation digest.

`SourceBindingSnapshot(bindings)` copies bounded metadata into an immutable
lookup. `require(household_id, connector_audience, source_id)` returns only a
matching active binding; unknown, inactive and cross-scope requests have the same
`SourceBindingError('source.unavailable')`. Duplicate source IDs, conflicting
account-ID definitions, and two aliases for the same account/upstream source are
rejected. Multiple different sources may share the exact same account binding.
Snapshot lookup performs no per-person authorization and has no clock or
freshness guarantee. It deliberately does **not** implement `resolve_current`.

`SourceBindingRegistry.resolve_current(household_id, connector_audience,
source_id, *, now) -> SourceBinding` is only a trusted in-process Protocol. An
object satisfying its shape does not prove freshness, revocation or loader
integrity. No production implementation is included. Future lookup must use
protected authoritative configuration or an equivalently verified current
generation and reject missing, malformed, stale or ambiguous data without old-
config/ambient/latest fallback. Versions must not be reused or reduced. A static
snapshot cannot detect file changes or enforce rollback resistance after a
restart. Restore, rotation/revocation and deployment provenance still require
review before any provider resumes.

Source-to-account registration is standing operator delegation for that source;
credential custodian and allowed caller need not be the same person. Canonical
policy alone grants the caller access. No role, ACL, grant, actual account,
credential, upstream URL or source configuration is created by these models.
Public/browser requests must never deserialize these objects or supply owners,
accounts, references, endpoint policy, provider URLs or fingerprints as authority.

The committed `SqliteProposalCoordinator.authorize_resource` remains available
for trusted actual-resource decisions. Source-specific access/credential
selection, durable batch projection-result semantics, protected loader, bound
transport factory, per-page and final publication gates, and real mutation
lease/final-effect wiring are **future** work. A generic VIEW call is not a
portable secret permit. New source read operations/descriptors/grants have not
been registered. Providers remain off until independently reviewed integration.

Only synthetic tests are needed for this metadata slice:

```powershell
& 'C:\Program Files\Microsoft SDKs\Azure\CLI2\python.exe' -B -Werror -m unittest tests.security.test_source_bindings
```

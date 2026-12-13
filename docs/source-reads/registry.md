# Protected current ReadSpec file registry

`source_read_registry.ProtectedReadSpecRegistry(fixed_absolute_linux_path)` is a
real file-backed implementation of the committed `SourceBindingRegistry`
lookup shape. It has no default path, environment/configuration discovery,
startup hook, tool, RPC, credential backend, grant or provider. Constructing it
does not open a file. No actual source document is supplied by this slice.
The loader is **OFF** until a separately reviewed trusted factory, source
configuration, producer provenance and permissions exist.

```python
registry.resolve_current(household_id, connector_audience, source_id, *, now)
# -> exact canonical SourceBinding
registry.resolve_spec_current(household_id, connector_audience, source_id, *, now)
# -> exact immutable ReadSpec
```

The fixed constructor path is selected only by trusted server code. A user/UI
cannot select a file, account, endpoint or reference. Lookup arguments are exact
nonzero UUIDs and `calendar | home_assistant`; `now` must be aware. `now` is not
a session/policy check: canonical `SourceReadAuthority` performs those checks.
Each method freshly opens and reads the complete document on every invocation,
including the second lookup after a secret-port call. There is no mtime cache,
TTL, stored last-good result or fallback if a source disappears or bytes fail.

## Closed document schema

Schema v1 is UTF-8 JSON with at most **1 MiB** and **64 specs**. Every object is
closed, and all listed fields are mandatory, including nullable values and
booleans. Duplicate keys at every depth, floats, nonfinite constants, malformed
UTF-8, noncanonical/zero UUIDs, extra keys, wrong types, invalid versions and
unknown enum values reject. There are no literal credential values.

The only public example is an inactive empty synthetic document:

```json
{"schema_version":1,"generation":1,"specs":[]}
```

An entry in `specs` has exactly:

* `binding`: every canonical `SourceBinding` field: `source_id`, `account`,
  `binding_version`, `resource`, `provider_source_key`, `endpoint_policy_id`,
  `endpoint_policy_version`, `transport_fingerprint`,
  `interpretation_fingerprint`, `active`.
* `transport`: `profile`, `endpoints` and `methods`, exactly the frozen
  `TransportSpec` representation.
* `interpretation`: `provider`, `label`, `parser_profile`, `query_profile`,
  `limits`, `calendar_timezone`, `week_start`, `devices`.
* `binding_fingerprint`: the full lowercase canonical v2 fingerprint of the
  resulting binding. It must match the existing canonical implementation.

`account` has `account_id`, `household_id`, `connector_audience`, `provider_kind`,
`account_version`, `credential`, `provider_account_key`, `active`.
`credential` is **only** the existing `SecretReference`: `provider`, `opaque_id`,
`version`, `owner_principal_id`, `service_account_id`; exactly one custodian is
nonnull. Source ownership and actor identity are distinct from that custodian.
`resource` has `household_id`, `resource_type`, `resource_id`,
`owner_principal_id`, `sensitivity`, `collection_id`, `sharing_scope`, `target_kind`.
Scope and actual-target constraints are enforced by canonical constructors.

`limits` has all eight `ReadLimits` integer fields: `max_gets`, `max_pages`,
`max_items`, `max_total_bytes`, `max_page_bytes`, `aggregate_seconds`,
`request_seconds`, `max_output_bytes`. `devices` is a bounded array of
`{binding,label}`. Each device binding has `id`, `household_id`, `instance_id`,
`identity`, `status`, `operations`; identity has `registry_id`, `entity_id`,
`platform`, `unique_id`, `device_id`. These are protected maximum-scope metadata,
not user permissions or evidence that an external identity is current.

Existing `AccountBinding`, `SourceBinding`, `SourceBindingSnapshot` and
`ReadSpec` constructors enforce scope, duplicate/upstream/account consistency,
strict enums, full interpretation and transport digests, metadata limits and
the approved entity shape. The loader does not duplicate policy. It does not
normalize ambiguous identifiers or silently compute replacement digests to make
an invalid document acceptable. Parser/query/transport profiles are committed
metadata; actual supported factory behavior remains a separate requirement.

## Process-local generation protection

`generation` is an integer in `1..2^63-1`. Under one instance lock, a valid
document advances the observed high-water generation and raw-byte SHA-256.
A lower generation or different bytes at the same generation deny. Even a
whitespace-only edit must use a higher generation. Removing/disabled sources
return no result; no old spec survives as a fallback. Higher valid generations
may intentionally rotate metadata/references or disable/remove a source.

This is **process-local** observation only. Recreating the registry or restarting
the process resets its high water. There is no signed-producer, durable rollback,
mount provenance, or external-provider currentness claim. Atomic trusted file
replacement is supported between reads; replacement during a read fails closed.

## Linux protection and runtime readability

On unsupported platforms, including Windows, resolve fails **before opening or
reading file contents**. There is no Windows-DACL approximation. Required Linux
FD/open/xattr APIs must exist, and inability to inspect ACLs is unavailable.
No operation changes permissions, ownership, ACLs, mount flags or configuration.

The policy is fixed for trusted runtime UID:GID **10001:10001**:

* Walk from `/` using directory FDs, `O_NOFOLLOW`, `O_DIRECTORY`, `O_CLOEXEC`;
  the final regular file is also opened `O_NOFOLLOW` and `O_NONBLOCK`.
* Every ancestor is root owned, has no group/other write or special mode bits,
  and is traversable by that runtime identity. System ancestors may have ordinary
  nonwritable public traversal modes such as `0755`.
* The immediate parent is private: root ownership, no other access, no group
  write, and `0750` or `0550` with runtime group `10001`. Root-only `0700`/`0500`
  are recognized protected layouts but **not runtime traversable**, so deny.
* The file is root owned, private, regular, has one link, no executable/special
  mode bits and no other access. Runtime-readable layouts are root:`10001`
  `0640` or `0440`. Root-only `0600`/`0400` cannot yield a runtime read result.
* POSIX permission class selection is owner **then** matching group **then**
  other. Missing owner permissions cannot be rescued by group-bit OR tests.
  Actual OS opens also enforce the process's real credentials. The future
  factory/deployment must establish the real runtime identity/group layout.
* Any `system.posix_acl_access` or `system.posix_acl_default` xattr on any opened
  component rejects. The loader does not try to interpret extended ACLs or
  claim equivalent rights from simple mode bits when ACLs may override them.

The read is bounded before and during I/O. File device/inode, owner/group,
mode/link count/size and nanosecond mtime/ctime are checked before/after.
The entire path chain is reopened and compared, including ACL/protection checks,
to reject a replaced file or ancestor. All owned FDs close on success or error.
Changing unrelated directory metadata may conservatively deny a read.

This does not lock an external root-owned producer out of subsequent changes or
provide a filesystem/provider CAS. A read-only mount and trusted configured mount
origin are **future factory/deployment prerequisites**, not inferred from stat,
path, digest or file ownership. No restart rollback guarantee is implied.

## Canonical authority and publication

The registry chooses no secret and grants no access. It supplies fresh selected
facts to committed `SourceReadAuthority`, which commits source authorization
before one pinned `SecretStore.resolve` and reloads/revalidates afterward.
Only a `SecretReference` is decoded; this module never imports/instantiates a
secret backend or calls `SecretValue.reveal`.

A future consumer still needs source and actual target/admin grants, per-request
durable context/audit gates, exact current provider classification, and a final
current-source plus durable VIEW/audit gate before public projection. Registry
lookup cannot replace those gates. No role/custodian/active flag is a grant.
No calendar/device source is registered or activated by this checkpoint.

## Focused proof and limits

```powershell
& 'apps/family-pwa/backend/.venv/Scripts/python.exe' -B -Werror -m unittest tests.test_source_read_registry
```

Tests use synthetic documents, a temporary **synthetic** file for replacement,
mocked Linux FD/metadata operations, and one temporary canonical SQLite fixture
with a fake secret port. They cover fresh repeated reads, credential rotation,
source removal/inactivation, invalid/oversized/closed schemas, digest/scope/enum
drift, duplicate sources, generation rollback/same-generation changes, actual
authority rechecks after interpretation drift without secret reveal, unsupported
platform ordering, permission-class precedence, runtime-group layouts, ACLs,
symlinks/nonregular/hardlinks, inode/ancestor changes and missing files.

Mocked Linux metadata on Windows is **not actual Linux permission proof**. Real
Linux UID/GID/open/no-follow/ACL behavior requires a separately reviewed isolated
proof before any production use. No actual private source configuration, keys,
account, provider, production DB/session, held file or global discovery is used.

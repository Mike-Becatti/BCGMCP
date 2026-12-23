# Operator calendar access compiler

`home_mcp_server.security.calendar_access` compiles trusted operator metadata into
a **draft**, using existing canonical policy types. It cannot authenticate an
operator, consent to Google access, read credentials, publish files, seed a
database, register tools, apply policy, or restart anything. No family settings
endpoint, setup command, OAuth flow or encrypted vault is implemented here.

Invocation belongs in a separately reviewed OS-controlled setup process. Neither
household roles, source VIEW, calendar ownership, credential custody nor a chat
instruction is setup authority. A future web publisher needs a real canonical
administrative mutation boundary; it cannot reuse this pure function as one.

## Public API

```python
compile_calendar_access(
    draft: CalendarAccessDraft,
    *,
    base: SecurityFactoryConfig,
    sources: tuple[SourceBinding, ...],
    registry: DescriptorRegistry,
    managed_manifest: CalendarRuleManifest | None = None,
) -> CalendarAccessCompilation
```

All new records are frozen, slotted dataclasses with redacted default reprs.
They are typed in-process contracts, **not** a JSON deserializer or wire authority.
Unexpected constructor fields are refused. An eventual file/UI adapter must
validate its closed JSON shape and canonical UUID strings before constructing
these records; never take credentials or authorization codes through chat.

- `CalendarAccessLevel`: `hidden`, `busy`, `titles`, `details`.
- `CalendarAccessRow(member_principal_id, source_id, provider_calendar_id,
  normal_ceiling, private_ceiling=HIDDEN)`.
- `CalendarAccessDraft(household_id, expected_policy_version,
  expected_base_digest, expected_descriptor_digest, expected_member_digest,
  expected_catalog_digest, rows=(), expected_managed_manifest_digest=None)`.
- `CalendarManagedRule(rule: PolicyRule, sha256)`.
- `CalendarRuleManifest(policy_version, policy_digest, descriptor_digest,
  catalog_pins, catalog_identity_pins, managed_rules, digest)`.
- `CalendarAccessCompilation(candidate_policy, descriptors, review, manifest,
  base_digest, candidate_digest)`.

`candidate_policy` is an existing immutable `PolicySnapshot` at base version+1;
`descriptors` is a tuple of the supplied canonical descriptor objects. `review`
includes explicit Hidden rows for missing active-human member/source pairs.
Service/inactive members receive no generated rules. The review expresses
requested maximum ceilings; preserved explicit denies can reduce effective
permissions. Only the canonical runtime decides actual access.

Digest helpers for the trusted adapter are `calendar_base_digest`,
`calendar_member_digest`, `calendar_descriptor_digest`, `calendar_catalog_digest`,
`calendar_policy_digest`, and `calendar_rule_digest`. They use existing canonical
normalization with `calendar-access-*-v1` purpose separation. Expected digests
must come from the operator's independently trusted snapshots/publication record,
not be copied from an untrusted submitted document. Hashes detect substitution;
they do not establish operator or provider identity.
Non-NFC metadata is rejected before the shared normalizer runs, avoiding digest
collisions between distinct literal policy identifiers. Digest traversal is
bounded to64 levels, one million nodes and65536 characters per string.

## Inputs and bounds

Only exact canonical `SecurityFactoryConfig`, `SourceBinding`, `DescriptorRegistry`
and policy types are accepted. Sources are a household-specific Google/calendar
snapshot, at most64; mixed/foreign households, duplicate source UUIDs or duplicate
account/calendar pairs fail. The account's stable provider identity must be
verified by the future trusted producer, not by this compiler. Positive rows
require source/account active in the *prospective reviewed candidate*. Inactive
catalog entries may remain Hidden; their preservation grants no capability.

Rows use actual nonzero UUIDs and must exactly match an active canonical member
and the source's opaque provider calendar key. No name/email/order join, alias
such as `primary`/`default`/`*`, role-wide grant, service-account grant, caller
resource or owner inference. There are at most4096 rows/review pairs,
32768 policy rules and256 descriptors. Versions are exact positive integers up
to2^63-1; exhausting the version range fails. Private ceiling cannot exceed
normal ceiling. Missing rows and omitted private preferences are Hidden.

The supplied registry must retain every base descriptor by **object identity**.
Only complete Google4 additions are permitted. The four read contracts require
VIEW, calendar audience, exact operations/types and the public canonical
`reject_single_target_resolution` resolver. Existing noncalendar descriptors are
preserved. The registry is rechecked before returning a snapshot; mutation during
compilation fails. This is consistency of a trusted operator object graph, **not**
proof that Root handlers/factory are actually bound. Descriptor fingerprints commit
public descriptor metadata and resolver contract category, not arbitrary resolver
closure implementation. Real Root loading must independently validate provenance,
exact active registry and matching policy before use.

## Privacy compilation

Current domain classification inherits source owner and source collection; Google
`private` and `confidential` narrow event sharing to `PRIVATE`. Event organizers
are not canonical owners. Google account/calendar privacy is not synonymous with
an event's explicit visibility flag; normal/default events follow the normal
ceiling. No Google ACL is changed.

The compiler uses exact principal UUIDs and source UUID collections:

| Preference | Exact event operation prefixes |
| --- | --- |
| Hidden | none |
| Busy | `calendar.read.free_busy` |
| Titles | Busy plus `calendar.read.summary` |
| Details | Titles plus `calendar.read.details` |

Every positive row also gets a separate exact `calendar.source.read` gate, scoped
by source resource ID and collection. Source VIEW alone grants no events.

For `HOUSEHOLD` sources, normal prefixes use `SHARED`, which excludes explicitly
private/confidential events. Only an explicit private ceiling adds `ANY` event
prefixes, scoped to that exact principal/calendar. Because private<=normal, these
extra prefixes never raise normal access. For example normal Details/private Busy
permits private timing but no private title, description or location. There is
no `SELF`/`ASSIGNED` shortcut for source owners, adults or administrators.

For a `PRIVATE` source, normal and explicitly private events have the same existing
policy classification. Unequal ceilings are rejected as
`calendar_access.unsupported_privacy_separation`. Equal ceilings require the
explicit private preference; Hidden/Hidden grants none. The compiler never
relabels a source or adds an ACL field to manufacture this distinction.

Busy exposes timing/all-day/busy/time zone; Titles adds title; Details adds
description/location. No attendees or controls. Request caps may narrow the
ceiling, which is why all lower operations are explicitly granted.

## Rule ownership and replacement

Unmanaged noncalendar rules and all explicit denies are preserved. Any unmanaged
calendar ALLOW conservatively rejects the compile, even if it might be unrelated;
this prevents legacy role/global/private allows from defeating Hidden. A managed
slice is replaced only when the previous manifest's policy version/digest and
descriptor digest match the actual base and the independently expected manifest
digest. Each owned rule must match its hash, deterministic compiler UUID, exact
shape and an actual base rule. A manifest cannot claim an unrelated task rule.
Changing a manifest and its digest does not replace the trusted expected digest.

Full catalog pins bind source fingerprints. Separate identity pins bind household,
account UUID, provider-account key and provider-calendar key. Their IDs/digests
are included in the manifest. The guard compares the immediately prior supplied
manifest/catalog; it is not permanent identity history after a source has been
fully removed. While a source remains pinned, reusing its UUID for a different
account/calendar identity is rejected. After full removal, a new explicit
operator row is a new choice; missing rows remain Hidden. The producer MUST
allocate a fresh source UUID for a new or re-added source absent from the current
catalog. Freshly reviewed credential/binding-version rotations
are allowed; stale expected catalog digests fail. Missing source rows/sources
remove old managed grants. A full producer registry must preserve unrelated,
inactive, foreign and orphan records separately; this compiler never publishes
or truncates that registry.

## Application remains separate

No output is an apply capability or portable allow. There is no hot-reload/CAS or
multi-file atomicity claim. A future operator publisher must stop/fail-close the
canonical runtime, revalidate base/member/catalog/registry and immutable versions,
perform a security-owned compare-and-swap/publication audit, publish matching
policy/source/token-reference generations, then rebuild the actual canonical
factory/registry. Existing seeding helpers are not that complete publisher.
Reductions/revocations precede credential cleanup; refresh must not resurrect
removed grants. Credentials, callback codes and context keys remain outside the
draft/compiler and ordinary logs. Existing30-day audit rules remain unchanged.

No existing authentication, authorization, model, runtime or schema file is changed.
The focused synthetic tests use the real `PolicyEngine`, stable Google event
normalization/classification and blocked socket/DNS ports. They are policy/compiler
evidence, not session, publication, provider, native, UI or deployment acceptance.

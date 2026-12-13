# Dormant Google canonical read broker

`source_read_broker.GoogleReadBroker` is an internal, Google-only composition.
It has no RPC, server/profile registration, model tool, App/backend wiring,
navigation, cache, cursor, controller, proposal or write path. It is disabled by
default. No actual source configuration, credentials or grants are introduced.
HA, connection status/guide and CalDAV agenda are not implemented here.

```python
GoogleReadBroker(security, registry, secrets, tools, *, enabled=False,
                 clock=trusted_utc_clock, monotonic=trusted_monotonic_clock)
broker.read_calendar(verified_context, source_id, *, chosen_date, kind)  # bytes
```

`chosen_date` is an explicit `date`, and `kind` is the committed `WindowKind`.
There is no caller timezone, account, endpoint, label, credential, owner, policy,
projection claim or provider ID input. The source UUID is an opaque handle, not a
grant. The RequestContext is already verified at an internal boundary; this
broker does not deserialize or authenticate a wire envelope.

## Trusted canonical composition, not class-based provenance

Production integration must supply the actual `FamilySecurityDependencies`
created by trusted `create_mcp_security_runtime` wiring. That factory constructs
one kernel and passes it to the canonical `SqliteProposalCoordinator`. The
**same actual canonical coordinator** is the sole durable policy authority used
by both `SourceReadAuthority` and every item/empty batch. The broker does not call
the raw kernel for grants, interpret rules, or inspect private kernel/store/DB
attributes. The public `security.kernel.registry` is only the server-owned
descriptor contract/object-identity reference.

Exact class checks are defensive type validation, **not proof of trusted factory
origin**. A caller-created dataclass bundle or typed callback is not production
provenance. A future trusted startup/factory must establish that origin; it is not
wired by this checkpoint. The protected source registry, secret port and clock
are trusted server-selected dependencies, never user selectors. A successful
source-view receipt or fingerprint is not a reusable credential permit.

`GoogleReadTools` contains four trusted existing tool names, with distinct
registered VIEW descriptors:

| Role | Exact operation | Resource type | Audience |
| --- | --- | --- | --- |
| source | `calendar.source.read` | `calendar.source` | `calendar` |
| details | `calendar.read.details` | `calendar.event` | `calendar` |
| summary | `calendar.read.summary` | `calendar.event` | `calendar` |
| free_busy | `calendar.read.free_busy` | `calendar.event` | `calendar` |

None may require a prepared mutation. No descriptors are registered and no
policy grants are added here. Catalog/role/deployment/binding visibility never
implies an event or source grant. Family financial exclusions remain canonical.

## Closed Google factory profile

Before any credential lookup, a fresh exact ReadSpec must select all of:

* `SourceProvider.GOOGLE`;
* endpoint policy ID `google-calendar-read-v1`, version `1`;
* transport profile `google-https-expanded-window-v1`, the sole endpoint
  `https://www.googleapis.com`, and the sole method `GET`;
* parser profile `google-event-v1`, query profile `google-expanded-window-v1`.

Unknown profiles fail rather than using a generic URL/transport fallback.
Metadata fingerprints commit these profiles but do not establish producer or
mount provenance. The pending protected-registry activation prerequisites still
apply; an arbitrary ReadSpec or constructor is not proof of current configuration.

The broker constructs **only** committed `GoogleHttpsReadTransport` with the
fixed derived CalendarSource and the actual pinned `SecretValue` returned by
canonical `SourceReadAuthority`. There is no injectable arbitrary transport or
factory permit in the production API. The committed complete-window adapter
builds the single-calendar expanded Events query and enforces all provider facts.
No sync master feed is treated as a complete agenda.

The shared aggregate budget is created from the fingerprinted ReadLimits before
secret acquisition. Limits above the actual adapter's 8 GET/8 page maxima reject;
all lower event/byte/time/page limits map into the committed budget. `maxResults`
is at most 250 and no larger than a smaller raw-item cap. Callback and credential
time after budget creation consumes that same admission deadline. Fixed profile
HTTPS reads have no redirect, proxy, retry, alternate host/account or key fallback.
Socket/admission timeouts and cleanup are **not** a hard end-to-end wallclock SLA.

Day/Week uses committed `civil_query_window` and the public strict IANA resolver.
The Root spec's ISO week start `1..7` converts explicitly to the helper's `0..6`
using `week_start - 1`. Source-zone civil midnights produce UTC bounds; a day is
not assumed to be 24 hours. No task-private timezone helper is imported.

## Gates and publication order

1. Enabled/internal input checks, then canonical durable **empty** source and
   all three event descriptor batches. Revoked/invalid context, policy, freshness,
   descriptor or audit failure aborts before protected config/key/provider access.
   An empty batch is a global prerequisite, never source permission.
2. Fresh protected ReadSpec lookup and supported profile checks. Source metadata
   and source ownership derive from that one spec, independently of credential
   custodianship. The canonical source preflight's actual call is checked against
   the public registered descriptor by **object identity**, exact context/resource,
   operation/audience/action/type/risk and empty arguments **before** credential
   resolution. Canonical `resolve_read_credential` retains its own fresh pinned
   before/after durable checks; no generic receipt authorizes a key lookup.
3. Before **every** provider GET, a required synchronous callback reloads the
   current binding/full v2 fingerprint and commits canonical source/context VIEW
   authorization and audit. It returns exactly `None`. The domain invokes this
   outside its provider-availability catch; canonical/registry/audit exceptions
   propagate. No later GET occurs when a callback fails.
4. After all provider IO, classify each actual EventFacts resource through the
   public domain classifier. Obtain ordered canonical durable batches of at most
   256 for details, summary and free/busy. Only ordinary typed per-item denials
   lower/hide rows. Global faults propagate even for an empty result; there is no
   reason-string parsing or raw kernel fallback. Allowed actual calls must retain
   public registered descriptor identity, exact context/resource/operation/risk
   and empty arguments.
5. Select the highest allowed projection. The domain's pure whitelist supplies
   authorized content; Root closed CalendarItem DTOs preserve DATE exclusive ends,
   UTC timed spans and IANA event zones. Only opaque UUID handles are emitted,
   never provider ID/ETag/UID/endpoint/reference fields, hidden counts or usage.
6. Encode the **whole** result within the fingerprinted lower output cap and hard
   1 MiB ceiling. No partial page or clipped success is returned on overflow.
   Then repeat durable item projection decisions; any level change rejects the
   already-encoded candidate. Last, reload/check full current source binding and
   commit a fresh source/context VIEW/audit, check public registry/policy identity,
   aggregate deadline and fresh expiry clock, and return bytes. No provider IO or
   encoding follows this final publication gate.

No local source/context/DB check can give a remote/filesystem atomic CAS. A change
after the final gate is a residual observation window. Provider classification
describes the complete observed window; actor/historical-owner claims are not
invented. Stable specs/digests do not prove external account or event currentness.

## Explicit synthetic validation

```powershell
& 'apps/family-pwa/backend/.venv/Scripts/python.exe' -B -Werror -m unittest tests.test_source_read_broker
```

These tests use real temporary canonical SQLite and the canonical coordinator.
One case invokes the **actual** runtime factory with only its protected-input
boundary replaced by synthetic config/key fixtures, then uses its produced
verifier/audit/kernel/coordinator bundle. No production factory inputs are read.
Other negative cases deliberately create mismatched bundles to prove type alone
does not allow a differently registered source descriptor to select a secret.

Only the lowest HTTPS connection is replaced by fixed fake wire responses;
socket connection and DNS are blocked. The actual adapter, transport request
validation/parser, resource classifier, canonical batches, pure projection,
closed DTO encoder and final gates execute. Cases include private summary-to-busy
fallback, initial/after-secret/page-one/last-IO/after-encoding revocation, source
interpretation rotation, policy bump, early/late audit faults, exact callback
exception identity/no later GET, shared lower GET/output caps, invalid clocks,
empty global denial and ISO/DST window conversion.

No live provider/TLS/DNS, real credential backend, actual source config, user
session, production DB, App/model/wire registration, held harness, global test
discovery, deployment or write is used. Independent source review remains required
before any checkpoint. Mounted source producer/mount provenance and actual
production startup wiring remain unimplemented activation prerequisites.

# Pure source-read contracts

This slice defines data, not an active read surface. It adds no RPC, tools,
registry entries, grants, source configuration, credential backend, protected-file
loader, broker, provider acquisition or UI. Default source bindings stay disabled.
Constructing any model, computing a digest, or rendering a navigation entry is
not authorization, evidence of current configuration, or account provenance.

## One immutable interpretation

`source_read_bindings.ReadSpec(binding, transport, interpretation)` requires an
exact canonical `SourceBinding` and exact frozen `TransportSpec` and
`SourceInterpretation`. It verifies transport and interpretation digests against
the binding; `ReadSpec.fingerprint` delegates to canonical v2
`source_binding_fingerprint`, including account scope, credential reference and
version, source scope, endpoint policy identity/version, both interpretation
digests, binding versions and active flags. No credential value is read.

`TransportSpec` binds the exact HTTPS endpoints, read method set and reviewed
transport profile. It rejects URL credentials, query strings, fragments and
non-HTTPS schemes. This is metadata validation, not endpoint permission or a
network transport; a future reviewed factory must enforce the named profile,
host/IP/TLS rules, paths, redirects, proxies, timeouts and response limits.
`WEBSOCKET_READ` is an internal read profile marker, never a public control.

`SourceInterpretation` binds provider, approved source label, parser and query
profiles, calendar IANA zone and ISO week start, aggregate/page/item/time/output
limits, and the exact approved HA entity manifest with each approved label.
The manifest binds registry/entity/platform/unique/device identities, household,
instance, binding IDs, status and maximum operations. Maximum operations are not
user grants. No mutable list/mapping is retained. Profiles are protected symbolic
metadata; this slice does not implement or claim support for arbitrary profiles.

Calendar sources are derived using `spec.calendar_source()` from this same
binding and interpretation. Credential reference/version, provider source key,
owner, sharing, source ID and binding version cannot come from a second settings
object. Source ownership comes only from the source ResourceRef, independently
of the principal/service-account custodian of the credential. Neither field is
an actor claim. The resulting committed Calendar domain source has
`provider_can_write=False`. HA exact entity facts are held in
`spec.interpretation.devices`; no new HA acquisition API is implemented here.

`resolve_calendar_zone` uses public stdlib `ZoneInfo`. It rejects malformed keys,
distinguishes an unavailable IANA database from an invalid key, and never silently
falls back to UTC. This is the only timezone resolution in this slice. It does
not copy/import task-private calendar helpers. No Day/Week choices or DST window
math are promised until the shared calendar-window interface is agreed.

Read limits default to 8 requests, 8 pages, 2,000 raw items, 8 MiB aggregate raw
bytes, 1 MiB per raw page, 10 seconds aggregate admission and 2 seconds per
request. Values are fingerprinted. These are metadata maxima, not transport
deadline enforcement. A future factory must apply the selected limits, including
recomputing remaining time after authorization callbacks.

## Closed public data shapes

All builders in `source_read_schemas` require **already-authorized facts**.
They perform no kernel checks and infer no permission from role, catalog,
deployment flags, binding presence, reported state or label. Callers must select
the permitted projection independently through canonical policy. The projection
enum is `freebusy | summary | details`; passing an enum is not an authorization
token. Excess content for a lower projection is rejected, never accidentally
serialized. Only the following explicit fields are emitted:

* `CalendarRead`: `schema_version:1`, opaque `source_id`, opaque comparison
  `read_context`, UTC `as_of`, IANA `calendar_timezone`, UTC `window.start/end`,
  `items`, and `page:{state:"complete"}`. This contract is one complete bounded
  window or error. There is no partial-success, cursor, or continuation promise.
* `CalendarItem`: opaque `id`, `projection`, `busy`, `span`. A DATE span is
  `{kind:"date",start,end_exclusive}` and remains calendar dates. A timed span
  is `{kind:"timed",start,end,event_timezone}` with UTC timestamps plus the
  original validated IANA key. Free/busy has no title/description/location keys;
  summary adds nullable `title`; details adds nullable `description/location`.
* `DeviceRead`: opaque `binding_id`, opaque comparison `read_context`, approved
  `label`, UTC `as_of`, `state:reported|unknown|unavailable`, nullable UTC
  `last_updated`, nullable `reported_state`, and only
  `allowed_operations:["entity.read_state"]`. Unknown/unavailable cannot carry a
  cached reported value or timestamp. Future observation timestamps reject.
* `ReadNavigation`: `schema_version`, UTC `as_of`, explicit nonempty-group
  `surfaces`, and `calendars/devices/connections`. Each entry has opaque `id`,
  approved `label`, explicit read-only `allowed_operations` and nullable
  `calendar_timezone`. Calendar entries require an IANA zone. Other groups
  cannot carry one. No role or inferred enabled-state input exists.
* `ConnectionStatus`: opaque `source_id`, approved `label`, UTC `as_of`,
  `state:configured|verified|unavailable` and nullable UTC `verified_at`. Only
  `verified` carries a nonfuture verification time. A constructor does not prove
  such evidence exists; a future separately authorized consumer must establish
  it for the **current** binding/interpretation.
* `ManualGuide`: opaque `source_id`, approved `label`, UTC `as_of`, and a bounded
  tuple of operator-approved text steps. Status and guide require separate grants.
  There are no connect, credential, probe, OAuth, form or control fields.

No provider IDs, endpoints, references, ETags, fingerprints, raw provider
attributes, private hidden counts, finance or control operations are emitted.
`read_context` is a UUID comparison marker only: it is not a binding fingerprint,
permission, context envelope, or artifact that a caller may use to gain access.
These are internal future DTO contracts, not activated wire routes.

The mandatory output boundary is `encode_read_response(exact_typed_response)`.
It rejects arbitrary mappings and caps the entire UTF-8 JSON payload at 1 MiB;
over-limit output raises a stable error with no partial result. Whitespace and
non-ASCII bytes count. `to_json()` methods are internal projections, not a size
checked publication boundary. A future broker must pass any smaller
fingerprinted `ReadLimits.max_output_bytes` via the encoder's keyword of the same
name and leave headroom for MCP text and
structured duplication under its separate 8 MiB frame limit. The raw provider
budget is not a wire-size guarantee. Never publish partial output to meet a cap.

## Required future integration gates

A protected current loader must return one generation-consistent ReadSpec; a
static object or protocol shape is not proof of freshness or rollback safety.
Reject any full binding/interpretation change. Before credentials/provider I/O,
validate durable context and canonical source plus target/admin prerequisites.
Use the existing `SourceReadAuthority` for a pinned secret reference; no ambient
secret or mutable second configuration. Every provider page must invoke a
mandatory synchronous fresh gate outside availability-to-unknown conversion.

After the last provider/fact read, resolve current source interpretation and
actual target classification again, then commit durable canonical VIEW and audit
immediately before publication. The committed `authorize_resources` batch API
must abort global faults even on an empty tuple; ordinary typed item denials may
hide/lower individual projections. Do not duplicate its policy or parse reason
strings. Caches and future cursors would require the same gates. There is no
remote CAS guarantee after a local final gate.

Calendar's new window adapter and HA's exact state adapter are separate held
interfaces. This slice imports neither moving implementation. Google sync masters
are not an expanded agenda; CalDAV agenda and a Day/Week helper remain deferred.
Provider-private classifications, authorized projection selection, item/window
membership, current evidence, manual-guide approval and final durable audit are
consumer responsibilities, not properties proven by these pure DTOs.

## Validation

Run only the explicit synthetic modules:

```powershell
& 'apps/family-pwa/backend/.venv/Scripts/python.exe' -B -Werror -m unittest tests.test_source_read_bindings tests.test_source_read_schemas
```

They cover interpretation/transport/reference drift, immutable input boundaries,
exact identity scope, invalid/missing timezone handling, lower-projection leaks,
DATE/UTC separation, byte limits, duplicate and naive inputs, navigation isolation,
reported/unknown semantics, and separate status/guide shapes. No provider, secret,
production policy/database/session, or held harness inputs are used. Mounted UI,
runtime registration, real provider compatibility and publication integration are
not tested or claimed.

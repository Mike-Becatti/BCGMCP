# Calendar integration checkpoint

Status: inert, account-independent source candidate. No runtime registration,
source grants, policy changes, database migrations, live reads, or provider writes.
All upstream responses in tests are synthetic. They are not live acceptance.

Initial window-port compatibility base: verified local and authoritative remote
default `main` at `6ecf3822c89a3a29881853f554590dbca80d8d2d`. Final source and
actual dependency-byte evidence are in the ignored handoff manifest; concurrent
canonical commits are not silently substituted for tested behavior. Earlier
revision evidence below is historical. New window code remains a dormant review candidate;
this work did not verify a deployed calendar artifact.

## Source evidence and ownership

Remote `https://github.com/Mike-Becatti/BCGMCP.git` default `main` was queried
during this work and resolved to `a77a75c7bc0d181768c8be8766b549e468c89402`.
Local compatibility baseline was `f5a8b3d2f2bb28d7f174bf305569429cf046680d` on
`main`, six commits ahead, plus the frozen shared task overlay. Deployed revision
was reported by Chief as f5a8b3d; this calendar work did not independently verify it.

Core moved the local baseline to
`c956d002af8f0034eba889c15038b37fbafd4cba` during this chunk. The reused canonical
models/contracts/kernel/policy files have no diff between f5a8b3d and c956d00.
The explicit calendar suite was rerun after the move. Calendar remains uncommitted
over that source revision; neither tests nor branch state prove deployment.

Calendar owns only these new folders:

- `home_mcp_server/integrations/calendar/`
- `tests/integrations/calendar/`
- `docs/integrations/calendar/`

Core owns Git staging/review/commits/pushes. Existing shared work is untouched.
The held task smoke module, test, and live-smoke document were not read or imported.

## Built interfaces

### Google complete-window port and pure projection handshake

`window_read.py` is separate from master/cursor synchronization. Core constructs
the port from its closed trusted read specification; this module imports no Root
read-spec/security-source-access/coordinator type and registers no tools.

```python
GoogleWindowReadAdapter(source: CalendarSource, transport: WindowReadTransport,
                        resolve_zone: ZoneResolver)
adapter.read_window(window: QueryWindow, *, budget: WindowReadBudget,
                    before_read: Callable[[], None]) -> CompleteWindowBatch

CompleteWindowBatch(source_id: UUID, window: QueryWindow,
                    events: tuple[EventFacts, ...], usage: WindowReadUsage)
WindowReadUsage(gets: int, pages: int, events: int, bytes: int)
```

The batch is an internal complete result or the call raises; it has no cursor or
partial-page result. Source/provider IDs, UID and per-event ETag are internal facts,
never a new public DTO. Completion means all pages of the provider query completed,
not an atomic snapshot guarantee during concurrent provider edits. Raw rows,
including cancellations and failed inputs, consume the shared budget.

Every successfully parsed root `items` array is charged at its full observed
length before envelope kind, page-size, cursor, quota, or row normalization
validation. An invalid page is never truncated or salvaged. The counter records
actual observed rows even beyond quota or when a later clock/deadline check
fails. Exhausted quotas block further GETs; a shared over-quota observation also
prevents completion of another in-flight window. A valid final page may complete
at exactly the event quota. Invalid JSON or a root without an items array retains
the existing conservative response-byte accounting without inventing a row count.

`WindowReadLimits` defaults/hard maxima:8 GETs,8 pages,2000 raw rows,8MiB total
response bytes,1MiB/page,250 rows/page,10-second total deadline,2-second request
timeout. Values may be narrowed only. One `WindowReadBudget` spans the closed
operation, even across adapters/sources, with atomic counter and byte-reservation
accounting. Request caps reserve remaining bytes before IO, unused bytes are
refunded and unknown transport failures consume their full reservation. The
trusted transport must actually enforce wire/decompressed caps and timeouts.
An8MiB raw/internal budget is NOT an8MiB serialized MCP packet guarantee; Core
must separately bound serialized output below its transport limit.

Transport callable:

```python
request(method, url, *, headers, body, timeout_seconds, max_response_bytes)
    -> ReadResponse
```

There is no real transport or credential loader here. The injected transport must
perform no IO during construction, retry, redirect, or account/credential fallback.
Before EVERY provider request, a mandatory trusted synchronous `before_read()`
must return exactly None. Async functions/returned awaitables reject before IO.
Its authentication/audit exceptions propagate unchanged outside the availability
catch. Remaining deadline/timeout/byte cap is remeasured after the callback, and
quota/deadline is checked after responses and while processing rows.

Each page uses the same configured source and window with lowercase
`singleEvents=true`, `showDeleted=false`, bounded maxResults, `timeMin`, `timeMax`,
`orderBy=startTime` and the trusted source timezone. No syncToken request, source
listing, masters-as-agenda, caller URL or account-wide fallback is provided. A
final nextSyncToken response hint is validated but ignored/not returned. Primary/
default aliases reject. Fractional-second windows reject before IO because Google
ignores fractional query bounds; no silent narrowing or widening is performed.

The initial strict response contract requires `kind=calendar#events` and an
explicit items array (empty allowed). Invalid/duplicate JSON keys, malformed or
truncated pages, invalid/cyclic tokens, duplicate provider IDs, conflicting series
original-start identities, masters, mixed DATE/timed RID, out-of-window active
events and invalid order reject the entire window. Cancelled rows consume budget
but are omitted from the agenda. Moved instances retain their original RID even
when that original start lies outside the query. Live compatibility of these
strict constraints still needs operator-approved acceptance.

`projection.py` now exposes typed public domain helpers:

```python
classify_event_resource(source: CalendarSource, event: EventFacts) -> ResourceRef
project_event(event: EventFacts, authorized_projection: CalendarProjection)
    -> dict | None
```

`CalendarProjection` is FREE_BUSY/SUMMARY/DETAILS. Classification preserves exact
source owner/sharing/collection and narrows provider-private/confidential records
to PRIVATE. It does not authorize anything. Core must derive the enum from a fresh
canonical DURABLE batch decision; enum possession itself is not authority. The
pure helper whitelists time/busy fields, then title for SUMMARY and body/location
for DETAILS. No IDs, UID, ETag or attendees are emitted. Legacy `project_events`
delegates to both helpers and retains its old opaque-ID output only for parity;
it is not the new Core wire facade or a replacement durable authority.

The iCloud reader below uses the shared civil day/week helper. A live iCloud
connection still needs authenticated transport, account and collection selection,
per-viewer authorization and integration into the running app.

`models.py` defines immutable account/source bindings, distinct exclusive-end
all-day dates and aware timed spans, source-scoped event/occurrence identities,
ETag versions, cancellation tombstones, bounded query windows and scoped cursors.
Credentials are existing canonical `SecretReference` objects only. Rebinding a
source, credential version or query invalidates its cursor. Content-bearing
objects suppress dataclass representations.

`transport.py` defines an injectable account-bound `ReadTransport.request`.
It has no real network implementation and no credential loader. Its future factory
must authorize a source before resolving its credential, cap wire/decompressed
responses at 1 MiB and each request at 10 seconds, reject redirects and retries,
and suppress raw provider errors, headers, event content and logs. The adapter
also checks returned URL/status/body bounds. Read methods are GET/PROPFIND/REPORT.

`google.py` exposes `GoogleReadAdapter(source, transport, resolve_zone)`,
`sync(cursor=None)` and conditional `get_event(event_id, etag=None)`. Sync retains
masters/exception records with a fixed query rather than mixing moving time bounds
with sync tokens. At most eight 250-record pages are read. A batch is returned
only after its final token; caller must atomically apply all changes and the cursor.
410 requests a resync of that one source. Duplicate IDs, repeated pagination,
malformed records, mixed dates/times and ambiguous offsetless DST times fail closed.

`caldav.py` exposes `CaldavReadAdapter(source, transport)`, `discover()`,
`sync(supports_sync=..., cursor=None)` and conditional `get_resource(url, etag=None)`.
Discovery returns calendar names for local selection only. Bind each collection
by its confirmed account and URL. A display name confers no authority. URLs are
limited to the official CalDAV bootstrap host and numeric iCloud shard hosts,
then locked to the trusted collection. RFC6578 sync uses opaque collection tokens;
fallback fully enumerates ETags. Up to 1,000 resources are multiget in batches of
100. Missing data, ETag races, unexpected resource URLs, DTD/entity XML and partial
results reject the whole batch. Returned calendar-data is raw, protected content;
`parse_ics` now normalizes it using the isolated approved parser dependencies. Redirects currently
fail closed. Live provider discovery compatibility is unverified.

The offline-tested iCloud adapter's `read_window` uses the [CalDAV calendar query](https://www.rfc-editor.org/rfc/rfc4791.html#section-7.8)
to request complete event resources for one local day or week. It limits the
response to 1 MiB, 250 resources and 2,000 expanded occurrences. It rejects
incomplete reports and duplicate identities. Unsupported recurrence or time
zones fail the read. The reader removes notes and locations and marks AW,
untitled, Private and Confidential events as protected, including renamed
exceptions on a protected series. Returned facts are sensitive internal data.
Only an authorized broker may project these for a specific viewer. The existing
Google broker and HTTP endpoints are unchanged. No iCloud credentials are
stored or used by these tests.

`projection.py` exposes `project_events(kernel, context, source, events, tools, now)`.
It consumes existing canonical batch authorization for three registered VIEW
operations, `calendar.read.free_busy`, `.summary`, `.details`, on `calendar.event`
with audience `calendar`. No descriptors are registered here. Source cache reads
need a separate authorized preflight; this final item filter is not that gate.
Missing descriptors deny. The provider-private flag narrows sharing to PRIVATE.
Free/busy omits title/body/location, summary adds title, details adds body/location.
Provider IDs, ETags, UID and attendees are not projected.
Google visibility accepts omitted/default/public/private/confidential only;
confidential narrows to PRIVATE just like private. Unknown or malformed values
fail normalization before any projection.

`deduplication.py` groups already authorized copies only when UID, organizer and
original occurrence agree across different sources. Ambiguous same-source copies
prevent grouping. Output is opaque presentation IDs only; no storage collapse or
multi-source mutation is implied.

`mutations.py` builds inert Google existing-event UPDATE/DELETE
`CanonicalPreparedMutation` values from trusted raw snapshots after a future
source preflight. Only title/body/location edits are supported; time, recurrence,
attendee changes and creation are rejected/deferred. Unknown original provider
fields are preserved, ETag and source/credential/binding versions committed,
single/instance/series scope and guest-notification mode explicit. The
`OneEffectCalendarWriter` is a protocol only. No writer, lease gate, provider
request or confirmation implementation is supplied. Core must rebuild facts,
claim/mark the existing canonical lease and run its own final pre-effect gate.

`ics.py` uses icalendar7.3.3 tokenization/parsing with 1MiB/10,000 logical-line/
65,536-character line/1,000-component/depth8 bounds. It preserves original raw
bytes exactly for round trips and keeps component bytes, source, resource locator,
ETag, UID and original occurrence identity. All-day spans stay DATE; timed spans
store UTC and TZID with separate original local wall times. Floating times require
the trusted source zone. Embedded timezone definitions are retained in raw bytes
but stripped before library interpretation: only resolver-known TZIDs are allowed.
Unsupported custom zones, mixed date types and unknown privacy markers fail closed.
No attachment, TZURL or alarm is fetched/executed.

`recurrence.py` uses dateutil2.9.0.post0 for a deliberately reduced dense subset:
DAILY/WEEKLY/MONTHLY/YEARLY with INTERVAL/COUNT/UNTIL and WKST. A separate bounded
path supports WEEKLY nonordinal BYDAY below. Every other BY* selector is rejected
before evaluation. MONTHLY anchors after
day28 and YEARLY February29 anchors are also rejected because they can skip a
period. This restriction replaces the incorrect earlier claim that finite UNTIL
alone bounds no-result traversal: dateutil checks UNTIL only after finding a
candidate, so impossible filtered rules could scan beyond that boundary.

For accepted dense rules, the adapter computes the finite number of periods from
anchor through the query/UNTIL bound and charges it before calling dateutil.
The library receives COUNT for those raw dense positions, no filtering selectors
or UNTIL; the adapter makes at most that exact number of next() calls and never
requests an exhaustion/lookahead value. Original COUNT is applied after DST-gap
skips, and original UNTIL is checked externally. Work is <=50,000 actual dense
periods, with a separate <=3,660 anchor-day limit and <=2,000-instance cap; windows
remain <=366 days. Each period has bounded library day-set overhead (<=366 cells).
Tests instrument the real pinned library to guard/measure period visits and verify
impossible DAILY/MONTHLY and high-frequency rules never enter it. Production does
not monkeypatch library internals or rely on workers/timeouts. High-frequency
rules, ancient anchors, RANGE=THISANDFUTURE, EXRULE and RDATE periods fail explicitly.

WEEKLY BYDAY accepts 1–7 unique nonordinal weekday tokens, with DTSTART's weekday
required to match that list. A mismatched seed is explicitly unsupported instead
of inventing COUNT semantics for an invalid pattern. Weeks align to WKST (default
MO); INTERVAL advances complete aligned weeks. The first week may contain selected
days before DTSTART: they are skipped without consuming COUNT. Only selected day
offsets are constructed in a finite admitted week range; no BYDAY rule is sent to
dateutil. Timed candidates keep the seed's wall clock and resolve to UTC before
cutoff checks, gap instances do not consume COUNT, and fold instances use the
first occurrence. Original COUNT is global from DTSTART, not reset by a query.

For this BYDAY path, max_work reserves one unit per physical week plus one for
every selected-day candidate check in those weeks, including pre-DTSTART,
out-of-window and gap slots. Admission is conservative over the full requested
anchor-to-cutoff range even if COUNT later finishes early. Actual loops cannot
exceed that reservation; COUNT ends without visiting another candidate or week.
Tests measure actual week/candidate visits for zero-result windows and COUNT
stopping mid-week or at week-end, and rejection occurs before iteration if the
reservation exceeds the limit. The dense path retains its one-unit-per-period
work contract. Existing horizon, DATE, RID and output limits remain unchanged.

Timed DURATION>=one day is rejected because the parser collapses PT24H/P1D and
their different nominal-day semantics cannot safely be guessed. Subday durations
and DTEND use elapsed time; all-day duration remains dates. Explicit gap times
fail; generated gap instances are skipped without consuming COUNT. Fold instances
use RFC first occurrence. Moved exceptions retain RECURRENCE-ID identity, including
moved-in events whose original start is outside the query. Cancellation suppresses
the original slot. Missing override text inherits master values; private masters
cannot become public via a sparse override.

Timed anchor/candidate/cutoff/UNTIL ordering and final overlap filters compare
UTC instants. Local wall dates are used only to generate/admit recurrence periods;
they never order timed cutoffs. This avoids same-ZoneInfo comparisons ignoring a
fall-back fold. UTC UNTIL is inclusive, query end is exclusive, and an event ending
exactly at query start is excluded. DATE generation and original RID remain intact.

## Tested checkpoint

96 explicit tests pass using the following command: previous74 plus22 Google
window/budget/pure-helper tests. The previous suite includes nine weekly BYDAY
tests added to the previously reviewed65. Four fold/UTC-boundary tests
were added for R-CAL3 after reproducing its failure before the fix. Two visibility regressions
and three period-budget regressions were added after independent review; three
older filtered-rule tests were adjusted to the newly documented rejected subset.

```powershell
& '.\.mcp-auth\calendar-test-env\Scripts\python.exe' -B -W error -m unittest tests.integrations.calendar.test_google tests.integrations.calendar.test_caldav tests.integrations.calendar.test_projection tests.integrations.calendar.test_deduplication tests.integrations.calendar.test_mutations tests.integrations.calendar.test_ics tests.integrations.calendar.test_window_read -v
```

Core prepared the isolated local test environment with icalendar7.3.3,
python-dateutil2.9.0.post0, six1.17.0, tzdata2026.6 and typing-extensions4.16.0.
Calendar installed no packages and edited no shared dependency files. Root optional
packaging is a separate Core candidate awaiting review. Initial standalone
Python312/Azure CLI attempts lacked tzdata; the old37 suite passed in the existing
PWA venv before parser work. Tests prove synthetic behavior, not live acceptance.

## Shared interfaces awaiting owner review

1. Core exports a public timezone resolver using its existing helper. Calendar
   accepts an injected resolver and does not import task-private `_load_zone`.
   Return `tzinfo`; invalid name and unavailable data must have distinct stable
   calendar error categories. Calendar does not install/discover tzdata itself.
2. Identity reviews source/event classification and the three projection operations.
   Source IDs and owner/sharing metadata must come from versioned trusted bindings;
   provider names, order, roles and event prose cannot select a principal or grant.
3. Core/Identity own durable source-read preflight, source-specific credential
   selection/audit, cache persistence, prepared-write bridge and registration.
4. Core owns any packaging/lock updates for standards-based ICS/recurrence parsing.
   No calendar schema migration is proposed yet.

## Remaining domain work

Create planning, provider write implementations, durable persistence, canonical
source-read/projection/confirmation wiring and live acceptance remain pending. The
parser accepts a documented subset, not arbitrary RFC5545 shapes. Sync
budgets currently fail closed on larger collections; resumable staging needs a
future durable store contract. No automatic cache wipe, retry, source activation,
webhook subscription or background process is provided.

## Provider references refreshed during this work

- [Google sync tokens and pagination](https://developers.google.com/workspace/calendar/api/guides/sync)
- [Google ETag conditional reads/writes](https://developers.google.com/workspace/calendar/api/guides/version-resources)
- [Google event/recurrence identity](https://developers.google.com/workspace/calendar/api/v3/reference/events)
- [CalDAV RFC4791](https://www.rfc-editor.org/rfc/rfc4791.html)
- [Collection sync RFC6578](https://www.rfc-editor.org/rfc/rfc6578.html)
- [Apple account sharing authorization](https://support.apple.com/en-tj/121539)

Apple documents account sharing authorization for supported applications. Public
developer enrollment/API availability for this self-hosted service remains
unverified; the app-specific-password fallback and all account onboarding stay
operator actions. Never request primary Apple passwords or paste credentials into
chat. Google OAuth consent, credentials and source selection also remain operator
actions. Initial consent should request calendar-list and event read-only scopes;
later writes require separate explicit approval.

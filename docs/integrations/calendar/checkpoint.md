# Calendar owned-path handoff

Disposition: Google complete-window and pure-projection candidate, pending review.
No activation/deployment.

Compatibility revision: local main c956d002af8f0034eba889c15038b37fbafd4cba plus
only the new files below. Initial local base f5a8b3d2f2bb28d7f174bf305569429cf046680d;
reused canonical security contracts unchanged across that move. Remote default
main independently queried at a77a75c7bc0d181768c8be8766b549e468c89402. Calendar
source remains uncommitted, unpushed and unmerged. Core owns review and Git.
Deployed calendar revision: not verified, never activated by Calendar.

## Exact new file manifest

```text
home_mcp_server/integrations/calendar/__init__.py
home_mcp_server/integrations/calendar/models.py
home_mcp_server/integrations/calendar/transport.py
home_mcp_server/integrations/calendar/google.py
home_mcp_server/integrations/calendar/caldav.py
home_mcp_server/integrations/calendar/projection.py
home_mcp_server/integrations/calendar/deduplication.py
home_mcp_server/integrations/calendar/mutations.py
home_mcp_server/integrations/calendar/ics.py
home_mcp_server/integrations/calendar/recurrence.py
tests/integrations/calendar/__init__.py
tests/integrations/calendar/test_google.py
tests/integrations/calendar/test_caldav.py
tests/integrations/calendar/test_projection.py
tests/integrations/calendar/test_deduplication.py
tests/integrations/calendar/test_mutations.py
tests/integrations/calendar/test_ics.py
docs/integrations/calendar/README.md
docs/integrations/calendar/dependency-request.md
docs/integrations/calendar/checkpoint.md
```

No shared runtime, RPC, policy, security, schema, root/PWA dependency, frontend,
existing feature or held smoke paths were edited. No source/account grants,
credential search, account connection, public webhook, network scan, provider read
or write was performed. Provider endpoint URLs in documentation are public;
fixture accounts/members/IDs are synthetic.

## Actual validation and limits

96 tests pass under Core's isolated calendar virtual environment, selected by the
seven exact module names in README. No global discovery. This validates fake transports,
model bounds, existing canonical policy projection, conservative deduplication,
immutable update/delete plans, and real-library bounded ICS/recurrence behavior.
It does not prove live OAuth, iCloud discovery, arbitrary RFC5545 support,
dispatcher wiring, source credential isolation,
persistence, registration or execution of mutations.

Windows sandbox process launch failed32; the ordinary escalation mechanism
succeeded. Standalone Python/Azure CLI runtimes lacked tzdata; the existing PWA
venv supplied it without any installation by Calendar.

Latest usage checkpoint: 28% used, 72% remaining in the 10080-minute window.
No reset credits, purchases or model changes. Guard remains: no substantial new
chunk at <=35% remaining; checkpoint and pause at <=30%; missing usage pauses.
Feature work deadline remains 07:30 America/New_York December13 through Chief.

## Next actions through Chief only

- Core reviews owned source, then stages/commits/pushes only when approved by its
  privacy/integration review. Calendar performs no Git mutations.
- Core/Identity review the source authorization/credential gate and three
  `calendar.read.*` projection descriptors before any runtime registration.
- Core exposes public timezone resolution via the existing utility; injection is
  sufficient until that handshake and no task-private helper is imported.
- Core reviews the exact parser/dependency pins/hashes and optional packaging.
  Calendar used the already approved isolated environment for bounded parsing;
  no installation by Calendar or global/PWA environment change occurred.
- Core/Identity generalize durable preflight/confirmation wiring before attaching
  the inert existing-event plans. New event creation and provider effect writers
  still require implementation and tests. Current protocol is not an executor.
- The operator retains all provider onboarding, keys, OAuth consent and live-change gates.

## Slice2 delta and private evidence

New files: ics.py, recurrence.py, test_ics.py. Existing code delta: google.py
exports its injected resolver adapter as resolve_calendar_zone for parser reuse;
its37 baseline tests still pass. The other13 baseline source/test files are
unchanged. README/dependency-request/checkpoint reflect this new evidence. Total
owned public manifest:20 files (10 source,7 tests,3 docs). Exact raw hashes, sizes,
test environment, dependency state and reviewer handoff live only in ignored
local evidence. Parser/recurrence remain callable domain functions with no runtime
registration or network transport. Root lock/schema/runtime/private source settings
remain owned by their existing workstreams. Concurrent Identity canonical overlay
changes are recorded as test dependencies, not Calendar modifications.

## Independent-review remediation

R-CAL1: normalize confidential Google visibility as private; reject unknown,
malformed or null values, preserving omitted/default/public. Regression tests
normalize real-shaped provider fixtures before canonical shared-summary projection.

R-CAL2: the earlier finite-UNTIL claim was incorrect for zero-candidate dateutil
rules. The supported subset is now dense FREQ/INTERVAL/COUNT/UNTIL/WKST only;
BY* selectors and sparse MONTHLY day>28 / YEARLY February29 anchors reject before
library entry. Accepted rules receive precomputed bounded raw-position COUNT.
At most that many next() calls execute, with no exhaustion/lookahead request;
original COUNT/UNTIL, DST skips and recurrence identity are retained externally.
Real pinned-library period guards measure accepted DAILY/WEEKLY/MONTHLY/YEARLY
visits; impossible filtered DAILY/MONTHLY/high-frequency rules are never evaluated.
No production monkeypatch, timeout, worker, new dependency or shared code change.
Seven owned paths changed: google.py, recurrence.py, test_google.py,
test_projection.py, test_ics.py, README.md and checkpoint.md. All other13 owned
paths retain slice2 bytes. No new public paths.

R-CAL3: independent review closed R-CAL1/R-CAL2 within the reduced subset, then
found same-ZoneInfo wall-clock cutoff comparison could drop a valid first-fold
event. Timed anchor, query-end/UNTIL reduction, candidate and final overlap
comparisons now use UTC instants. Local DATE/wall period generation and RID remain
unchanged. Four exact regressions cover the second-fold window end, inclusive UTC
UNTIL, exclusive query/overlap boundaries and spring transition behavior. They
reproduced the pre-fix failure; all61 prior tests plus4 now pass. The exact fold
fixture still executes only its two admitted dateutil periods. R-CAL3 changes only
recurrence.py, test_ics.py, README.md and checkpoint.md; other16 owned paths retain
slice3 bytes. No new public paths or shared/dependency changes. Validation source:
local and queried remote main e9d701bdee483faa0225d9e87fc9d5c3fe24fbcd; actual imported
dependency byte equivalence is captured in ignored evidence. Deployment not verified.

## Bounded weekly capability

The prior20-file calendar checkpoint was independently closed and committed at
8a1d42d61e33baf5d1f53a5dd8f1054e1fd71db2, remaining dormant. This next chunk adds
only WEEKLY BYDAY with unique nonordinal weekday tokens. DTSTART's weekday must
match BYDAY; earlier slots in the first WKST-aligned week do not consume COUNT.
INTERVAL advances whole aligned weeks, while COUNT remains global from DTSTART.
All other BY selectors, ordinal weekdays and mismatched seeds fail explicitly.

Finite week ordinals and selected day offsets are constructed directly after
reserving physical-week plus candidate-check work, never via sparse dateutil
filter iteration. Pre-start/out-of-window/gap checks are included in the reservation.
No output means no extra search: tests count finite visits even for zero results.
COUNT ends mid-week or at week-end without extra candidate/period lookahead.
UTC UNTIL/window comparisons, DST gap/fold behavior, DATE exclusive ends and
moved/cancelled original RID identities remain covered. No new parser/dependency.

Exact delta remains recurrence.py/test_ics.py/README.md/checkpoint.md only; other16
owned files unchanged, no new public paths. Nine new tests plus previous65 pass.
Full20-file/18-import raw hashes, environment and final source revision are recorded
in the ignored handoff manifest. No source-access work in progress was imported,
and no shared/security/lock/runtime/PWA/provider/account/Git change was made.

## Google window-read / pure-projection domain prerequisite

Compatibility target verified local+remote main6ecf3822c89a3a29881853f554590dbca80d8d2d.
New owned files:window_read.py and test_window_read.py. Existing owned edits:
projection.py (public pure helpers and legacy delegation),README.md,checkpoint.md.
Full owned manifest22files; no other public path/dependency/shared change. The
prior20 files remain the reviewed dormant baseline except those3 edits.

CompleteWindowBatch contains private source_id/window/tupleEventFacts/aggregate
usage only, no partial cursor. Required sync/exactNone before_read runs before
every GET outside checked_read catches; callback exceptions remain identical.
Time/byte allowance is remeasured after the callback. Shared atomic8GET/8page/
2000rawrow/8MiB budgets,1MiBpage/10stotal/2srequest caps are tested with narrowing,
reservations/refunds/unknown-failure charging, deadline expiry and no reset across
sources. Raw/internal byte quotas do not prove serialized MCP packet size.

Google WINDOW uses expanded single events and stable timeMin/timeMax/startTime;
sync masters/cursors are not substituted. Strict schema/pagination/order/duplicate/
RID/window checks complete all pages or fail whole. DATE, moved original RID,
private/confidential and cancelled records are handled by existing models. New
project_event is an ID-free content whitelist, not authorization; public resource
classification exactly matches legacy private/owner/sharing behavior. Legacy
project_events parity remains, but Core must use durable batch decisions and a
separately bounded wire DTO. No Root ReadSpec/security3/source-access import,
coordinator/PWA/runtime integration, real transport, provider/account/credential
call, CalDAV complete bridge or local Day/Week window helper is claimed.

Previous74 plus22new explicit tests pass; socket calls blocked in synthetic tests.
Exact API/limits/support constraints are in README; raw hashes/diff/environment
and source/dependency evidence are in ignored handoff artifacts. Hold for Core
independent review before integration or activation. Deployment not verified.

## CAL-WIN-R1 parsed-array accounting correction

At local and queried remote default main
`afe232b6c56f9e8d76431dc646367c3839aa48a4`, independent review found that an
oversized parsed page failed before its raw rows were charged. The exact
page-size-one/event-quota-one/two-row regression reproduced zero observed rows.
New tests were run red before implementation; the correction charges the entire
observable root items array before kind, size, cursor, quota, or normalization
rejection. Counts remain atomic and reflect observed work even after deadline or
clock failure. A locked completion snapshot rejects a concurrent shared overrun;
exact-quota and empty valid completion retain their behavior. No partial result
or row truncation is introduced.

The correction touches only window_read.py, test_window_read.py, README.md, and
this checkpoint. Seven added regressions cover malformed arrays/rows, quota reuse,
deadline accounting, exact/empty completion, concurrent charges, and an actual
adapter's completion after another in-flight read overruns the budget. The
explicit window/projection/HTTPS modules pass together; prior unchanged test
modules are not claimed rerun. The separate HTTPS transport/source/test/document
three-file checkpoint remains byte-identical for its independent review. New
ignored evidence supersedes the original window manifest without rewriting it.
No limits, public source/transport API, canonical security, provider accounts,
dependencies, Git release, or runtime activation are changed. Deployment remains
unverified; hold for independent review.

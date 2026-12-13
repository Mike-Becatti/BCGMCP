# Routine completion observed today

This read contract augments a currently authorized Todoist routine with evidence
from Todoist's activity log. It does not turn the active task's completion flag
into a daily checkbox, identify who performed a routine, or implement undo.

## Provider scope

`TodoistClient.read_task_activity_page(task_id, *, start_utc, end_utc,
cursor=None, limit=200, timeout_seconds=2.0)` performs exactly one fixed
`GET /activities`. Its project filter comes from locked connector settings;
task IDs come from Core's already classified and authorized current routines.
There are no implicit project, task, label, account, or capability requests.

The fixed query selects `item:completed` and `item:uncompleted` for the exact
task and project, using repeated array parameters, an inclusive start and
exclusive end. Parent/child inclusion and annotations are false. A temporary
read-only client applies the per-page socket timeout without changing shared
settings or any existing mutation path.

Frozen `TodoistActivityEventFacts` contains only task ID, project ID, event type,
aware UTC timestamp and nullable integer event ID. `TodoistActivityPageFacts`
contains a tuple of those facts and the private provider cursor. Foreign records,
malformed responses and out-of-window timestamps fail closed. Provider text,
actor identities, annotations and exception reasons are discarded.

## Calendar and reduction

The single pure helper module is
`home_mcp_server.integrations.tasks.routine_completion`:

- `make_routine_day_window(*, now, timezone_name)` uses trusted aware server time
  and an explicit IANA calendar zone. The frozen `RoutineDayWindow` exposes
  `local_date`, `timezone_name`, `start_utc`, `end_utc`, `observed_at_utc`, and
  `query_end_utc` (the observed instant). Local midnight boundaries account for
  23/25-hour days. No account or household timezone is guessed.
- `RoutineCalendarError.reason_code` distinguishes `invalid_calendar_timezone`
  from `calendar_timezone_unavailable`. Invalid server-time/window invariants
  raise the stable `tasks.invalid_routine_day` error. Windows requires the
  separately owned conditional timezone-data dependency; there is no UTC fallback.
- `reduce_today_activity(task_id, window, events, *, exhausted,
  failure_reason=None)` returns frozen `RoutineDayEvidence(task_id, state,
  window, completed_at_utc, reason_code, evidence_digest)`.

A valid, fully exhausted response with a completion produces `completed`.
A valid, fully exhausted response without one produces `not_completed`: no
completion was recorded in the returned log for the day, as observed. It does
not promise linearizable absence or immediate propagation. No capability flag
or live-test unlock is required. Nullable event IDs are valid; exact normalized
metadata tuples deduplicate them. Conflicting nonnull IDs, malformed facts or
relevant reversal evidence produce `unknown`. Activity IDs and the non-authority
evidence digest are not scheduled-occurrence IDs or undo targets.

Safe failure reasons are `budget_exhausted`, `history_unavailable`,
`incomplete_history`, `invalid_history`, `reversal`, and `resource_changed`.
Unsupported, truncated or failed history never becomes a false Not completed.
Future due dates do not establish completion and do not, by themselves, change
history status to Unknown; action eligibility is separate.

## Authorization facade and limits

`TaskDomainAdapter.read_today_status(facts, *, window, budget,
before_history_read)` validates Todoist/project/resource/label-owner facts and
their revision without additional provider reads. It requires a synchronous
`Callable[[TaskTargetFacts], None]` before **every** page GET. Core owns durable
authorization/audit in that callback and its final current-resource/output gate.
Callback exceptions propagate outside all catch-to-Unknown handling. Missing,
asynchronous or non-None-returning callbacks cannot perform a provider read.
The Domain implements no policy matcher and grants no history visibility.

`RoutineHistoryLimits` defaults to 32 total activity GETs, two pages per routine,
200 events per page, a five-second admission budget and at most two seconds per
socket operation. Limits may be reduced, not expanded. One
`RoutineHistoryReadBudget(limits=None, *, clock=time.monotonic)` belongs to one
Core list request. `claim_page(task_id)` reserves before dispatch; timeout is
recomputed after authorization. Expired admission or an over-time response yields
Unknown, and no additional GET starts. Socket timeout is **not** a hard process
deadline: slow response reads, DNS and scheduling can exceed wall-clock estimates.
There are no retries or account-wide fallbacks. Existing active-fact reads and
Core authorization costs must be reported separately in end-to-end timing.

## Unchanged mutations and UI seam

Close/reopen/update intents, payloads, execution and final authorization retain
their existing semantics. A recurring completion preview additionally includes
`changes['Occurrence due']` only when trusted `due.date` is a valid strict
`YYYY-MM-DD`. Timestamps are not truncated or assigned an inferred timezone.

Core/PWA own the public Today shape and completion eligibility. X is status and
dispatches nothing. Done still requires the existing canonical proposal/review/
confirmation. A successful close may show "Completion recorded; verifying Todoist"
with its row disabled during propagation. No persistent PWA completion ledger,
automatic reopen, skip, reschedule or delete is introduced.

## Official sources and validation limits

Checked December 12, 2026: [Todoist activity API](https://developer.todoist.com/api/v1/#tag/Activity),
[official OpenAPI](https://developer.todoist.com/openapi.json), and
[Todoist guidance on recurring completion history](https://www.todoist.com/help/todoist/todoist-and-ai/connect-todoist-to-an-ai-assistant-xMSzFfHng).
The OpenAPI bytes used in design have SHA256
`c554ccea808ec49657e187612d82fd69f2f0a5fb3fca9b16edbacfb262ccf1f2`.
Synthetic fixtures verify contract behavior; genuine provider/phone acceptance
remains separate validation of filtering, account access and propagation latency.
No freshness SLA or atomic daily completion guarantee is claimed.

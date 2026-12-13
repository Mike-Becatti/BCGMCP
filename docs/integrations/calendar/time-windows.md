# Explicit civil Day and Week query windows

`home_mcp_server/integrations/calendar/time_windows.py` provides this pure,
unregistered server helper:

```python
class WindowKind(str, Enum):
    DAY = "day"
    WEEK = "week"

def civil_query_window(*, chosen_date: date, kind: WindowKind,
                       timezone_name: str, week_start: int,
                       resolve_zone: ZoneResolver) -> QueryWindow: ...
```

Every input is required. `chosen_date` is an exact Python `date`, not a date
subclass, ISO string, boolean, or aware/naive datetime. `kind` is the actual
`WindowKind` enum, not a string. `week_start` is an actual integer, 0 Monday
through 6 Sunday, including for Day requests. The chosen date and configured
timezone/week start must come from the caller's explicit trusted facts. The
helper reads no clock, browser locale, role, source account, secret, mutable
configuration, or authorization state. It neither constructs source/household IDs
nor grants permissions. The existing `QueryWindow` contains only UTC start/end
bounds; a caller must separately supply its real authorized calendar source.

For Day, start is midnight on the chosen civil date and end is midnight on the
next civil date. For Week, start is the chosen date minus
`(chosen_date.weekday() - week_start) % 7` days; end is seven civil days later.
The start is inclusive and end exclusive. Both local boundaries are converted
independently to UTC, never by adding 24 or 168 UTC hours. New York spring/fall
days therefore span 23/25 hours and corresponding weeks span 167/169 hours.
Half-hour DST and quarter-hour offsets retain their actual precision. Historical
offset changes can yield other durations; no one-hour-transition assumption is
made. Date values themselves are never shifted to represent all-day events.

The timezone key must be an exact nonempty ASCII string of at most 128
characters, with nonempty slash-separated segments containing letters, digits,
underscore, plus, or hyphen. Absolute paths, dot segments, whitespace, controls,
fixed-offset strings, and implicit system selectors `localtime`/`posixrules` are
rejected before resolution. Examples are `America/New_York`, `Etc/GMT+5`, and
`UTC`. Case is preserved. The existing public `resolve_calendar_zone` wrapper is
reused unchanged with the injected `ZoneResolver`; the helper loads, installs,
or searches for no timezone database itself. The returned aware `tzinfo` must
have a string `key` exactly equal to the requested key. An unkeyed fixed offset,
wrong-key zone, naive zone, or arbitrary object fails closed. There is no UTC or
machine-local fallback. A trusted resolver and installed timezone data remain
deployment prerequisites; changing timezone data can change historical results.

Each midnight is checked using both folds and a UTC roundtrip. A boundary must
map to exactly one distinct UTC instant. Zero valid instants means a nonexistent
midnight; two means an ambiguous midnight. Both are rejected, including an invalid
exclusive end boundary. No first-fold choice, next-valid-time search, or skipped
date adjustment occurs. The separate ICS helper's RFC first-fold semantics are
not suitable for this stricter window boundary and are left unchanged. Work is
fixed: one resolver call, two civil boundaries, and two fold roundtrips per
boundary. There is no recurrence expansion or scan for an acceptable date.

Stable errors are:

| Code | Meaning |
| --- | --- |
| `calendar.invalid_civil_window` | Invalid chosen date, enum kind, or week start |
| `calendar.invalid_timezone` | Malformed key, invalid resolver/result, wrong key, or invalid timezone conversion |
| `calendar.timezone_unavailable` | Existing resolver's lookup/missing-data error; an unknown key and absent database may both produce this category |
| `calendar.nonexistent_window_midnight` | A boundary falls in a gap or skipped civil date |
| `calendar.ambiguous_window_midnight` | A boundary has two distinct UTC instants |
| `calendar.window_date_out_of_range` | Civil alignment/addition or UTC conversion exceeds Python date limits |

Lookup failures remain explicit. The resolver wrapper's current distinction
between invalid timezone errors and unavailable lookup/data errors is preserved;
this helper does not invent evidence that a lookup failure proves database
absence. Calendar `QueryWindow` retains its existing aware, positive, bounded
interval validation. No runtime, ReadSpec, security, policy, PWA, dependency,
provider transport, or source-selection code is changed or activated.

Source baseline inspected: public repository
`https://github.com/Mike-Becatti/BCGMCP.git`, authoritative remote default `main`
and local commit `4e5c6997a0541f2516fa4b611370ed5bdcf7e7ed`. Final exact file and
dependency hashes are captured in ignored evidence; the prior Google window and
HTTP checkpoints remain unchanged. Deployment is not verified.

Validation uses the explicit module
`tests.integrations.calendar.test_time_windows` in the approved isolated Calendar
environment, with socket creation blocked. Tests use installed IANA data and
synthetic facts; they cover DST durations, leap/month/year boundaries, all week
starts, both ends of gap/fold midnight cases, skipped dates, strict input types,
lookup failures, date/UTC overflow, and fixed conversion work. This is local
helper validation, not real calendar/provider/account or deployed acceptance.
No actual Python 3.10 execution is claimed.

Public references:
[Python zoneinfo folds and data sources](https://docs.python.org/3.10/library/zoneinfo.html),
[Python datetime awareness and arithmetic](https://docs.python.org/3.10/library/datetime.html).

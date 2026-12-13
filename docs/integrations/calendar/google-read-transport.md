# Google fixed-source HTTPS read transport

`GoogleHttpsReadTransport` in `home_mcp_server/integrations/calendar/https_read.py`
implements the existing `WindowReadTransport.request` port. It is dormant and
unregistered. Construction requires a trusted `CalendarSource` and an already
resolved canonical `SecretValue`; `enabled=False` is the default, and only an
actual boolean `True` permits a request. Construction performs no secret reveal
or network operation. There is no credential store lookup, OAuth consent, token
refresh, account selection, CalDAV transport, or write operation.

```python
transport = GoogleHttpsReadTransport(source, resolved_bearer, enabled=True)
# Core must build both domain adapter and transport from the same closed facts.
# Every request still requires the domain adapter's canonical before_read gate.
```

This is a private integration port, not a tool or authorization mechanism. Core
must bind the correct account secret and source from its current trusted source
specification, check source access, and supply the synchronous canonical
`before_read() -> None` callback to `GoogleWindowReadAdapter`. The callback remains
outside availability error handling in that adapter. Neither possession of a
source object, an enabled transport, nor a returned candidate grants access.
Final durable projection authorization and public DTO limits remain Core's work.

## Request boundary

The only accepted operation is GET with `body=None` and exactly the caller header
`Accept: application/json`. The URL must use the exact origin
`https://www.googleapis.com` and the exact `/calendar/v3/calendars/<quoted fixed
calendar ID>/events` path. Explicit ports, user information, fragments, alternate
hosts, path variants, control characters, malformed escapes, and non-ASCII URL
text fail closed. Account-relative aliases `primary`, `default`, and `last-used`
are rejected case insensitively. Caller URLs cannot choose another calendar.

The required query keys are `singleEvents=true`, `showDeleted=false`,
`orderBy=startTime`, `timeMin`, `timeMax`, `timeZone`, and `maxResults`. Only
`pageToken` is additionally allowed. Duplicate keys and all other keys, including
sync tokens, free-text searches, and credential selectors, are denied. Timezone
must exactly match the configured source. Bounds must be seconds-precision RFC
3339 instants with an explicit offset and describe a positive window of at most
366 days. `maxResults` is 1 through 250; an opaque nonempty page token is at most
4096 characters. URL length is at most 16384 characters. The transport validates
each request; the domain window adapter separately keeps the same source and
window across pages and enforces its shared aggregate budget.

Timeout must be finite, positive, at most two seconds; body cap must be an actual
integer from 1 through 1048576 bytes. All these local denials occur before secret
reveal or connection creation. Revealed bearer bytes must be ASCII RFC 6750
`b64token` syntax, with at least one base character followed by optional padding,
and at most 8192 bytes. Padding-only strings, whitespace, header injection,
non-ASCII bytes, and embedded padding are rejected before connection creation.

## Network and error behavior

A fresh direct standard-library `HTTPSConnection` targets only the fixed host on
port 443. TLS uses `ssl.create_default_context()` with hostname/certificate
verification and HTTP/1.1 ALPN. Debug output is explicitly disabled. There is no
ambient proxy discovery, redirect handler, cookie jar, credential fallback, or
automatic retry. Exactly one request is attempted; all 3xx statuses are rejected
without following a Location header. Non-200 error bodies and headers are not
read or exposed; only status and the original fixed request URL are returned
internally. No response or source facts are logged by this module.

Only identity content encoding is accepted. Compressed content is rejected rather
than decompressed. Duplicate framing/ETag fields, ambiguous Content-Length plus
Transfer-Encoding, malformed length, and unsupported transfer coding fail closed.
Success bodies use `read1` chunks of at most 65536 bytes with a single extra byte
to detect overflow. The accepted representation-body limit excludes HTTP/TLS
framing and response headers; standard-library header/parser limits also apply.
It is not a total network-byte or MCP output-packet limit. Known Content-Length
must fit the cap and match the fully read body; parse/read failures return no
partial body. Both response and connection are closed, including failure paths.

The monotonic deadline is checked before/after secret processing, request stages,
and every body read; rollback/nonfinite clocks fail closed. The initial remaining
timeout is reduced after secret and TLS-context setup. The standard library's
timeout applies to blocking operations, not a hard total DNS/TLS/header/body wall
clock guarantee. Individual operations may outlast the checked deadline; cleanup
also has no hard duration guarantee. There is no worker process or global socket,
stdlib, or environment patch. This port does not claim a hard network SLA.

Network, HTTP, secret-reveal, and cleanup exceptions produce stable CalendarError
codes outside their handlers; neither a raw cause nor exception context is
attached. Provider error text and bearer values are not included. As with other
Python networking code, deployment audit hooks/tracing are trusted infrastructure:
Python's `http.client.send` audit event can observe outbound bytes. Such hooks
must not record Authorization headers. This module installs no hooks or tracing.
The bearer is a fixed in-memory value for this transport; expiration and actual
account acceptance remain unimplemented and unverified.

## Validation and provenance

Source baseline: repository `https://github.com/Mike-Becatti/BCGMCP.git`, queried
default branch `main`, commit `afe232b6c56f9e8d76431dc646367c3839aa48a4`.
The separately frozen 22-path window/model checkpoint is left unchanged.
The new explicit test module is
`tests.integrations.calendar.test_https_read`; its fake connections block real
socket creation. It exercises the actual window adapter's query formatting and
gate-before-reveal ordering, local zero-reveal denials, TLS options, one-request
redirect rejection, body caps, framing/encoding failures, timeout checks, and
redacted error/cleanup behavior. This is synthetic acceptance, not a live Google
account or deployed-system test. No accounts, keys, tokens, or private calendar
contents were accessed. No runtime activation or Git release is performed here.

Public references consulted for this implementation:
[Google events.list](https://developers.google.com/workspace/calendar/api/v3/reference/events/list),
[RFC 6750 bearer syntax](https://www.rfc-editor.org/rfc/rfc6750.html#section-2.1),
[Python HTTPSConnection](https://docs.python.org/3.12/library/http.client.html#http.client.HTTPSConnection),
and [Python audit events](https://docs.python.org/3.12/library/audit_events.html).

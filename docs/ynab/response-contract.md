# YNAB read response boundary

The owner-only client implements fixed GET routes for the configured plan, its
categories, and a month. This response handling does not add tools or access.
YNAB remains absent from the family profile.

The separate [finance fixture reader](finance-reads.md) shares this JSON decoder.
It has an injected test transport and leaves the live route allowlist unchanged.

Malformed or truncated HTTP responses raise a sanitized `UpstreamError` with
`YNAB API is unavailable; request details suppressed.` The original HTTP protocol
exception is suppressed from displayed traceback chains. No response body,
status-line text, credential, or partial payload is included in that public error.
HTTP status errors retain their existing sanitized status-code message. Requests
are attempted once; response failures do not trigger retries.

Responses must be JSON objects. Non-standard `NaN`, `Infinity`, and `-Infinity`
constants are rejected at any depth, as are numeric exponents that overflow to
infinity. These use the existing `YNAB API returned invalid JSON.` error. Finite
decimals and exact signed integer milliunits retain their values; ordinary strings
containing the words `NaN` or `Infinity` remain strings.

Credential-free verification from the repository root:

```powershell
python -B -W error -m unittest tests.integrations.ynab.test_response_contract -v
```

This explicit test module mocks both the transport and plan lock. It does not load
settings from the environment or credential files, open a socket, read a real scope
file, or call a live financial tool. It verifies protocol failures at open/read,
redacted diagnostics, single attempts, non-finite JSON rejection, and preservation
of signed integer values beyond JavaScript's exact-integer range. It does not
verify deployed behavior or live YNAB connectivity. A mocked owner module-entry-point
check also verifies stdio error results, continued service, three read-only tools,
cross-plan/write-tool denial, and signed Available formatting. It supplies fake
settings directly and blocks configuration reads and socket connections.

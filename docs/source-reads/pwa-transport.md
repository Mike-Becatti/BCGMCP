# PWA source-read transport

`StdioMcpClient.source_read_request(method, arguments, context_envelope)` is a
transport helper, separate from the family task and model tool interfaces. Its
only methods are:

- `home/sources/google/view`
- `home/sources/google/read_freebusy`
- `home/sources/google/read_summary`
- `home/sources/google/read_details`

The trusted caller supplies the existing nonempty opaque canonical context
envelope. The helper puts it in the existing request-context `_meta` field.
Arguments must be a plain dictionary and cannot supply `_meta`, the canonical
context/proposal metadata keys, `context`, `context_envelope` or `request_context`.
These checks and the method whitelist run before starting a child. This is not a
replacement for Root's closed input validation or canonical authorization.

The result is the structured dictionary itself, once. The helper neither decodes
model tool text nor unwraps `content`, `structuredContent` or `isError` wrappers;
such wrappers and non-dictionary results are unavailable. Detailed public DTO
validation belongs to the future service layer.

## Errors and lifecycle

`SourceReadRpcError.kind` is only `invalid_request`, `forbidden`, `unavailable` or
`timeout`. Its fixed message contains that category and no child diagnostic. It
does not retain a response, numeric code, cause or exception context. It is raised
outside handlers, including when sanitizing startup and stream failures.
Rejected child results are released before that raise so the source boundary's
traceback locals and standard `capture_locals=True` formatting do not retain
their contents. This is scoped to rejected replies, not erasure of caller input
arguments or successful results.

The source-only JSON-RPC error mode recognizes an integer code and string message
in an error object containing no fields outside `code`, `message` and `data`:

| Error | Category |
| --- | --- |
| `-32602` | `invalid_request` |
| `-32601` | `unavailable` |
| `-32000` with **exactly** `{"source_read_error": "<safe category>"}` as data | That category |
| Anything else | `unavailable` |

Messages, other data and permission claims in diagnostics are never forwarded.
The standard codes are classified by code; their diagnostic data is ignored.
Malformed frames still use the existing quarantine path. Aligned application
errors do not require retiring an otherwise aligned stream.

The existing serialized child, total 30-second request deadline (including queue
and initialization), at most 3-second retirement wait and 8 MiB response frame
limit including LF are reused. A local deadline becomes `timeout`. A queued
timeout/cancellation does not terminate another request's child. After-send
timeout, cancellation, EOF, invalid JSON or wrong response ID detach and retire
the child; future requests cannot bypass a pending retirement. Nothing is
automatically retried. Cancellation remains `McpCancelledError`, an
`asyncio.CancelledError`, retaining only the existing possibly-sent flag at this
public boundary. Ordinary task/tool error behavior is unchanged.

## Deferred wiring and validation limits

This helper does not enable a source feature, read a source registry, resolve a
source credential, authenticate a browser or authorize publication. Future
service/settings wiring must enforce default-off **before** calling it. Existing
child startup behavior is not a claim of zero file or credential I/O.

HTTP routes, runtime OpenAPI, closed source DTO validation, source configuration,
post-child-I/O session revalidation and bounded HTTP serialization are not added
here. No Root error implementation or actual Root stdout transport is established
by this PWA-only change.

The focused tests use public dummy contexts and a disposable stdlib stdio peer.
They exercise actual serialized frames, safe errors, queue/deadline/cancellation
and retirement behavior. They do not validate a provider, actual canonical
session, production source, HTTP publication, mounted credential or deployment.

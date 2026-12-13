# Pure source-read RPC contract

`home_mcp_server.source_read_rpc_schema` contains only standard-library data,
argument parsing and JSON-RPC byte framing. It imports no runtime, security,
provider, broker, source configuration or shared projection model. It performs no
lookup, I/O, callback, authorization, publication or registration. Its table is
**not** a descriptor/handler registry and does not satisfy the real-binding invariant.

## Closed arguments

`parse_source_read_arguments(method: str, arguments: dict)` returns one of two
frozen records:

* `SourceViewArguments(source_id: UUID | None)` for
  `home/sources/google/view`. Arguments are empty or contain only `source_id`.
  Absence means a request for all independently permitted source metadata, not
  permission for all sources. Explicit null or empty source IDs are invalid.
* `SourceWindowArguments(source_id: UUID, chosen_date: date, kind: str,
  ceiling: str)` for `home/sources/google/read_freebusy`, `read_summary` or
  `read_details`. All three exact keys `source_id`, `chosen_date`, `kind` are
  required. The method supplies ceiling `freebusy`, `summary` or `details`.

Inputs must be exact strings/dictionaries, not booleans, coercible values or
dictionary subclasses. IDs must be nonzero canonical lowercase hyphenated UUID
strings. Dates must be real exact ASCII `YYYY-MM-DD` dates; timestamps, compact
dates, week dates, invalid leap dates and locale interpretation reject. Kind is
exactly `day` or `week`. Unknown keys reject, including `_meta`, context claims,
roles, owners, references, URLs, windows and projection/ceiling parameters.

Root must first verify the opaque context at its actual internal boundary, then
remove the reserved verified `_meta`, and pass the remaining arguments here.
This module accepts no RequestContext or UI-authored identity. Root's actual
handlers later convert the parsed literal values to their trusted Domain/Root
types. A method ceiling is an upper bound, **never a projection grant**.

`SOURCE_READ_METHODS` is immutable metadata for exactly these four methods. It
records source operation/type `calendar.source.read`/`calendar.source`, and event
operations `calendar.read.free_busy`, `calendar.read.summary`,
`calendar.read.details` on `calendar.event`. It grants nothing and creates no
`ResourceRef`, fake target, no-op handler, role, account or policy entry.

## IDs and notification policy

Call `make_source_rpc_encoder(request_id)` before provider work. It validates an
exact integer in `[-(2^53-1), 2^53-1]`, or an exact nonempty string of at most 128
Unicode characters and 512 UTF-8 bytes. Booleans, floats/nonfinite values, null,
containers, malformed Unicode and oversized IDs reject. String IDs are JSON
escaped, including quotes, controls, CR and LF. IDs convey correlation, not access.

Source notifications are unsupported: the future Root dispatcher must drop
source requests with no `id` **before handler/provider work**, without a response.
Explicit null/malformed IDs also must not reach a source handler; their transport
error/drop treatment belongs to Root's existing invalid-frame boundary. The pure
encoder rejects such IDs and never fabricates a response ID or prints a frame.
No notification, Root dispatcher or writer behavior is implemented here.

## One structured result and exact framing

The returned pure `Callable[[bytes], bytes]` takes the already validated inner
response encoded by the actual broker. It additionally requires exact nonempty
bytes, at most 1 MiB, valid UTF-8, one JSON **object**, no duplicate keys at any
depth, no nonfinite numbers (including overflow such as `1e9999`), no lone
surrogates, and no physical CR or LF. Escaped `\\n` within a string is allowed.
An explicit 64-level object/array depth bound is checked before JSON decoding,
independent of the process recursion limit; quoted delimiters do not count.
Parsing failures, excessive nesting and malformed/trailing JSON reject. This
check is JSON/framing validation, not semantic DTO validation or authorization.

The original validated inner bytes are preserved inside this shape:

```text
{"jsonrpc":"2.0","id":ID,"result":INNER_OBJECT}\n
```

The actual output has exactly **one terminal LF byte**, no CRLF translation and
no text/content duplication. The total encoded frame, including LF, must not
exceed 8 MiB; the 1 MiB inner bound and bounded ID are independently stronger
practical limits. The module neither writes nor publishes those bytes.

The broker must apply this encoder **before** its real final current-source,
item/context/policy/audit gates. The actual Root writer must emit the returned
bytes once, without reencoding, newline addition or text-mode translation, only
after the final publication gate. PWA must independently check its current
session after child I/O and before HTTP publication. None of these gates or
writer/service integrations is established by this pure helper.

## Closed error framing

`encode_source_rpc_standard_error(request_id, code)` permits only `-32602`
(`Invalid params.`) and `-32601` (`Method not found.`). It emits an `error` member,
not a result, using the validated ID and same frame bound/LF rules.

`encode_source_rpc_error(request_id, kind)` emits exactly code `-32000`, fixed
message `Source read failed.`, and data `{"source_read_error": KIND}`. Kind is
exactly `invalid_request`, `forbidden`, `unavailable` or `timeout`. No extra data
or raw exception/message parameter is accepted. Trusted Root code selects the
category; this module does not classify policy reasons, infer permission from
diagnostics, or manufacture an authorization decision.

Schema failures use only stable `SourceReadRpcSchemaError` codes:
`source_read.unknown_method`, `source_read.invalid_arguments`,
`source_read.invalid_id`, `source_read.invalid_body`, `source_read.frame_limit`,
or `source_read.invalid_error`. Errors are raised outside underlying handlers so
underlying parser causes/contexts and body messages are not retained. This is
not input/traceback-local erasure, heap zeroization or debugger protection.

## Validation and integration limits

The explicit `tests.test_source_read_rpc_schema` module uses only synthetic
arguments/bytes. It checks strict dates/IDs/types, unknown and metadata keys,
method ceilings, frozen metadata, structured output once, Unicode/ID escaping,
body-byte and total-frame/LF boundaries, duplicate/nonfinite/malformed JSON,
fixed safe errors and absence of file/network/printing behavior.

No actual caller, source config, provider, account, key, TLS, HTTP, policy, service,
Root runtime or deployment is read, changed or validated. Actual hidden bindings,
optional profile/registry/policy equality, ingress/context verification, semantic
DTOs, current authorization/audit, feature-off guards and final publication need
separate Core/PWA integration and review. This table or encoder cannot replace
that work or activate a feature.

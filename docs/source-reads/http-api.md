# Dormant PWA source-read HTTP service

This service adds no source grants, credentials, registry configuration or default
activation. The shared `HOME_MCP_GOOGLE_READS` setting is exactly `off` (default) or
`read-only`; blank and unknown values fail configuration. Enabled operation requires
canonical chat/family mode, the canonical PWA gateway factory and actual gateway
type, plus fixed absolute `HOME_MCP_SOURCE_READ_SPEC_FILE` and
`HOME_MCP_MOUNTED_SECRET_ROOT` paths. Settings validate paths without opening them.
Only those three known settings are conditionally forwarded to the existing family
child when enabled. No source variables are propagated while off; no ambient URL,
proxy, owner profile or caller configuration is discovered.

## Requests

Both endpoints authenticate an application session through the canonical gateway.
Production ingress assertions remain mandatory under the existing middleware.

- `GET /api/source-reads/google/view?source_id=<optional UUID>` calls
  `home/sources/google/view` once with `{}` or `{source_id}`.
- `GET /api/source-reads/google/{source_id}/calendar` requires `chosen_date` as
  `YYYY-MM-DD`, `kind=day|week` and `ceiling=freebusy|summary|details`. It calls the
  matching `home/sources/google/read_<ceiling>` once with source ID, chosen date and
  kind. Selecting a ceiling narrows requested data; it does not grant permission.

Unknown/duplicate query fields and malformed typed parameters are rejected. The
caller cannot select a tool name, provider URL, identity, credential, raw range or
configuration path. The existing opaque actor context envelope supplies RPC metadata.
No task enum, model call or tool-result text interface is used.

## Publication boundary

The service consumes the structured Root result once. It validates a closed local
mirror of the actual `GoogleSourceView` / `CalendarRead` wire contract: nonzero
canonical UUID strings, strict scalar types, aware UTC timestamps, IANA zones,
server as-of civil Today, ISO week starts, exclusive DATE end, ordered intervals,
complete page, bounded unique items and per-projection privacy fields. Source
selectors and requested projection ceilings are checked against returned data.
Support metadata is not an allowed-operation or event grant; no Connected status
is invented. Output is encoded in bounded UTF-8 chunks and capped at 1 MiB. Root
retains responsibility for the smaller private-spec cap and canonical grants.

After child I/O **and** validation/encoding, including child failure, the service
authenticates the same verified request again through the actual gateway. It compares
principal, household, membership, session, profile, role, policy version,
authenticated-at and session-version fields. Fresh trace IDs and opaque envelopes
are not identity differences. A changed/missing current session returns 401 even
if the child otherwise succeeded or denied a source.
An unknown authentication backend fault is unavailable (503), not evidence of an
invalid session and not a reason to log the user out.

Successful responses return already encoded bytes with `Cache-Control: no-store`;
no JSON serialization, provider I/O or extra RPC follows final authentication.
Service errors also have no-store. Source paths use the 40-second ingress budget
for the existing one-RPC 30-second total deadline plus retirement allowance;
auth/static budgets and model limits are unchanged.

| Outcome | HTTP status |
| --- | --- |
| Current session absent/changed/expired | 401 |
| Source-level forbidden | 403, no cookie deletion/logout |
| Invalid parameters / Root invalid_request | 422 |
| Timeout | 504 |
| Disabled, invalid reply or other unavailable failure | 503 |

Root messages, bodies, private paths, references and exception chains are not
forwarded. Rejected result references and prepared response bytes are dropped
before public service failures. This is not caller-input or successful-result
zeroization. Cancellation still propagates without a new request or retry.

## Validation and limits

The isolated ASGI tests retrieve actual runtime `/openapi.json`, verify UUID/date/
enum/required/session-cookie contracts and exercise handwritten HTTP emission to
one exact RPC. Response models document closed schemas; prebuilt Response bytes
bypass framework reserialization after authentication. No generated client or
generator is introduced.

Most tests use explicit gateway ingress/auth doubles on the canonical gateway type,
synthetic contexts and a fake structured child boundary. Two additional cases use
the actual canonical gateway authenticate method, temporary canonical SQLite sessions,
bound ingress-subject hash and context codec, including revocation during child I/O.
Those cases double only verified ingress metadata and the structured child boundary.
This proves the local session fence, **not** production ingress/assertion acceptance,
Root RPC integration, protected registry/credential mounts, provider connectivity
or deployed source access. No provider or account is activated here.

Off requests perform no additional source RPC, registry, source credential or
provider work. Existing application startup, authentication, database and unrelated
child initialization behavior is not claimed to be zero I/O. Runtime OpenAPI
evidence is an uncommitted synthetic revision artifact until a reviewed commit
and build exist. Existing deployed application/services remain unchanged.

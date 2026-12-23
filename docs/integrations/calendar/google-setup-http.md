# Private fixed Google setup HTTP wire

Status: default OFF, private backend code with synthetic validation only. This
module implements neither OAuth consent nor a working connection flow. It opens
no listener, launches no browser, reads no registration/credential/configuration
file, verifies no ID token, publishes no credential, and grants no Home access.
No existing agenda transport, broker, security, runtime, PWA, packaging, source
binding or deployment setting is changed. Credentials remain outside chat.

## Actual API

```python
FixedGoogleSetupHttp(*, enabled: bool = False)

http.exchange_code(profile: OAuthClientProfile, *, client_secret: SecretValue,
                   code: SecretValue, verifier: SecretValue,
                   budget: SetupBudget) -> _TokenResponse
http.refresh(profile: OAuthClientProfile, *, client_secret: SecretValue,
             refresh_token: SecretValue, budget: SetupBudget) -> _TokenResponse
http.certificates(*, budget: SetupBudget) -> Mapping[str, str]
http.calendar_choices(account: GoogleAccountMetadata, access_token: SecretValue,
                      *, budget: SetupBudget) -> CalendarChoiceBatch

SetupBudget(operation=SetupOperation.INITIAL, limits=SetupLimits(), *, clock=monotonic)
```

Methods are internal Python ports, not model tools, routes, frontend APIs or
portable permits. Only actual canonical `SecretValue` objects are accepted for
secret arguments. Construction performs no network or credential I/O; enabling
requires an actual boolean. Metadata, object types, budget admission and profile
checks precede secret reveal and connection creation. Revealed contents are then
validated inside the backend before network I/O. The current wire accepts only
the declared Desktop-loopback profile; its syntax does not prove a registration
or callback has been accepted by Google. No constructor grants setup authority.

The future trusted operator flow must verify the actual Google account identity,
bind the same access token to the supplied canonical account metadata, validate
required initial scopes/refresh credentials, and consume the complete chooser.
The `GoogleAccountMetadata` type alone proves none of these facts. No family
administrator or model caller may supply account, credential or endpoint choices
through this private port.

## Fixed operations and limits

| Operation | Only destination | Request |
| --- | --- | --- |
| Initial token exchange | `https://oauth2.googleapis.com/token` | POST, exact authorization-code form |
| Explicit refresh | `https://oauth2.googleapis.com/token` | POST, exact refresh-token form |
| Public signing certificates | `https://www.googleapis.com/oauth2/v1/certs` | GET, no authorization |
| Calendar chooser pages | `https://www.googleapis.com/calendar/v3/users/me/calendarList` | GET, fixed fields and bounded page token |

There is no arbitrary URL, header, proxy, certificate URL, discovery, userinfo,
cookie, TLS override or retry parameter. The browser authorization endpoint is
not fetched by this module. Every network operation uses a fresh direct standard
library `HTTPSConnection`, port 443, verified default TLS trust and hostname
checks, HTTP/1.1 ALPN, and debug level zero. It performs one request attempt,
follows no redirects (including 304), stores no cookies, discovers no proxies,
and has no authentication or previous-token fallback.

`SetupLimits` defaults are also hard maxima; callers may only narrow them:

| Resource | Maximum |
| --- | --- |
| Per-request checked time / aggregate checked time | 10 seconds / 60 seconds |
| Token / certificate response bodies | 32 KiB / 64 KiB |
| Calendar page / all calendar bodies | 512 KiB / 1 MiB |
| All response bodies in a budget | 2 MiB |
| Calendar pages / observed raw calendar rows | 4 / 64 |
| Encoded token request form | 32 KiB |

INITIAL admits one authorization-code POST, one certificate GET, and at most four
calendar GETs: six request admissions total. REFRESH admits one refresh POST and
at most one optional certificate GET, with no discovery/list requests. Refresh
is an explicit separate operation, never an automatic response to an expired
token or a failed page. A second token POST is denied even after a failed first
attempt. Unsupported operations are not substituted. A narrowed page limit also
narrows the total possible initial request count.

Each physical wire request holds the budget lock. Request, byte and row counters
are shared and do not reset between pages or method calls. Every returned chunk
is charged before later clock/quota failures. `read1` asks for at most 65536 bytes
and at most the remaining body allowance plus one overflow-detection byte. That
probe byte is honestly charged: an overflow can produce observed usage one byte
above a configured cap before rejecting the response. An `IncompleteRead` partial
byte string is charged, never published. Usage measures observed representation
body bytes, excluding HTTP headers, TLS/chunk framing, unread error bodies, and
bytes hidden by an operation that raises without returning them. Standard-library
header/parser limits also apply. No complete-network-byte SLA is claimed.

Both request and aggregate monotonic deadlines are checked, including time spent
revealing/validating secrets and building the connection. Timeouts are remeasured
before the request. Reads check deadlines before and after each chunk; rollback
and nonfinite clocks fail closed. Individual blocking DNS/TLS/header/socket calls
and cleanup may exceed a checked deadline; a socket timeout is not a hard total
network duration guarantee. There are no worker processes, global socket/stdlib
patches or environment changes. This wire does not alter the agenda's separate
two-second/ten-second limits.

## Strict response boundaries

Only successful status 200 is parsed. Other statuses close immediately without
reading or returning provider error bodies, status values, descriptions or
headers. Identity encoding is required; there is no decompression. Duplicate or
ambiguous framing, unsupported transfer coding, invalid/oversized Content-Length,
truncation, malformed UTF-8, duplicate JSON keys and nonfinite JSON numbers fail
closed. Every response and connection is closed, including partial-read,
instrumentation HTTPError, network and cleanup failure paths. Fixed error codes
are raised outside upstream handlers, with no raw cause or exception context.

The module emits no logs or provider/account identifiers. Actual `http.client`
auditing can observe outbound bytes; operator-process audit/tracing must not
record credentials. No logging/audit hooks are installed here. Later official
OAuth packages have separate logging-containment requirements; none are imported
or installed by this module.

The private slotted `_TokenResponse` exposes an actual `SecretValue` access token
and a valid integer `expires_in` in 1..86400. Token type must be Bearer. A present
refresh token or ID token becomes another `SecretValue`; absent values remain
None. Scope metadata is optional, exact, unique and limited to the known read-only
scope enum plus OpenID; partial scopes remain partial. No missing refresh token
or scope is copied from a request or an older grant. Optional refresh-token expiry
is preserved when provided. Unknown response fields and malformed optional values
reject. Repr is redacted; there is no dict/dataclass/JSON export. This response is
not a verified grant. The future Flow must enforce required initial scopes,
refresh credential, expiry policy and full OIDC identity, and only a reviewed
refresh caller may reconcile actual omissions with its stored grant.

Certificate responses must be a nonempty dictionary of at most 16 bounded ASCII
key IDs to PEM CERTIFICATE envelopes, each at most 16384 characters with nonempty
strict Base64 content. The result is an immutable mapping. `keys`/JWKS, URL values
and other shapes reject; there is no PyJWT, alternate endpoint, cache, unknown-key
retry or handwritten JWT implementation. PEM envelope validation is not X509 or
signature verification. The later official verifier must parse and verify the
actual certificates and ID token, then enforce nonce/azp/sub/at_hash and transaction
bindings. A synthetic ASN.1 test envelope is deliberately not a valid certificate.

Calendar requests use fixed `maxResults=64`, `showDeleted=false` and
`fields=kind,items(id,summary,timeZone,accessRole,deleted),nextPageToken`. Only a
bounded opaque continuation token can vary. It is URL-encoded as data, never
followed as a URL. Each successfully parsed root items array is charged at its
full length before kind/page-size/row/clock rejection, including deleted or bad
entries. Quota exhaustion forbids later GETs. An exact row quota may complete on
a final page; if a continuation remains, no additional page is admitted.

All pages must finish within the shared bounds or the whole call raises. There
is no prefix, truncation, cursor DTO or partial chooser. Duplicate IDs (including
deleted rows), repeated/cyclic/malformed tokens, aliases, unknown roles, bad
labels/timezones and schema drift reject. Deleted entries are counted and omitted.
The account and actual bearer object remain fixed across pages. Current provider
roles remain metadata, not Home grants or proof that the agenda supports a
free/busy-only calendar. Labels are untrusted text data for future escaped UI,
never HTML, identity or permission. Timezone keys remain lexical metadata; later
trusted binding must validate the actual timezone database.

## Evidence and remaining work

Starting and reviewed repository: `https://github.com/Mike-Becatti/BCGMCP.git`,
authoritative default main/local commit
`bd46430b783aa3fc8cba6b7c74850733045a19c0`, plus the separately frozen and
independently reviewed `google_oauth_contracts.py` three-file overlay. Its exact
raw hashes and this new slice are recorded in ignored review evidence. Only this
new module, `tests/integrations/calendar/test_google_setup_http.py`, and this
document are owned by the slice.

The focused tests use real positive verified SSL contexts with the lowest
HTTPSConnection boundary faked, and block socket creation and DNS. They exercise
fixed request fields, type/secret denials, token omission semantics, X509-vs-JWKS
shape, exact six/two request bounds, complete-list quotas, raw-row accounting,
overflow probes, strict JSON/framing, request/aggregate deadlines, concurrency,
cleanup, and aggressive DEBUG/error-chain redaction. No old suite or global
discovery is run. This is not actual Python 3.10, cryptographic OIDC, Google TLS,
account, consent, credential storage, policy-grant or deployed acceptance.

Official Flow/ID-token packages, their fixed adapters, native same-host loopback
listener/S256/state handling, protected client loader, encrypted vault, refresh
producer, canonical setup authority and family policy compiler are separate
reviewed work. Their interfaces are not adopted here. No credentials are accepted
in chat or model tools; no account/project/client creation, Google plugin use,
browser action, new key, permission mutation, provisioning, Git release or runtime
activation occurs. Personal audience family suitability remains unresolved.

Public references: [Google desktop OAuth](https://developers.google.com/identity/protocols/oauth2/native-app),
[Google OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect),
[CalendarList API](https://developers.google.com/workspace/calendar/api/v3/reference/calendarList/list).

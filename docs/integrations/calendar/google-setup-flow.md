# Controlled Google operator flow prototype

Status: private backend prototype, not a ready Calendar connection. It uses real
official OAuth libraries through the fixed setup HTTP wire, with synthetic
cryptographic tests. There is no listener, browser launch, file/config loader,
vault, credential publisher, admin route, family policy change, PWA integration,
deployment or activation. Credentials must remain outside chat and model tools.

## Actual entry points

```python
GoogleSetupFlow(profile, client_secret: SecretValue, *, account_id: UUID,
                household_id: UUID, account_version: int,
                expected_sub: str | None = None,
                http: FixedGoogleSetupHttp, clock=monotonic, now=aware_utc_clock)

flow.begin() -> _AuthorizationLaunch
flow.finish_callback(*, method, host, path, query: bytes) -> _Result
flow.refresh(stored: _Grant) -> _Grant
```

All outputs are private frozen, slotted, repr-redacted objects with no JSON
serializer. The launch URL is solely for a later trusted native launcher, not a
frontend/model response. The result contains a private grant and complete
CalendarChoiceBatch. Secret fields remain actual canonical SecretValue objects.
No account UUID, household UUID or member identity is invented: trusted operator
configuration must supply the intended canonical target. Metadata is not a Home
grant, setup capability or publication permit.

The constructor and every operation require the real process-wide
`logging.root.manager.disable >= sys.maxsize` condition before SDK/secret use.
The private operator process must already have called `logging.disable(sys.maxsize)`.
The module never changes family/global logging or environment itself, and imports
the SDK lazily after that guard. This condition does not prove process isolation:
trusted startup must establish a dedicated operator process with no logger
reconfiguration, crash-local collection or credential-recording audit hooks.
Do not disable logging in the family service to reuse this prototype there.

## Flow and network containment

Only the explicit Desktop-loopback profile with the exact read-only events/list
scope pair plus OpenID is supported. OAuth audience creation is not implemented;
the V1 design remains External, with Personal-mode family suitability unresolved.
No registration or audience is created or verified by constructing a profile.

The actual public Google `Flow` constructor receives a real OAuth2Session with
the fixed installed-client configuration. Its default adapters are closed and
removed; environment trust, proxies, auth, cookies, hooks, compliance hooks,
auto-refresh and token updater are empty/disabled. State is checked before SDK
request work and again at the actual public send boundary. The only admitted SDK
request is the exact token POST, with known headers, exact form fields and the
same client/secret/code/verifier/redirect context. Redirects and TLS/proxy/cert
overrides cannot activate default Requests transport. The send override routes
only to the existing fixed A3 methods; no SDK signatures or protocol parsing are
mocked in the tests. Requests responses are rebuilt privately from A3's strictly
validated facts; its actual scope/refresh omissions are retained separately before
SDK defaults or refresh merging can affect them.

Certificate verification calls the real public
`google.oauth2.id_token.verify_oauth2_token` with explicit client audience and zero
clock skew. Its injected Request callable admits only GET to
`https://www.googleapis.com/oauth2/v1/certs`, returning the bounded X509 mapping
from A3. There is no default Request, cache, discovery, userinfo, JWKS/PyJWT branch,
unknown-key retry, alternate certificate URL or handwritten JWT signature code.
The official public header decoder is used only to reject unsupported headers:
RS256, bounded kid, optional JWT typ, and no unknown critical/URL headers. Its
unverified header is never account proof. All account claims come from the
official signature/issuer/audience/iat/exp verification result.

## Intent, identity and lease rules

One pending intent uses CSPRNG state and nonce with at least 256 bits each and a
64-byte URL-safe verifier. The real library generates S256; the wrapper checks
the resulting fixed authorization URL, challenge, state, nonce, client, redirect
and scopes. It never relies on an implicit plain challenge. Intent TTL is 300
monotonic seconds. A live intent blocks a second begin; expired intents cannot
exchange and are closed/replaced by a later begin. There is no background listener
or automatic secret-memory erasure claim.

The later listener must run on the operator browser's actual host, bind the
configured literal loopback IP/port first, and pass the actual method, Host,
path and raw query to this private callback parser. Remote operation requires a
separately approved explicit tunnel; no hostname or tunnel is guessed here.
The parser requires exact GET/Host/path, at most 8 KiB and eight whitelisted query
fields, valid percent encoding, no duplicate keys or malformed values, constant-time
state equality and a permitted Google issuer when present. A valid-state intent
is consumed under the operation lock before any token POST, including denied or
malformed callbacks after that point. Replay, expiry, mismatched state/host/path/
issuer and concurrent duplicate callbacks cause no additional provider request.
No callback URL is passed to OAuthlib and no insecure-transport environment
switch is set.

Initial setup requires actual access token, bounded integer lifetime, exact
required granted scopes, refresh token and ID token. Partial or missing grant
facts fail before certificates or calendar discovery. After official verification,
the wrapper requires strict integer time claims, sensible bounded lifetime,
single exact audience, allowed issuer, stable case-sensitive ASCII sub (1..255),
constant-time nonce equality, matching azp if present, and the RS256 SHA-256
access-token binding for at_hash if present. Email, display names and calendar
IDs are never account keys. A configured expected sub must match; the first
completed connection also pins the subject for later intents on the same instance.

One shared A3 INITIAL budget admits token POST + certificate GET + at most four
complete CalendarList GETs, with the existing ten-second checked request and
sixty-second aggregate limits. A budget clock guard also stops later requests or
reads once the conservative access-token lease expires. There is no refresh
during discovery or partial chooser result. A3's body/row/overflow accounting and
non-hard-network-SLA qualifications remain unchanged.

The grant preserves Google's actual `provider_expires_in`. Its effective lease
is capped at 7200 seconds, then shortened by a conservative margin of at most
60 seconds. Both UTC and monotonic lease endpoints are anchored **before** the
token POST, not resampled after verification or listing. A one-second lifetime
therefore cannot yield a usable lease. This is a conservative policy compatible
with the reported two-hour token-file limit, not adoption of that moving interface
or a claim about a token's exact provider issue time. Invalid, expired or uncertain
results never become a completed connection.

Refresh is one explicit transaction with its own REFRESH budget, not a retry
loop. It accepts only the current actual grant issued by this same flow instance;
normal dataclass copies, another instance and caller-created objects reject.
This is a narrow in-memory prototype provenance check, not canonical authority or
a durable vault import format. Serialized Grant hydration remains unsupported.
The separate known-account seam below supports a fresh process only when the
actual trusted Core loader supplies authenticated record facts; that loader is
not implemented here.
Actual missing replacement refresh credentials/scopes merge only with this stored
verified context. Returned partial or broadened scopes reject. A new ID token
gets full official verification, matching stored sub/client, and nonce comparison
if nonce is present. An omitted ID token retains the prior identity observation;
it does not claim fresh identity proof. There is no account switch or silent scope
expansion. Successful refresh replaces the instance's current grant; failures do
not publish or persist anything.

A3 deliberately collapses non-200 responses without reading error bodies. B3
therefore reports safe `calendar.flow_unavailable` for those failures, not a guess
that invalid_grant occurred, a transient retry decision, or a reconsent instruction.
Distinguishing provider error categories needs a separately reviewed wire change.
Known local callback consent denial, incomplete grant, identity, transport and
lease failures have fixed codes. Raw SDK errors, status/body/URL/header text,
causes and exception context are never returned. Sessions close after completed
or failed consumed transactions.

## R2 known-account refresh seam

```python
flow.refresh_known_account(*, provider_subject: str,
                          approved_scopes: tuple[str, ...],
                          refresh_token: SecretValue) -> _KnownAccountRefresh
```

This private method requires a non-null expected subject supplied to the original
flow constructor by fixed trusted configuration. A subject learned later during
in-process consent is deliberately insufficient. It matches the supplied subject
exactly and requires the exact sorted tuple of actual string scopes for the
configured read-only events/list/OpenID profile. Enum objects, lists, reordered or
duplicate scopes, broad `calendar.readonly`, partial scopes, and another subject
fail before provider I/O. Refresh values must be actual SecretValue objects with
printable ASCII bytes in 1..8192, the narrower wire bound. A TokenFile may allow
16 KiB; incompatible values reject without truncation or silent migration.

The original configured-subject fact is kept separately from the existing runtime
consent pin. It is not a new persisted state, verified flag, schema field or
authority claim. There is no TokenFile import, record decoder, Grant hydration,
JWT reconstruction or fake Grant seal in this seam. Its private frozen result
contains account/client metadata, SecretValue access and effective refresh values,
approved scope strings, actual provider lifetime, pre-POST issued_at, effective
expires_at and a process-local monotonic deadline. It contains no ID token, nonce,
identity_verified_at or verified boolean. Class possession and construction do
not prove that input came from an authenticated token file.

The original private initial/in-process Grant also exposes its true `issued_at`,
copied directly from the pre-token-POST context timestamp. This differs from
`identity_verified_at`, which occurs after verification. Neither verification time,
post-list now nor a recomputed formula substitutes for issue time. The actual
trusted Core finish_callback callsite may inspect its actual returned result and
copy those facts into a token record after checking UTC and monotonic expiry.
No storage-export permit, private seal/context access, or caller-created Grant
accepted by class is introduced.

Only the actual OS operator Core callsite may invoke the known-account method.
It must select the real GoogleTokenFile from fixed protected configuration, enter
its actual exclusive lease, authenticate the loaded record, and compare full
configured household/account/client/subject/scopes identity before passing these
three facts. Inputs must never come from a model/HTTP request, arbitrary dict or
an object trusted merely for its GoogleTokenRecord type. The caller/provenance
bridge remains separate work; this method opens no file or interprets record phases.

A fresh process can refresh without a prior local Grant or consent. The real
OAuth2Session, fixed A3 one-POST REFRESH budget, optional single certificate GET,
strict response handling and conservative two-hour lease policy are reused.
Actual missing refresh replacement or scope metadata is reconciled only with
explicit known input. Returned changed scopes reject. There is no automatic
retry, discovery, account relink or new Home permission.

The authenticated TokenFile shape has no original nonce. When refresh returns an
ID token, the official verifier checks its signature, issuer, client and time
claims. Then a **present nonce fails closed**, because no authenticated prior
nonce is available. No nonce is invented or inferred from access timestamps. A
nonce-free ID token may pass after matching configured subject, audience/azp and
at_hash if present. Without an ID token, only authenticated stored identity is
retained; the result claims no new identity observation. Initial and same-instance
refresh nonce semantics are unchanged.

Core must persist a fresh READY-to-REFRESHING operation/reservation before the
external request and pass facts from that actual authenticated record. Preexisting
REFRESHING after restart is ambiguous, not permission to replay. PUBLISH_PENDING
means publication recovery with no new POST; BLOCKED requires reviewed repair,
and RETRYABLE needs actual temporary-failure evidence. Success must be persisted
under the same operation/reservation into pending publication before acknowledgement.
CAS/write ambiguity requires reload/reconciliation, not another provider attempt.
The wire's coarse unavailable error proves neither invalid_grant nor a temporary
failure. None of this phase, publication, scheduler or storage code is adopted here.

The original 17 test methods remain unchanged and run with 11 added focused tests.
New tests cover fresh-instance refresh, fixed configured subject, exact scopes and
wire-token limits, actual omission/rotation handling, valid nonce-free ID tokens,
nonce rejection after official verification, subject/client/hash mismatches,
effective expiry, original initial-grant issued_at, and redacted output/errors.
The same real SDKs, synthetic RSA/X509 fixtures, lowest-HTTPS fakes and blocked
sockets/DNS apply. This is a tested private seam, not an implemented scheduler or
proof that an actual OS loader has supplied production credentials.

## Evidence and remaining gates

Source baseline: `https://github.com/Mike-Becatti/BCGMCP.git`, queried default main
and local revision `bd46430b783aa3fc8cba6b7c74850733045a19c0`, with separately
frozen OAuth-contract and A3 overlays. A3 was initially pending review when this
prototype began and was independently closed during it; its bytes remain unchanged.
The operator dependency metadata review cleared before SDK execution. Exact
overlays, module origins, installed versions and file hashes are retained in
ignored evidence. No packaging source is edited here.

Focused tests execute real Flow1.5.0, OAuth2Session2.0.0, google-auth2.63.5 and
cryptography in the isolated approved operator environment. They create ephemeral
synthetic RSA/X509 fixtures entirely in the test process and fake only the lowest
HTTPS connection, with sockets and DNS blocked. Positive signature checks, state/
replay/concurrency, scope omissions, nonce/azp/audience/issuer/sub/hash/time errors,
bad signatures/algorithms/unknown keys, stored refresh behavior, expiry anchoring,
effective lease bounds, transport mutation and DEBUG/stdout/stderr redaction are
covered. A fresh subprocess proves lazy imports and logging denial before SDK
import. No actual Python 3.10, live TLS/account/consent, secret-file/vault,
credential publication, user policy, native callback or deployed acceptance is
claimed.

Only the three new flow source/test/document paths are owned by this slice.
Listener/browser orchestration, protected registration intake, encrypted storage,
trusted refresh/producer recovery, immutable secret versions, source fingerprints,
canonical setup permissions, family access compilation, deployment and live
acceptance remain separate gates. No credentials are requested in chat, no Google
plugins or account actions are performed, and no connection is activated.

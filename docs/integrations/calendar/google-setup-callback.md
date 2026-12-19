# Local Google operator callback

This is an isolated, default OFF backend component. It receives one local OAuth
callback and returns the actual private flow result to the trusted operator
caller. It does not load credential files, launch a browser, store tokens,
publish credentials, choose family access, or enable Calendar. No live Google
connection or deployment has been validated by these tests.

## Fixed interface and caller responsibility

`LocalGoogleSetupCallback(profile, flow, *, mode=CallbackMode.HOST_LOOPBACK,
enabled=False, wait_seconds=300, request_timeout_seconds=5)` takes the same
trusted `OAuthClientProfile` and actual `GoogleSetupFlow` constructed by the
operator composition. Construction performs no socket I/O. Only `enabled=True`
works; ordinary false, truthy integers and mode strings are denied. The private
operator process must already have `logging.disable(sys.maxsize)` active. This
component checks that state and does not change application logging.

Use a context manager to bind before calling `begin()`. That method returns the
unchanged private authorization launch from the actual flow, after checking its
redirect URI and client ID match the supplied profile. The trusted operator may
display that consent URL locally; it must not send it through chat or application
logs. Mike performs consent on Google-owned pages. The receiver launches no
browser. `receive()` returns the actual private flow result, never credential
JSON or a browser token response. `close()` and context exit are idempotent.

Only a desktop profile with `http://127.0.0.1:<explicit-port>/<fixed-path>` is
supported. IPv6, `localhost`, web clients, dynamic port fallback, host-derived
URLs, remote hosts and tailnet URLs are unsupported. The exact configured port
must be available. The actual bound address and port are checked. There is no
`SO_REUSEADDR`; Windows uses exclusive address binding when available. A failed
bind prevents `begin()`.

Closed `CallbackMode` values:

| Mode | Listener address | Required external condition |
| --- | --- | --- |
| `HOST_LOOPBACK` | `127.0.0.1` | Browser and operator receiver on the same host |
| `DOCKER_HOST_LOOPBACK` | contained `0.0.0.0` | Trusted launcher publishes that container port on **host `127.0.0.1` only**, with the same configured port |

Docker mode is exclusively for that contained deployment. Do not use it as a
host wildcard listener. The listener cannot prove Docker publication or firewall
configuration; selecting the enum is not evidence those conditions hold. This
slice implements no launcher, tunnel or Docker configuration and tests no actual
Docker deployment. The synthetic Docker-mode test substitutes the socket before
binding; it opens no real wildcard listener.

The actual flow owns state, PKCE, nonce, replay consumption, account binding,
token exchange, OIDC verification and complete Calendar choices. This adapter
adds a strict HTTP envelope and single-connection lifecycle. It neither recreates
OAuth validation nor grants authority based on the type of an object. Same-profile
and same-flow provenance remains the trusted caller's responsibility; metadata
matching is additional defense. No private flow attributes or seals are used.

## Bounded envelope and lifecycle

The receiver accepts at most one TCP connection. An invalid request aborts the
whole receiver; there is no second request or automatic provider retry. Concurrent
`receive()` calls admit only one operation before accept or provider work. The
connection and listener close after success or failure. A discarded receiver
must still be closed by its caller, preferably with the context manager.

It accepts only `GET <exact-path>?<query> HTTP/1.1` with an exact configured
`Host: 127.0.0.1:<port>`. Query bytes are passed directly to public
`flow.finish_callback` once; the flow owns query decoding and its eight-field
OAuth contract. The adapter caps query bytes at 8,192; the full HTTP header
envelope at 12,288 bytes; and header fields at 32. Reads use chunks of at most
1,024 bytes with a one-byte header overflow probe. Header names follow ASCII
token syntax, values contain no controls, and duplicate headers, folded or bare
newline headers, `Transfer-Encoding`, `Expect`, `Upgrade`, and nonzero or malformed
`Content-Length` are rejected. Body absence or exact `Content-Length: 0` works.
Bounded unrelated browser headers are ignored and never logged.

Already-buffered trailing bytes and immediately queued body/pipeline bytes are
rejected. Future bytes not yet received cannot be detected: the connection is
always closed after one request, and a second request is never parsed or served.
No request queue, background service or general HTTP framework is exposed.

The monotonic wait budget starts at bind, defaults to 300 seconds and cannot
exceed 300. The request-read budget starts after accept, is bounded by that same
deadline, and defaults to at most five seconds. Narrower positive finite numeric
budgets are allowed; booleans, NaN and infinity are denied. Blocking accept and
read timeouts are recomputed from remaining time. The actual flow's existing
provider-operation budget remains separate; the wait deadline is not a hard
overall OAuth or network timing SLA. The fixed completion response has a
one-second send timeout. There are no transport retries.

Both success and error pages contain only a fixed generic message directing the
operator to the local terminal. They set `Cache-Control: no-store`,
`Pragma: no-cache`, `Referrer-Policy: no-referrer`, a restrictive CSP,
`X-Content-Type-Options: nosniff`, and `Connection: close`. No account, code,
state, URL, exception or credential is echoed. No request/access/error traceback
logger exists. Public exceptions use fixed `calendar.callback_*` codes without
cause or context. A response-send failure does not repeat the exchange or
discard an already returned private flow result. Storage, expiry checks and
publication by the trusted caller remain separate requirements.

## Evidence and limits

Focused tests use the approved isolated operator Python environment and the real
public flow, official SDK and RSA/X509 verification against synthetic signed
tokens. Only the lowest Google HTTPS connection is fake. Actual local TCP HTTP
requests use a fixture-only loopback port; DNS and ordinary outbound connection
helpers are blocked, and direct connect is restricted to that exact fixture
address. Tests cover successful private results, wrong state, provider failure,
malformed envelopes, overflow, occupied ports, deadlines, concurrency, closure,
redaction and fixed Docker bind policy without a real wildcard bind. Existing
reviewed flow and HTTP source bytes remain unchanged.

Run only the explicit modules:

```text
.mcp-auth/google-oauth-operator-test-env/Scripts/python.exe -B -W error -m unittest tests.integrations.calendar.test_google_setup_callback tests.integrations.calendar.test_google_setup_flow -q
```

The public source revision is
[`bd46430b783aa3fc8cba6b7c74850733045a19c0`](https://github.com/Mike-Becatti/BCGMCP/commit/bd46430b783aa3fc8cba6b7c74850733045a19c0),
plus the separately reviewed OAuth contracts, HTTP and R2 flow overlays recorded
by exact raw hashes in the private evidence manifest. This is not a deployed
revision. No native operator loader, protected token persistence, publication,
browser consent, real Google account, real provider TLS, actual Python 3.10, or
Docker mapping acceptance is claimed. Keep this component OFF until its trusted
composition and deployment have been independently reviewed and approved.

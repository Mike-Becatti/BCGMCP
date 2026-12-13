# Per-entity registry reader: dormant offline checkpoint

`FixedEntityRegistryReader` returns one immutable `EntityRegistryObservation` for
one approved manifest binding. It is unregistered, default off, and not connected
to the existing Provider, source authority, runtime configuration or controls.
The existing zero-argument inventory resolver has not been replaced. The reader
does not return a DiscoverySnapshot, ServiceFacts or control eligibility.

Only the configured private-IP HTTPS source becomes the same-source WSS
`/api/websocket`. After exact default-off/runtime/scope checks, a trusted Core
factory must provide a synchronous exact-None `before_read(binding, stage=...)`
hook enforcing both canonical SOURCE and ENTITY authorization. Stages are `open`
before acquisition, `auth` after the possibly slow first handshake immediately
before the token frame, and `command` after auth_ok immediately before the one
registry command. Raised authorization/audit errors propagate unchanged, including
when cleanup fails. Awaitables/non-None returns never authorize. The hook is not
wire authority or a new policy engine; actual canonical facade integration is
pending. Consume/publish only after current source/entity/binding authorization.

The credential supplier must capture a fixed already-resolved actual SecretValue;
it must not perform a live SecretStore/network lookup. Slow resolution belongs
before the canonical final acquisition/lease gate in the future coordinator.
There is no token lookup in this package or checkpoint. Python 3.10 refuses the
enabled feature before dependency import, credential or network access. Optional
`websockets==17.4` is loaded lazily; no older fallback (older versions have the
reviewed fragment-exhaustion advisory). Shared packaging is Core-owned.

Protocol is auth_required -> auth -> auth_ok -> id1
`config/entity_registry/get` with one exact approved scalar entity_id -> matching
result -> planned clean close. Only reviewed HA version 2026.12.2 is accepted;
this is a source/schema fixture boundary, not installed compatibility evidence.
No list/batch/inventory/services/device/area/subscription/coalescing/fallback or
service-effect command exists. A private disabled non-propagating logger prevents
frame DEBUG logging. No caller URL/header/socket/selector API is exposed.

The library receives one internal preconnected socket, verified TLS, proxy=None,
compression and keepalive pings off, legacy=False and a single context-managed
connect, never reconnect iteration. Tagged17.4 rejects redirects with a preexisting
socket. Sync internals may use a socketpair; the invariant is one outbound attempt,
not zero internal sockets. Reads use remaining acquisition budget, text-only JSON
at most 64 KiB, no duplicate keys or nonfinite numbers. Socket/open/receive/cleanup
bounds do not establish a hard overall send/thread-retirement wall-clock SLA.

The envelope is closed and typed: integer-not-bool id1, success literally True,
one result object. Registry id/entity/platform/unique/device fields must exactly
match the approved identity. device_id=null is valid only when explicitly approved
null; missing device/status fields deny. disabled_by/hidden_by must explicitly be
null. modified_at is a finite int/float excluding bool, and is never a security
clock or CAS. All names/options/capabilities/raw extras and provider errors are
discarded. Group-domain/platform and identity drift deny; no universal physical
non-group/fan-out proof is claimed for other integrations.

Local UTC and monotonic timestamps are captured when the complete reply arrives,
before decode, and retained only after full validation. The immutable observation
survives its intentional successful clean close for a finite nonnegative age <=2s.
A drop before validated reply fails; cleanup failure denies a result without
masking an existing gate failure. Projection, hashing and freshness checks never
reset age. Current policy/source/session/credential/binding changes must be checked
by the canonical consumer, not inferred from this observation. Registry read and
later control are not atomic; no remote compare-and-swap exists here.

Owned synthetic tests use fake frames/session factories, forbid real sockets and
key lookups, and include installed17.4 redirect decisions with a fake preconnected
socket and fake upgrade response. No live TLS/HA endpoint, version, credential,
registry or device behavior is verified. No production principals/keys, grants,
source descriptors, account configuration or database rows are created.

```powershell
& '.mcp-auth/ha-registry-test-env/Scripts/python.exe' -B -W error -m unittest tests.integrations.home_assistant.test_registry_read -v
```

Exact HA source evidence: stable2026.12.2 commit
`9bb855bb1b7c3ac0427c71e3f6a77af9b6a27dcd`, entity_registry.py lines122-148;
inspected dev9685c491aaee751ea3416e81d2041314dbfd3c60 has the same handler.
It has no per-entity/admin gate; BCG authorization is indispensable.
Library17.4 tagged commit625a59ed613ac60e60d577dd64b8641d59ecb2b1 source and
independent design receipt are the protocol basis. The /en/17.4 docs label17.3.

- [HA exact registry handler](https://github.com/home-assistant/core/blob/9bb855bb1b7c3ac0427c71e3f6a77af9b6a27dcd/homeassistant/components/config/entity_registry.py#L122-L148)
- [HA WebSocket authentication](https://contributors.home-assistant.io/core/internals/websocket-api/)
- [Tagged library implementation](https://github.com/python-websockets/websockets/blob/625a59ed613ac60e60d577dd64b8641d59ecb2b1/src/websockets/sync/client.py)

Source base for this implementation: BCG local HEAD
`6ecf3822c89a3a29881853f554590dbca80d8d2d`. No deployed revision is verified.

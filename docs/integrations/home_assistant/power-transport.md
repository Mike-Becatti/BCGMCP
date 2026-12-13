# Internal power transport: offline checkpoint

`HttpsPowerTransport` implements the existing `OneEffectTransport.set_power`
contract. It is not registered, instantiated by runtime settings, exposed as an
RPC/tool, or connected to a credential store. Controls default to off. This source
checkpoint adds no live configuration, permissions, users, accounts or ports.

Construction requires existing `Settings`, one trusted immutable `EntityBinding`,
and an injected token supplier. Calling it requires both settings enabled and
controls enabled to be exactly `True`. The binding must be approved and grant the
exact connector maximum-scope operation. These checks do not provide user
authorization, confirmation, audit or durable replay protection.

The only generated routes are fixed light/switch `turn_on` and `turn_off` POSTs.
The only body is `{"entity_id":"<one exact bound entity>"}`. Scalar inputs must
match that trusted binding. Caller URL/service/body dictionaries, comma/list/all/
wildcard/area/device targets, literal group-domain targets and other domains are
rejected. A scalar entity ID and its recorded platform do not prove that its
current target is a non-group entity. The existing Provider's fresh registry and
identity checks and group exclusion remain mandatory before a future effect;
this transport's recorded-platform check cannot replace them. The approved
entity's physical load and automation side effects still need operator review.

Existing fixed private-IP-literal HTTPS policy is retained. Certificate and
hostname verification are enabled. There is no DNS, proxy, redirect, insecure TLS,
generic request method or retry fallback. Socket timeout comes from bounded
`Settings`; response reads are capped at the configured maximum or 64 KiB,
whichever is smaller. This is a socket timeout and byte bound, not a separate
overall wall-clock deadline. No actual endpoint has been configured or probed.

The REST response must be a list containing zero or one state record matching the
bound entity. Attributes are discarded and no provider response is returned.
Unexpected fan-out, non-200 status, malformed/oversized data, certificate error or
network interruption raises only `ha.power_outcome_unknown` without retry. This
cannot reverse any effect that already occurred; it requires canonical ambiguous
outcome handling. A normal return means accepted response only. The existing
Provider performs its single current-state readback; even a match proves only
the software postcondition, not physical actuation or causality.

Before any future activation, Core/Identity must bridge the canonical confirmed
and claimed lease, fresh exact entity/registry/state binding, VIEW and CONTROL
authorization, durable executing/audit records, synchronous exact-None final gate,
rate limits and emergency disable. This transport and an injectable gate are not
standalone authority. The token supplier is internal trusted code, never a caller
argument. Before the canonical final lease gate, the future coordinator must
finish slow secret resolution and current-binding acquisition/revalidation. It
must pass a supplier capturing only a fixed, already-resolved actual `SecretValue`
for the one transport call. Do not run a live SecretStore/network resolver from
the supplier after that gate. No extra gate/ACL or competing coordinator was added
to the transport. Supplier errors occur outside its network catch; this does not
make the supplier authority or establish safe coordinator ordering. The outer
coordinator remains responsible for knowing whether a request was dispatched.
Do not infer no effect from arbitrary errors.
Only an actual `SecretValue` containing an ASCII bearer value of at most 8192
bytes is accepted. At least one allowed non-padding base character must precede
optional trailing equals; padding-only, malformed, padded-in-the-middle and
header-control values are rejected before constructing an opener. Redacted transport errors retain neither
the upstream exception cause nor context chain.

Current VIEW authorization for readback/publication remains a separate pending
coordinator gate. The confirmed/claimed/executing/outcome/audit/rate-limit and
emergency-disable bridge is still mandatory before activation; nothing here
authorizes direct UI/RPC calls to the transport.

## Synthetic verification

```powershell
& 'C:\Program Files\Microsoft SDKs\Azure\CLI2\python.exe' -B -W error -m unittest tests.integrations.home_assistant.test_adapter tests.integrations.home_assistant.test_power_transport -v
```

New tests patch the opener and forbid socket creation. Every key callback supplies
only synthetic bytes. They test four exact wire shapes, strict enablement, target
and scope rejection before credential access, default certificate checks, no
proxy/redirect/retry, bounded response/socket settings, redacted uncertain errors
and secret-validation failures. The original 22 tests remain the Provider/final
gate proof. No live POST, token lookup or physical control has been exercised;
compatibility with an installed HA release is unverified.

Source baseline: local `main` at
`e9d701bdee483faa0225d9e87fc9d5c3fe24fbcd`; the accepted HA foundation was
committed by Core at `c60911bcf774eb3290130638a57a916674f07a11`.
Deployment is not independently verified by this workstream.

Official [REST action documentation](https://contributors.home-assistant.io/core/internals/rest-api/)
refreshed December 12, 2026 (page reports October 16, 2026 update) describes action
POSTs and their changed-state list response. This public contract is not evidence
of compatibility with the eventual installed version.

Bearer syntax follows [RFC 6750 section 2.1](https://www.rfc-editor.org/rfc/rfc6750.html#section-2.1),
checked December 13, 2026. The grammar requires a nonempty base-character sequence
before optional trailing padding; syntactic validity is not token authorization.

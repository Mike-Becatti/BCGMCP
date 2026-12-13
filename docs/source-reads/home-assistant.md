# Dormant canonical exact-device reads

`HomeAssistantReadBroker.read_device(verified_context, source_id, binding_id,
encode_response=None)` returns private bounded response bytes. This module is
unregistered and default OFF. It adds no RPC, UI, navigation, policy, source
configuration or controls. Trusted production composition must supply the actual
canonical-factory-produced dependencies; class checks do not prove provenance.

The two server-selected descriptor names are `home_ha_instance_view` and
`home_ha_entity_read_state`. Both are nonprepared VIEW contracts for audience
`home_assistant`: `instance.read` on `home_assistant.instance` and
`entity.read_state` on `home_assistant.entity`. A future runtime must register real
handlers before loading an explicitly approved matching policy. The source
resource retains its protected ownership/sharing. The actual entity resource has
HOUSEHOLD sharing and no owner; source owner, actor and credential custodian are
independent. An approved manifest is maximum scope, not a grant.

Before protected configuration selection, both descriptors receive durable EMPTY
authorization. Current source and exact entity authorization precede credential
resolution and provider use. Each registry/adapter stage repeats fresh full Spec
resolution and actual canonical source/entity audits. The source receipt is
checked against the public registered descriptor by object identity before key
resolution. SourceReadAuthority independently pins its before/after secret gates.
No private policy/store access, portable permit, fake allow or inventory fallback
is used. Exceptions from gates preserve identity; domain failures abort the whole
read, rather than producing successful Unknown output.

## Supported protected profile

- Endpoint policy `ha-private-exact-read-v1`, version 1.
- Transport `ha-private-exact-state-v1`; exactly one HTTPS private-IP-literal
  base, no path/query/fragment/credentials, methods `GET`, `WEBSOCKET_READ`.
- Parser `ha-entity-state-v1`, query `ha-exact-entity-v1`.
- Approved nongroup binding with `entity.read_state` capability and exact
  source/household relation, fully fingerprinted together with protected labels.

The fixed factory builds the actual REST and registry clients with the same
Settings, source/binding and already-resolved SecretValue supplier. There is no
caller client/session factory. WSS is the same approved authority at
`/api/websocket`; the single REST route is `/api/states/<approved-entity-id>`.
No ambient proxy, redirect, retry, DNS-name endpoint, alternate endpoint or
certificate-validation bypass is provided. TLS trust/IP SAN and private routing
remain deployment prerequisites, not evidence established by these constructors.

Optional readiness requires Python >=3.11 and exact `websockets==17.4` before
credential acquisition. The current registry protocol pins HA `2026.12.2`; that
is a compatibility requirement, not a claim about an installed system. Default
Root/family behavior and dependencies remain unchanged.

## Work, byte and time bounds

One read reserves three acquisition units (two one-shot registry sessions and
one REST GET), seven response-page/record units (six registry JSON messages and
one exact state JSON object). Lower fingerprinted `max_gets < 3`, `max_pages < 7`
or `max_items < 7` profiles are unsupported before credentials/network.
`max_items` counts these top-level response records, not JSON member names or
WebSocket control frames. No entity collections or pagination are accepted.

Existing registry ports bound each received JSON message to 65,536 UTF-8 bytes.
The profile conservatively reserves six such messages, requiring
`max_page_bytes >= 65,536` and `max_total_bytes >= 393,345`. REST response cap B
is the minimum of the fingerprinted page cap minus one, aggregate cap minus
393,216 minus one, and the public Settings maximum of 4 MiB. B is at least 128.
The extra byte reserves the actual REST B+1 overflow read even for failed pages;
at the minimum total, B=128 and the read/probe cap is 129. A failed state read
skips the final registry session: six maximum registry messages plus B+1 is a
conservative reservation, not an observed failed aggregate overflow. The page
regression demonstrates the failed REST page boundary directly.
This accounts for application JSON response bytes, not TLS/WSS/HTTP
framing or unread unsolicited socket traffic. Lower unsupported ports are
rejected, never silently widened. Inner serialized output is capped by the
fingerprinted output limit and existing 1 MiB schema cap. Optional formatting
must synchronously return exact bytes with one terminal LF, no CR, <=8 MiB.
The formatter is a trusted pure nonpublishing serializer, not an authority.

Static Settings timeout is min(fingerprinted request limit, 2 seconds). Root
enforces aggregate admission/final deadline anchored before initial auth/config
and rejects monotonic or wall-clock rollback at its gates. Existing transports
cannot receive a newly calculated remaining timeout for every operation; this
is not a hard end-to-end SLA or dynamic cancellation guarantee. A slow operation
can finish late and still produce no published output.

Both original registry observations and the state BEGIN/completion timestamps
are retained by the candidate. DTO `as_of` is the original REST completion.
Encoding occurs before the final current full Spec/source/entity audits. After
the LAST audit, fresh clocks and `candidate.require_fresh` check <=2-second age
of state BEGIN and BOTH original registry observations. Completion or audit time
never resets BEGIN age. Slow final audits and clock rollback reject the result.
No provider I/O or encoding occurs afterward. This is an observed software state,
not physical-state proof or remote CAS; external changes after the last gate
remain a residual race. A future stdout/HTTP integration must preserve the
reviewed publication boundary.

## Projection and failures

Only existing DeviceRead fields are emitted: opaque binding/read-context IDs,
protected device label, server `as_of`, reported state and provider
`last_updated`. No attributes, units, provider friendly name, registry facts,
endpoint or control capability is exposed. Provider sentinel values exactly
`unknown`/`unavailable` map to those states with null optional fields. They are
provider facts, never transport-error fallback. Other states require a valid
provider timestamp <= original REST completion; future timestamps reject rather
than being clipped. `allowed_operations=['entity.read_state']` is emitted only
after actual authorization, never inferred from manifest or source VIEW alone.

Domain availability/protocol/config/freshness failures all fail the whole read.
There is no exception-message classification or successful error-to-Unknown
conversion. Current SourceReadAuthority redacts secret-port failure; canonical
context/policy/audit/registry failures otherwise propagate, including those with
provider-shaped exception types. A future wire handler must apply its separately
reviewed neutral error contract without leaking raw reasons.

There is no selector enumeration here. Future device navigation needs a current
server-authorized `(source UUID, binding UUID)` pair and both grants before IDs,
labels or counts. The existing generic NavigationEntry does not establish that
relationship. Source VIEW alone must not disclose device inventory.

## Validation limits

The explicit synthetic test module uses the actual canonical factory, temporary
SQLite, actual SourceReadAuthority/registry parsing, actual fixed REST/WSS clients
and fake lowest wire surfaces. Socket/DNS access is blocked. A synthetic public
file-reader boundary substitutes for Linux metadata access on Windows; it is not
native filesystem/mount/producer provenance proof. No genuine provider, account,
key, session, configuration or device is used. Production runtime, private route,
certificate trust, installed HA version and real grants remain unverified.
Power writes, interlocks/rate controls and the canonical effect bridge remain
separate and OFF.

## Dormant device selection metadata (Phase A)

`broker.view_devices(verified_context, source_id=None, encode_response=None)`
returns a complete authorized device selection. It performs no credential
resolution/reveal, optional WebSocket dependency acquisition, HA state/registry
network request or discovery. Both real source/entity EMPTY durable gates precede
the fresh protected-file enumeration. The current file is bounded to 64 sources
and 256 configured bindings per source. These are internal maximum scopes, not
grants or public counts.

Actual source VIEW batches precede exact actual entity VIEW batches, each <=256
resources. Approved nongroup read-capable candidates are considered; only typed
per-resource policy denials filter them. Structural/config/context/policy/audit
errors abort. Only after these dual decisions does the optional source selector
filter the authorized set. Source VIEW alone discloses no device IDs or labels.
Unknown, inactive and denied selectors return the same empty complete shape.
Actor, source ownership and credential custody do not supply entity authority.

New exact `DeviceSourceChoice` fields are source UUID, id=approved binding UUID,
protected label and exactly `allowed_operations=('entity.read_state',)`.
`DeviceSourceView` contains a fresh comparison-only read_context UUID, UTC as_of
and a sorted immutable tuple of unique source/binding pairs. Its wire shape is
`{schema_version:1,read_context,as_of,devices:[...],page:{state:'complete'}}`.
The same binding UUID in different source collections remains two explicit pairs.
No source label, owner/custodian, provider ID, endpoint, fingerprint, state,
connection status, attributes, hidden count, cursor, partial page or control is
emitted. read_context is never accepted as input or authority.

At most 256 VISIBLE choices can be returned. Whole overflow fails; there is no
truncation. Per-source max_items counts only its returned authorized selected
choices. The full metadata body uses the minimum max_output_bytes among returned
visible sources, plus the hard 1 MiB cap. Empty views use only the hard cap.
Deadline admission begins before the first global gate with a hard 10-second
budget, narrowed to the minimum aggregate_seconds among visible selected sources.
Denied or unselected source limits do not influence these caps. Provider-specific
request/page/byte units do not apply to this zero-provider metadata operation.
Current protected endpoint/profile syntax is validated only for visible sources;
support validation does not create a grant or claim connectivity.

The whole view and optional full <=8 MiB single-LF frame are encoded before final
fresh enumeration, both EMPTY globals and source/entity audits. Final authorized
selected pair membership and full visible Spec fingerprints must equal those
used for encoding; any new-visible entry, removal, denial or interpretation drift
rejects the prepared body for refresh. Unrelated invisible configuration/caps do
not enter the visible signature. Fresh deadline/session/rollback checks follow
the LAST audit. No re-encoding or further I/O follows that gate.

`ha_read_rpc_schema.py` is a separate stdlib-only data contract, NOT registration.
Its immutable `HA_SOURCE_READ_METHODS` has exactly
`home/sources/home_assistant/view` (optional absent-only source_id) and
`home/sources/home_assistant/read_state` (required source_id plus binding_id).
Both require canonical nonzero UUID strings and closed exact keys/types. Root
must verify opaque context and remove reserved _meta before parsing. Context,
read_context, owner/ref/URL/provider entity/projection/control inputs are rejected.
The public generic structured RPC encoders and safe errors are reused without
private helpers. The Google method table remains exactly four; no Root binding,
handler, descriptor, policy, flag, RPC/UI/navigation or live registration is added
by this Phase A checkpoint. Existing DeviceRead and Google DTO contracts remain
unchanged.

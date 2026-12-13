# Exact-entity state candidate: dormant offline checkpoint

`ExactEntityStateReader.read_candidate()` produces an immutable private
`EntityStateCandidate`. It is unregistered/default off and is not a wire result,
SourceSpec, principal/grant, canonical publication decision or control eligibility.
No existing Provider/client/registry interface is changed. No label is invented
from HA: approved display labels belong to a future protected Core ReadSpec.

The future trusted Core factory supplies one approved immutable binding, fixed
source connection UUID, the existing exact-binding registry reader and REST
ReadClient configured for that same fixed approved source, plus a synchronous
exact-None source/entity hook. ReadClient does not publicly expose endpoint
provenance; alignment of its trusted transport with the registry connection is a
Core factory obligation. No endpoint/command/selector can be supplied to this
adapter at read time. A zero-argument whole-instance registry resolver is rejected.
Both readers must receive the same actual canonical source/entity authorization
closure from that factory. Callback typing and exact-None checks do not establish
its provenance or canonical authority.

Sequence is fresh per-entity registry-before, one exact state GET, fresh per-entity
registry-after. Adapter stages `registry_before`, `state` and `registry_after`
invoke the trusted source/entity hook outside availability catches. Each registry
read additionally retains its frozen `open`/`auth`/`command` hooks. Authorization
and audit errors propagate unchanged; registry cleanup semantics are unchanged.
REST must receive only a fixed already-resolved actual SecretValue supplier, not
an authorization/audit callback or live SecretStore lookup hidden in a network
catch. The future canonical factory owns credentials, current policy/context,
source/target acquisition and final consumption/publication gates.

Approved binding/source/full identity and enabled/visible registry facts must
match. A different registry commitment, including modified_at, discards the read.
This conservative comparison may reject unrelated metadata changes. No retry,
name reconciliation, inventory, device/area/services scan, fabricated ServiceFacts
or fallback occurs. Group identity fails; other integrations still need reviewed
semantics before any future controls. Two registry reads reduce but cannot rule
out external ABA/change-and-revert races; they provide no remote CAS guarantee.

Reported state is untrusted text of at most 255 characters, with control text
rejected. Unknown/unavailable reports remain reports, not physical assertions.
Provider last_updated is an aware timestamp for display/evidence only, never a
freshness/security clock. No attributes, friendly name, units, options or raw
provider errors are returned. Private registry evidence remains internal.

The existing REST client has no receipt clock. Candidate observation time is
therefore the conservative BEGINNING of its local UTC/monotonic read interval,
captured before the GET, with a separate completion time. It is never reset after
slow I/O, decoding, registry-after, projection or freshness checks. Every retained
registry/state observation must have finite nonnegative age <=2s at consumption.
Clock rollback, stale registry facts, changed binding/source or slow acquisition
discard the candidate. The frozen registry observation may survive intentional
clean close under its existing two-second rule. No hard overall socket/thread
wall-clock deadline, live TLS behavior, physical state or installed compatibility
is demonstrated by fakes.

Python<3.11 is refused before reader callbacks or network access. Tests use Core's
isolated Python3.12/websockets17.4 environment, fixed documentation-only endpoint,
synthetic values, fake sessions/HTTP openers and blocked real sockets.

```powershell
& '.mcp-auth/ha-registry-test-env/Scripts/python.exe' -B -W error -m unittest tests.integrations.home_assistant.test_entity_read -v
```

Frozen registry4 and all foundation/client/models remain unchanged. This source
checkpoint is based on local main `6ecf3822c89a3a29881853f554590dbca80d8d2d`.
Deployment, real HA account/endpoint/version/credentials and current canonical
source authorization integration are not verified or activated.

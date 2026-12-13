# Home Assistant adapter checkpoint

This package is unregistered and defaults to disabled. It loads no environment,
credentials, accounts, policy, database, network ports, or tools at import. It has
no production control transport. Synthetic tests do not prove compatibility with
the installed Home Assistant release or physical devices.

## Contracts

`Provider` receives the existing canonical `RequestContext` and an injected
`Authorization` callback returning `AuthorizedToolCall` for an exact action,
operation, and `ResourceRef`. Core/Identity must supply that callback and own all
policy, session, audit and credential selection. The connector validates returned
bindings and its own maximum scope. The manifest contains no users or grants.

`BindingManifest` contains explicit pending/approved/quarantined entity bindings.
No discovery path approves them. Reads require an approved stable BCG UUID, exact
operation, matching household, canonical authorization, and a fresh matching
registry identity. Registry renames, replacements, missing identity and instance
changes fail closed for operator reconciliation. Device and area membership never
inherit grants. Unknown entities have no public projection.

`RegistryFacts` is an injected read-only snapshot provider for typed entity,
device, area and service facts. There is no WebSocket dependency yet. Registry
acquisition and its version/capability handling need a later reviewed adapter.
`discover` requires canonical `administer / inventory.discover` for the exact HA
instance before reading registry, state or service inventory. Its result is an
administrative in-process interface and is not a family tool.

`ReadClient` supports exact entity state reads, administrative state inventory,
and action catalog reads. Current-state projections omit attributes, names,
locations and upstream user/context IDs. `HttpsReadTransport` allows only these
fixed GET routes, bounded responses/timeouts, no redirects, no ambient proxy and
no automatic retries. Tokens are supplied by a trusted callback after provider
authorization; exceptions contain stable codes only.

The first transport accepts a fixed HTTPS private IP literal with a matching
certificate. DNS names, URL prefixes and TLS exceptions require a future reviewed
network policy. No actual host is configured. The documentation-only IP in tests
is used exclusively with fake HTTP openers.

`plan_power` produces the existing `CanonicalPreparedMutation` with one exact
entity, desired on/off state, registry/state commitment and canonical confirmation
summary. Only approved light/switch turn_on/turn_off operations are accepted.
Planning requires canonical `view / entity.read_state` before registry or state
acquisition, as well as exact canonical `control` authorization. A control grant
does not imply permission to read the state or see the confirmation's prior value.
No toggle, area/group target, scene, generic service-call tool, high-risk domain,
Supervisor, SSH or add-on path exists. An operator must assess each approved
switch's physical load before any future activation.

`execute_power` defaults controls off and receives an injected one-effect transport
and required final-gate callback. Core must close that callback over a confirmed,
claimed canonical lease, durably mark executing, and invoke
`PreparedMutationService.validate_before_effect` with the fresh identical plan
immediately before the effect. Core owns replay prevention, persistent mutation
states, rate limits, revocation, audit and emergency disable. A callable or boolean
supplied over RPC must never become this callback. No activation is safe until
that shared integration is independently reviewed.

After one effect, a matching HA state yields canonical `ConnectorEffect.SUCCEEDED`;
this verifies only the software postcondition, not physical actuation or causality.
Dispatch/readback exceptions or mismatches yield `UNKNOWN`, with no retry. A
pre-dispatch exception propagates for Core to classify as no effect. The package
does not persist proposals or dispatch results and must not be called directly
from a UI or generic dispatcher.

## Validation

Run only the owned synthetic module:

```powershell
& 'C:\Program Files\Microsoft SDKs\Azure\CLI2\python.exe' -B -m unittest tests.integrations.home_assistant.test_adapter -v
```

These tests use no live network, token lookup, accounts or database. They exercise
default-off behavior, scope/household/auth denials before I/O, identity drift,
private output projection, exact route/header/size constraints, plan drift, final
gate denial, and one-effect ambiguous outcomes. Durable lease/replay tests remain
owned by canonical security and must be composed with this provider before activation.

## Source and integration requests

Initial local base: `f5a8b3d2f2bb28d7f174bf305569429cf046680d` on `main`.
Remote default `main` verified during this task at
`a77a75c7bc0d181768c8be8766b549e468c89402`. Shared dirty work was present.
Deployment has not been independently verified by this workstream.

Chief/Core/Identity handshake needed: descriptor registration and canonical auth
callback, registry acquisition, secure secret callback/rotation, admin inventory
interface, durable proposal/final-gate wiring, rate limits/audit and kill switch.
No dependency or shared-file changes are requested for this initial slice.

The provider and control operation flags must be exactly boolean `True` at each
operation boundary. The final gate must be callable, synchronous and return exactly
`None`; non-None results and awaitables are rejected before any effect. Returned
coroutines are closed without running them. Authorization and audit exceptions
propagate unchanged before dispatch, rather than being recorded as an ambiguous
provider effect. These guards protect the disabled future integration contract;
they do not establish that a canonical coordinator has been wired or activated.

Official references refreshed December 12, 2026:

- [REST states and action API](https://contributors.home-assistant.io/core/internals/rest-api/):
  states are reads; action calls control devices; changing a state record is not a
  device command. This adapter never writes state records.
- [Permission behavior](https://contributors.home-assistant.io/core/internals/permissions/):
  HA owner bypasses entity permissions; upstream credentials cannot replace
  canonical per-person operation authorization.
- [Authentication API](https://contributors.home-assistant.io/core/internals/auth-api/):
  HTTP bearer tokens and long-lived token behavior. Authentication/permission
  pages report last updated October 12, 2026; documentation is not evidence of
  the eventual installed Home Assistant release.

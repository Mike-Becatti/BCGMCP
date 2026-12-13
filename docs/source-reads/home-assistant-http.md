# Dormant Home Assistant read HTTP API

`HOME_MCP_HA_READS=off|read-only` is independent of Google reads and defaults to
`off`. Blank or unknown values fail configuration validation. Enabling either
provider requires canonical family chat mode, the actual canonical PWA gateway,
and fixed absolute `HOME_MCP_SOURCE_READ_SPEC_FILE` and
`HOME_MCP_MOUNTED_SECRET_ROOT` paths. Login-only mode cannot enable source reads.
Only enabled provider flags and the shared paths reach the family child; with
both providers off none of these source settings propagate. Disabled HA requests
perform existing session authentication but no additional source child, file,
credential or provider work. No runtime provisioning or source grant is implied.

Two authenticated, read-only, cookie-bound GETs use the existing source-prefix
ingress budget of 40 seconds:

- `/api/source-reads/home-assistant/view` accepts only an optional canonical,
  nonzero UUID `source_id` query parameter. It selects one structured
  `home/sources/home_assistant/view` RPC.
- `/api/source-reads/home-assistant/{source_id}/devices/{binding_id}` requires
  canonical nonzero UUID path components and no query parameters. It selects one
  `home/sources/home_assistant/read_state` RPC with the exact pair.

Duplicate and extra query parameters are rejected. Neither route accepts URLs,
provider entity IDs, context, read-context, projection or control parameters.
The transport reuses opaque canonical context metadata, serialization, total
deadline, quarantine and no-retry behavior. This whitelist is not Root runtime
registration: the HA Root handlers need their separate reviewed integration.

The closed metadata response is schema version 1 with required UUID
`read_context`, UTC `as_of`, `devices`, and `page: {state: complete}`. At most 256
unique sorted `(source_id, id)` choices carry only a protected display label and
`allowed_operations: [entity.read_state]`. A binding UUID can occur under two
different sources. Root supplies dual source/entity authorization; source VIEW
alone is not permission to enumerate entities. Choices represent authorized
configured entries, not live inventory or Connected status.

The unchanged state response contains `binding_id`, `read_context`, label, UTC
`as_of`, `state`, nullable `last_updated` and `reported_state`, and the same single
read operation. Reported values require a timestamp no later than `as_of`;
unknown/unavailable states require both nullable fields to be null. The binding
must equal the requested binding. There is no invented source echo: clients
retain the requested source/binding pair and session generation. Timestamps and
state are software reports, not physical freshness guarantees. Labels and state
are text, never HTML, units, attributes, inferred controls or model prompts.

The actual canonical gateway authenticates the same verified request before the
child and again after strict DTO validation and complete bounded UTF-8 encoding,
including child failures. Stable session/actor fields must match. Only prebuilt
bytes can be returned after that check, with `Cache-Control: no-store` and no
post-check serialization. The body cap is 1 MiB; Root may impose a smaller
protected source cap. No ToolResult text duplication is accepted. Rejected
replies and prepared bodies are dropped before fresh public errors.

Source denial is fixed 403 and never deletes a cookie or logs out the identity.
Current session loss is fixed 401, also without cookie deletion so a stale
response cannot delete a newer cookie. The frontend's current-generation guard
decides private-state clearing. Invalid arguments are 422, timeout 504, and
unavailable/unknown failures 503. No child/provider body or diagnostic is returned.
There is no polling, fanout, model use, write, service control or automatic retry.

`test_device_reads.py` retrieves `/openapi.json` from the actual isolated ASGI
factory and retains the public runtime artifact under ignored test evidence.
Clients remain handwritten; no client generator or generated-source claim is
made. Tests explicitly distinguish synthetic actor doubles from actual canonical
TEMP session authentication. Root transport is doubled until the separate Root
runtime review; these checks establish neither provider connectivity nor live
deployment, native protected mounts, phone behavior or real login acceptance.

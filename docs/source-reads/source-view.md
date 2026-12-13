# Current Google source metadata

This dormant internal path does not register an RPC, load a startup configuration,
grant permissions, acquire credentials, or contact a provider.

`ProtectedReadSpecRegistry.enumerate_specs_current(household_id, connector_audience,
*, now)` returns a source-UUID-sorted tuple of active sources with active accounts
for the exact typed household and audience. Each call reads the complete protected
document again and shares the existing generation/digest high-water check with
single-source resolution. The document admits at most 64 specs; it never clips an
oversized inventory or serves cached data after a failed read. Enumeration is not
an authorization decision. Source ownership and credential custody remain separate.

`GoogleReadBroker.view_sources(context, source_id=None, *, encode_response=None)`
accepts an internally verified family context. It first performs durable canonical
SOURCE authorization on an EMPTY batch before reading configuration. It then
authorizes the same complete, bounded set of current Google source resources before
applying the optional source UUID selector. Ordinary typed item denials filter rows;
context, policy, registry, and audit faults abort the entire response, including an
empty response. Unknown, inactive, and denied selectors all produce an empty list.
This is a uniform response contract, not a constant-time or inventory-size guarantee.

The closed response contains:

```text
{schema_version: 1, read_context: UUID, as_of: UTC timestamp,
 sources: [{id: UUID, label: string, calendar_timezone: IANA key,
            week_start: ISO integer 1..7, today: YYYY-MM-DD,
            supported_window_kinds: [day, week],
            supported_ceilings: [freebusy, summary, details]}]}
```

Labels and interpretation metadata come only from the authorized current spec.
`today` is the source's civil date at the advertised server `as_of` snapshot.
Missing timezone data never falls back to UTC. Supported ceilings describe the
implemented read shapes; they do not imply an event grant. A source-only viewer
can receive this metadata while every event read is denied. No allowed-operations,
connection status, hidden counts, provider IDs, endpoints, secret references,
fingerprints, owners, or custodians are projected. `read_context` is a correlation
identifier, not a reusable permission or snapshot token.

The encoded inner response is bounded by the minimum `max_output_bytes` of ONLY
the returned authorized sources, with a global 1 MiB ceiling. Empty results use
the global ceiling. The metadata deadline starts before the first canonical gate
and configuration read: at most 10 seconds, narrowed to the minimum configured
aggregate seconds of ONLY returned sources, anchored to that same start. Denied
and unselected source limits cannot narrow the result. These are admission and
publication checks, not cancellation of a blocking filesystem or database call.

The optional trusted synchronous NONPUBLISHING formatter runs before all final
checks and must return exact bytes containing one LF-terminated frame of at most
8 MiB including LF. It confers no authority. The default returns the inner JSON
bytes unchanged. After formatting, the broker re-enumerates current specs,
repeats actual source-resource authorization, compares the full visible binding
fingerprints and allowed set, and performs the last durable source batch. A fresh
server clock sampled AFTER that batch checks the civil date against the already
encoded choices using the previously resolved trusted zones, and checks context
expiry. A rollover rejects the whole view without re-encoding. Deadline checks
also precede return of the already encoded bytes. There is no provider IO or
re-encoding afterward.
Failures return no partial view. External changes after the final gate cannot be
made atomic with delivery; this is not a CAS or mount-provenance proof.

Tests use canonical temporary SQLite/factory composition and synthetic protected
file bytes. Existing native Linux evidence covers the unchanged FD permission and
inode reader, not production mount provenance, this new enumeration consumer, or
restart rollback resistance. Actual RPC ingress, startup composition, protected
configuration provenance, and stdout/HTTP publication remain separate integration
work. No real provider, user database, credential, or source configuration is used.

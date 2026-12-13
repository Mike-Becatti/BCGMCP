# Optional Google read RPC runtime

This optional family-only integration defaults OFF. It does not create a source
configuration, credential, policy grant, or deployment setting. Existing owner
behavior is preserved; owner requests do not expose these source RPCs.

Family startup accepts only `HOME_MCP_GOOGLE_READS=off` or `read-only`; missing
means `off`, while blank and other values fail startup. ON also requires fixed
`HOME_MCP_SOURCE_READ_SPEC_FILE` and `HOME_MCP_MOUNTED_SECRET_ROOT` paths. Their
existing strict Linux protected-path implementations apply when read. Constructors
do no protected source/credential reads. OFF adds no source configuration,
credential acquisition or provider IO; existing authentication and startup policy
IO is separate from that claim.

Only the actual canonical `create_mcp_security_runtime` callable is accepted for
this optional feature. Before calling it, bootstrap creates four real hidden
context-aware RPC bindings and includes their descriptors in the same registry
as the existing connector tools. Canonical factory policy loading must match the
entire registry. With the configured synthetic read-write task profile, OFF has
23 descriptors and ON has 27. These are descriptor counts, not policy-rule counts
or an owner catalog count. Enabling the feature requires a separately approved
matching policy; this code never rewrites an operator policy.

Each source descriptor is VIEW-only, non-prepared, and uses the canonical public
single-target rejection resolver. SQLite stores NULL for that descriptor's static
resource ID. Only the actual server handlers resolve current source/event facts
and authorize them through the canonical broker. The model-visible catalog never
includes source RPCs. Legacy `tools/call` cannot invoke a source binding.

The public RPC methods remain exactly:

* `home/sources/google/view`
* `home/sources/google/read_freebusy`
* `home/sources/google/read_summary`
* `home/sources/google/read_details`

The exact closed method-to-descriptor bijection uses internal server tool names
`home_google_source_view`, `home_google_read_freebusy`, `home_google_read_summary`,
and `home_google_read_details`, respectively. These satisfy the existing canonical
source-authority tool-name grammar. Both the public paths and internal tool names
are denied by legacy `tools/call`; they are not model-visible aliases.

Actual handlers use the committed closed wire parser. A source request without an
ID is dropped before handler work with no response; explicit null or malformed IDs
produce a fixed invalid-request response without inventing an ID. Valid IDs are
checked before source work. Ingress requires the actual opaque family context
envelope for audience `home-mcp-dispatcher`, using only the exact request-context
metadata key. Metadata is verified and removed before argument parsing. A UI dict
of identity claims cannot become an internal RequestContext. The method selects
the maximum projection; caller fields cannot elevate it.

The trusted startup callsite composes the actual protected registry, enabled
mounted credential store and Google broker with the identical canonical returned
coordinator/kernel/registry. Class checks or a caller-constructed dependency bundle
are not evidence of factory origin. Source metadata needs only SOURCE permission
and does not resolve a credential or call Google. Window reads retain independent
current source, actual event, per-page and final-publication canonical gates.

The reviewed pure encoder produces the complete structured JSON-RPC result once,
including its single terminal LF, BEFORE the broker's final current authorization
and audit checks. A private encoded-reply tag prevents another JSON wrapper or
text/content duplication. Actual stdio writes those bytes once to the binary
stdout buffer, with no re-encoding, extra newline or Windows CRLF translation.
The binary write/flush methods are resolved and the text sink is flushed BEFORE
source dispatch, context verification and the broker's final gates. The first
post-gate output operation is the cached binary write; no sink lookup, pre-write
flush or formatting intervenes. A raising preparation flush aborts without handler
work or attempting a fallback response. Missing binary sinks fail before handler
work. Post-write binary flushing remains separate; a short write terminates rather
than retrying or appending a second response. External revocation after the final
gate cannot be made atomic with that first write. Ordinary non-source tool/task dict
responses retain their existing text path.

Closed parser errors use -32602; unavailable methods use -32601. Runtime source
failures use fixed -32000 data containing only the safe `source_read_error` enum.
Typed source configuration/credential/provider availability errors are unavailable;
canonical permission failures are forbidden; timeouts are timeout. No raw provider,
envelope, filesystem path, secret reference or policy reason is emitted. Database
and audit errors never become an empty successful result. PWA's current-session
check after child IO and before HTTP publication remains a separate obligation.

Integration tests use an actual canonical JSON policy parser/factory, temporary
SQLite, synthetic HMAC envelopes and a real mounted-store decoder. The protected
source/credential byte-read boundaries are mocked because the host is Windows;
the fixed Google lowest wire is fake and sockets/DNS are blocked. This does not
establish native mounted provenance, active sources, real TLS/provider behavior,
production policy readiness, PWA HTTP acceptance or deployment activation.

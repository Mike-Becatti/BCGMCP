# Prepare local operator calendar settings

`security.calendar_settings.prepare_calendar_settings` prepares reviewed bytes
for an eventual local setup command. It does not authenticate an administrator,
apply settings, seed a database, publish a source, write a persistent candidate,
start services or grant access to a running server. Operator OS access and fixed
trusted configuration paths are prerequisites; family roles, source VIEW,
ownership, email addresses and chat instructions do not provide setup authority.

```python
prepare_calendar_settings(
    *, policy_file: Path, sources: tuple[SourceBinding, ...],
    rows: tuple[CalendarAccessRow, ...] = (),
    managed_manifest_file: Path | None = None,
) -> PreparedCalendarSettings
```

The caller supplies explicit member-principal UUID/source UUID/provider-calendar
ID choices using the existing compiler's `CalendarAccessRow`. Normal/private
levels are Hidden, Busy, Titles or Details. Missing rows and omitted private
preferences remain Hidden. The adapter calculates expected base, member, source,
descriptor and previous-manifest digests internally; people select preferences,
not hashes. No credentials, OAuth codes or secret references are user settings.
The supplied source catalog is trusted operator metadata, not provider proof.

The frozen, repr-redacted result contains:

- `policy_bytes` and `managed_manifest_bytes`;
- `base_policy_version`, `candidate_policy_version` (base+1);
- `base_file_sha256`, `candidate_digest`, `manifest_digest`;
- the compiler's immutable complete `review` tuple, including omitted Hidden rows.

These bytes contain protected member/source metadata. Keep them within the local
operator workflow. They are not model/frontend/chat payloads, signed grants or
an apply capability. Python memory and caller inputs are not zeroized.

## Existing parser and preservation

Input paths must be absolute regular single-link files with no resolved symlink
components. Each read is bounded to 4 MiB; inode and same-FD metadata checks plus
exact final readback detect ordinary change during preparation. This is not a
protected mount/ACL/UID validation, filesystem CAS or concurrent privileged-writer
guarantee. A future operator command must select and protect paths outside user
HTTP input. It must not treat these observation checks as OS authorization.

JSON rejects duplicate keys, floats/nonfinite numbers, invalid UTF-8, unknown
authority fields, noncanonical UUIDs, excessive depth/nodes/strings and invalid
exact types. The supported configuration envelope contains only household,
members, descriptors, rules, optional person labels and connector directories.
Unsupported fields such as include files or relative config references reject.
Supported values are identities and opaque provider IDs, not filesystem paths;
moving an exact snapshot into a transient directory cannot relocate a supported
reference. An opaque category such as `public/category` remains an opaque value.

The existing PUBLIC `load_factory_config(Path)` is the sole policy parser.
Private transient `0600` snapshots inside a `TemporaryDirectory` allow exact
base/candidate roundtrip validation without importing private parser helpers or
changing the input file. No setup key, actual member database, environment secret
or provider is opened. The original input and previous manifest are reread before
return; any drift fails the whole preparation.

Original member records, descriptor objects, labels, directories and unmanaged
rule JSON objects are retained semantically, including omitted/default fields and
array order. JSON whitespace/key order is canonicalized; raw byte preservation
is not promised. Only household policy version, validated old managed rules and
missing official Google4 declarations change. Unmanaged rule expiry is currently
unsupported by the existing public file loader: even an `expires_at: null` field
is rejected rather than silently discarded. Unknown member/descriptor/rule
authority fields likewise reject. The adapter does not upgrade the file schema.

## Descriptor and managed-rule contract

The configured graph retains each existing parsed descriptor object and adds
only the committed Google4 configuration declarations: `home_google_source_view`,
`home_google_read_freebusy`, `home_google_read_summary`, `home_google_read_details`;
IDs `home-mcp.` plus tool name, version1, VIEW, calendar audience, standard risk,
exact `calendar.source.read` / `calendar.read.free_busy` / `calendar.read.summary` /
`calendar.read.details` operations and source/event resource types. All four use
`target_scope: server_resources`, no configured target fields and no prepared
mutation. Existing conflicting Google contracts reject rather than being replaced.
These declarations were checked against committed Root source; they do not create
handlers, register tools or prove actual factory composition.

The current file format does not encode advisory runtime read-only/destructive
hints. The compiler manifest binds the roundtrippable CONFIGURED graph; no hint
annotations or new wire fields are invented. A future actual Root factory must
independently validate real bindings, full registry and startup profile. A draft
containing Google4 is not a claim that a currently OFF23 runtime is now ON27.

The closed schema1 managed manifest encodes existing compiler version/digests,
full catalog/identity pins and full managed-rule records with their hashes.
Decoding reconstructs existing canonical types and the compiler verifies rule
ownership, deterministic IDs, self-consistency, current base and source identity.
Only its validated prior managed slice is removed; unmanaged rules remain intact.
No second policy engine or role/name inference is introduced. The compiler
continues to enforce lower-level closure, private<=normal, private Hidden by
default and PRIVATE-source unequal-ceiling rejection. Prior identity pins cover
the immediately prior catalog, not permanent history after full removal; producers
must allocate fresh source UUIDs for new/re-added sources absent from the catalog.

## Apply remains a separate lifecycle

The eventual one local setup command must present the local review, stop/fence
family services and other seeders, hold the agreed operator publication lock,
reread/recompile exact current inputs, publish matching policy/manifest/registry
configuration and reinitialize through public canonical APIs. Failed apply keeps
services stopped for explicit operator rerun/readback. No new journal/service or
automatic rollback is required or implemented here. There is no hot reload,
distributed CAS or cross-file/SQLite transaction promise.

The existing public seed preserves membership/session history but deliberately
revokes active sessions and advances effective session versions when policy
changes. Reauthentication is expected. The canonical DB writer may be UID10001
with a `0600` database: do not assume a capability-free root publisher can write
it. Actual writer identity, stop/restart, audit and coherent file/registry lifecycle
belong to the later reviewed Core/PWA wrapper. This adapter performs none of them.

## Validation boundary

Focused tests use synthetic temporary JSON files, the real public parser, frozen
compiler and actual `PolicyEngine`; socket/DNS calls are blocked. They cover
preservation, Hidden defaults, private ceilings/lower closure/cross-member/source
denial, managed removal/versioning, catalog rotation/rebinding, forged manifests,
unsupported lossy fields, strict JSON, input/FD drift and redacted failures. They
do not establish production path protections, actual operator authority, real
provider/source metadata, native deployment, policy application or live sessions.

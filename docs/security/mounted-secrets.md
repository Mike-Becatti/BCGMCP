# Explicit mounted secret versions

`home_mcp_server.security.mounted_secrets` implements the existing internal
`SecretStore` contract without introducing an authentication or permission system:

```python
MountedVersionedSecretStore(root: str, *, enabled: bool = False)
store.resolve(reference: SecretReference) -> SecretValue
mounted_secret_filename(reference: SecretReference) -> str
```

There is no default root, environment discovery, registry/export, startup hook,
provider API, latest-version alias, account fallback, provisioning command or
permission change. Constructor and filename helper perform no filesystem I/O.
The backend is disabled by default; disabled resolves never read a file. Enabling
requires an exact boolean supplied by trusted server composition, not a request.
The new module does not change the existing registry, SourceReadAuthority,
contracts, policies, roles, migrations, runtime or connector registration.

## Exact reference and filename

Only an exact existing `SecretReference` with these values is accepted:

* `provider` is exactly `mounted-versioned` (the storage backend, not Google/HA).
* `opaque_id` is ASCII `[A-Za-z0-9][A-Za-z0-9_-]{0,127}`.
* `version` is an actual integer in `1..2^63-1`, excluding booleans.
* Exactly one of `owner_principal_id` and `service_account_id` is a nonzero exact
  UUID; the other is null. A credential custodian is not the requesting actor.

The public pure filename helper returns 64 lowercase hex characters plus `.json`.
It calls the existing canonical digest on this metadata-only object:

```text
{"schema_version":1,"purpose":"mounted-secret-reference-v1","reference":FULL_REF}
```

`FULL_REF` has all five reference fields above, including both explicit nullable
custodian fields. UUID strings are canonical lowercase hyphenated UUIDs. Provider,
opaque identity, exact version and custodian all affect selection. Filename
generation neither reads a value nor grants access. It uses the existing canonical
digest implementation and its domain prefix; operators should call the helper
rather than invent a separate digest or filename normalization.

The selected path is exactly `root + '/' + mounted_secret_filename(reference)`.
No filename or path component comes directly from a request. The fixed root must
be an exact, canonical absolute Linux path, excluding `/` itself, dot/parent
components, backslashes, whitespace and control characters. It must fit 4026 UTF-8
bytes and at most 127 components, leaving room for the final filename within the
protected utility's 4096-byte/128-component bounds.

## Closed file envelope

The entire protected file is a UTF-8 JSON object with exactly these fields:

| Field | Required value |
| --- | --- |
| `schema_version` | Actual integer `1`, not boolean/float |
| `active` | Exact boolean; only true can return a value |
| `reference` | Closed full five-field reference, exactly matching the request |
| `value_base64` | Nonempty canonical standard Base64 string |

The envelope is at most 128 KiB; the decoded value is `1..64 KiB`. The same
closed/valid value format is required for inactive files. Duplicate JSON keys at
every depth, floats, nonfinite constants, malformed UTF-8, unknown/missing fields,
UUID aliases, zero custodians, wrong types, reference mismatches, whitespace in
Base64, invalid padding and noncanonical pad bits all reject. The decoded bytes
are opaque; downstream provider-specific code owns their credential format.

**Base64 is encoding, not encryption.** The mount contains recoverable credential
material. Protected backing storage, trusted provisioning, a read-only mount and
trusted mount origin are deployment prerequisites, not properties established
by this parser. No actual file, reference, credential or source is provisioned by
this checkpoint. Files should be produced only by a separately approved operator
procedure; no user can upload a document or choose a root through this API.

## Fresh reads and process-local version pins

Every enabled resolve freshly calls the public
`read_protected_linux_file(path, max_bytes=131072)`. It therefore inherits the
fixed Linux root-owned, intended-runtime `10001:10001` private FD/no-follow/ACL
profile. Parent modes `0750/0550` and file modes `0640/0440` are readable layouts;
root-only layouts cannot yield a runtime result. See
[protected-files.md](protected-files.md) for exact checks and limits. This module
does not import a Core private reader, change that registry or approximate Linux
protection with Windows DACLs.

A single instance lock covers fresh read, complete envelope validation and raw
byte pinning. The first fully valid reference/version pins its raw-byte digest,
including an inactive envelope. Different subsequent bytes for that same full
reference deny, including whitespace, value or active-flag substitutions. The
digest stays internal and is never logged as a secret diagnostic. There is no
cached secret or last-good-file fallback. Missing/unreadable/malformed files deny
even if that version was previously read. Recovery of identical valid bytes may
resolve again; that is availability recovery, not a revocation mechanism.

At most 1024 distinct full-reference pins are admitted per instance. Pins are
never evicted. Once full, an unknown reference fails before another file read;
already pinned references still require fresh file validation. Rotation selects
an explicit new version and filename; it does not overwrite a prior version or
search for a newer/older file. A failed new-version read never falls back to the
old one. There is no automatic restart or cache reset to admit more references.

Process pins establish only bytes observed within that instance. They cannot
prove durable version immutability, detect unobserved transient writes, establish
producer provenance, or prevent root/concurrent changes after observation.
Recreating the store or restarting clears these pins. The protected file reader
is not a filesystem CAS or a hard wall-clock bound on a stalled filesystem.

## Authority, revocation and restore

The backend has no caller context and grants no per-person/source permission.
Trusted consumers must use canonical `SourceReadAuthority` before and after
resolve, alongside their actual target and final publication gates. The full
reference controls exact storage selection; custodianship and an active file are
not user grants. Only a trusted provider transport may consume the resulting
actual existing `SecretValue`. This backend never calls `reveal`, serializes a
value, or emits logs. The container is redacted but is not claimed to provide
memory zeroization or protection against trusted Python reflection/debuggers.

Changing a file's active flag or deleting it **cannot recall an already returned
SecretValue**. There is no claim of a backend-file check before every provider GET.
To stop further canonical reads, disable the current canonical source/account
binding first, then revoke at the provider and/or rotate to a newly provisioned
version with an updated binding as appropriate. These are separate operator
actions requiring their own authorization; this module performs none of them.
Source gates own current read revocation. Never overwrite a deployed secret
version as a substitute for changing the binding.

After backup/restore or restart with uncertain provenance, keep sources OFF until
the operator reconciles current policy, source bindings, mounted versions and
trusted producer/mount evidence. Do not automatically reactivate restored
references or infer their current validity from a process-local pin or digest.

All configuration, filesystem, parsing and reference failures report only
`MountedSecretError('mounted_secret.unavailable')`. A new error is raised outside
the underlying handler, so underlying private path/value error cause/context is
not retained. No reference, root, file content, raw hash or provider body appears
in the message. Errors from canonical authorization/audit remain outside this
backend and must propagate through the caller's canonical gates.

## Focused validation and remaining proof

The explicit module `tests.security.test_mounted_secrets` uses public synthetic
bytes, mocked protected reads, the actual public file utility with synthetic
Linux metadata, and real temporary canonical SQLite fixtures. It tests strict
references/envelopes, full-custodian selection, Base64/document/decoded bounds,
inactive pinning, immutable-version substitution, rotation/no fallback,
1024-reference capacity, concurrency, redaction and no backend reveal.
Canonical integration verifies grant-before-file/audit ordering, denial for a
custodian without a source grant, cross-source denial, revocation and binding
drift after the file read, and cross-custodian envelope rejection.

No actual keys, private root, provider, user DB, account, permission or mount is
read or changed. Windows synthetic metadata tests are not a new native Linux
backend proof. The separately reviewed utility proof does not establish every
concurrent-write case or this backend's production composition. Independent
backend source review and isolated actual Linux/backend validation remain
required before adoption. No deployment, runtime activation or Python 3.10
execution is claimed here.

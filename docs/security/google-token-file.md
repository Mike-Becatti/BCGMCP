# Operator Google token file

`security.google_token_file` stores one approved Google account in one encrypted
file. It performs no OAuth, network access, policy publication or family
authorization. The setup operator supplies verified identity and scope facts;
constructing these records does not establish provider identity or permission.
Family processes must never receive this file, its key or this operator writer.

## Public API

```python
GoogleTokenIdentity(household_id, account_id, client_id, provider_subject,
                    approved_scopes)
PendingAccessPublication(operation_id, reserved_access_version,
                         expected_registry_generation,
                         expected_registry_digest, publication_digest=None)
GoogleTokenRecord(record_version, identity, refresh_token,
                  access_token=None, issued_at=None, expires_at=None,
                  phase=TokenPhase.READY, failure_kind=None,
                  access_version_highwater=0, published_access_version=0,
                  pending=None)
GoogleTokenFile(fixed_directory, key_file, identity, *, enabled=False)
```

The constructor validates metadata without I/O. `with store.locked() as lease`
obtains a nonblocking exclusive `flock` on the stable `google-token.lock`.
`lease.load()` returns the exact account record, or `None` for a never-observed
absent file. `lease.replace(expected_record_version=..., next_record=...)`
requires the loaded version (or `None` for creation), validates the transition,
and writes `google-token.json`. It returns no secret receipt or publication
authority. A lease cannot be used after exit. No key initialization API is
provided.

Identity UUIDs must be nonzero. Client ID and verified provider subject are
bounded normalized strings. Scopes are an exact sorted unique tuple restricted
to `openid`, Calendar read-only, Calendar events read-only and Calendar list
read-only; `openid` plus one event-reading scope is required. This restriction
does not authorize access to any selected calendar. Refresh/access values use
the existing redacted `SecretValue`, contain printable ASCII, and are bounded
to 16 KiB each. All versions are exact integers in `1..2**63-1` (counters may
start at zero). Access timestamps are UTC and paired with an access token;
their positive lifetime is at most two hours. Expired credentials may be
loaded for recovery: the publisher and read consumer must enforce current
expiry before use. This file does not add expiry enforcement to the separate
mounted bearer store.

## Encryption and filesystem boundary

The file uses AES-256-GCM from the existing `cryptography` dependency, imported
only for encrypted operations. Each replacement generates a fresh 12-byte
nonce. Authenticated associated data binds purpose/schema version, record
version, household/account UUIDs, client ID, verified subject and exact scopes.
The closed outer JSON contains schema/version, nonce and ciphertext only.
UTF-8 JSON rejects duplicate keys, floats, nonfinite numbers, unknown fields,
noncanonical UUID/timestamp/base64 encodings and oversized records. Limits are
128 KiB outer and 64 KiB decrypted JSON. Secret-bearing records have no field
repr. Python memory and caller-held records are not zeroized.

Production is Linux-only, with fixed effective UID 0 and effective GID 10001.
The operator provisions a private root-owned `0700` token directory with GID
10001; token and lock files require `0600`, root:10001, regular files and one
link. Ancestors are root-owned with no group/other write, special mode bits,
symlinks or POSIX ACLs. FD-relative nofollow walks, fresh chain checks, bounded
reads, file metadata checks and post-write readback detect common substitution
and mutation failures. They do not establish a filesystem snapshot or exclude
every concurrent same-UID mutation. The trusted OS operator must prevent
competing uncoordinated writers.

The independent key is exactly 32 raw bytes, without trimming, loaded through
the unchanged public `read_protected_linux_file(..., max_bytes=32)`. Its profile
requires readability by runtime UID 10001: root:10001 `0440` beneath protected
`0750` parents is suitable; root-only `0400`/`0700` is not. The key path must be
outside the token directory. Path validation alone cannot prove mount or
namespace separation: deployment must keep the key and token directory absent
from the family container filesystem and avoid sharing this key with context,
delivery, ingress, backup or other cryptographic domains. No actual key or
directory is provisioned by this module.

Replacement creates an exclusive random temporary file, writes and fsyncs it,
atomically renames it, fsyncs the directory, then verifies the decrypted result.
All cooperating writers must use the same stable lock. A process-local observed
version/ciphertext pin rejects rollback, deletion and changed bytes at an
observed version. It is not cross-restart rollback protection or external CAS.
Crashes may leave encrypted temporary files for reviewed operator cleanup.

## Minimal lifecycle and recovery

`READY -> REFRESHING` persists a new operation UUID and reserves the next access
version before the external request. `REFRESHING -> PUBLISH_PENDING` binds the
same reservation/base registry generation and digest to the successful encrypted
credential result and publication digest. `PUBLISH_PENDING -> READY` acknowledges
publication, advances the published counter and clears pending metadata. Initial
creation may be `READY` or version-one `PUBLISH_PENDING`. The pending record holds
only reconstruction metadata, not a generic registry candidate or journal.
The trusted publisher must revalidate its exact base snapshot and publication
digest before applying anything; no cross-file transaction is promised here.

`RETRYABLE` requires `TEMPORARY`; `BLOCKED` requires `INVALID_GRANT`,
`BINDING_MISMATCH` or `AMBIGUOUS`. Failure transitions preserve credential bytes
and counters. A later explicit retry reserves a higher version; reservations
are never silently reused. Publication recovery from a blocked pending result
can retain its exact reservation and credential result. A verified reconnect
can supply a new publication with a fresh reservation. Provider verification
and decisions to reconnect remain trusted setup-orchestrator obligations.

No operation automatically retries token requests. A temporary refresh failure
or proven-before-send failure may permit a new explicit operation with the
already approved refresh credential. `invalid_grant` or identity/scope mismatch
requires repair/reconnect; an initial authorization code is one-use and an
uncertain exchange must restart that consent/code flow. A crashed `REFRESHING`
operation is ambiguous and requires operator attention, not automatic replay.
An explicitly reviewed retry using the same known approved refresh credential
may still be possible, may fail or require reconnect, and burns the old reserved
version. Do not claim exactly-once provider effects.

Errors are fixed `TokenFileError` codes without raw paths, tokens, provider
bodies or chained exceptions. `token_file.write_ambiguous` means replacement
may have happened: reload the canonical file under the lock and reconcile exact
state before any provider/publication retry. An ordinary unavailable error
before the rename attempt does not imply a provider operation failed. Neither
error permits an automatic external retry. Key rotation, restored backups and
lost/corrupted files require reviewed quiescent migration or reconnect; sources
stay off until current identity, versions and publication provenance are
re-established. Do not silently reset mounted-store version pins.

Google documents offline refresh separately from one-use authorization codes.
The official library distinguishes retryable refresh errors and retains an old
refresh token when a successful response omits a replacement. These are upstream
orchestration requirements, not network behavior implemented by this store.
Sources: [native-app OAuth](https://developers.google.com/identity/protocols/oauth2/native-app),
[offline access](https://developers.google.com/identity/protocols/oauth2/web-server#offline),
[official refresh implementation](https://github.com/googleapis/google-auth-library-python/blob/main/google/oauth2/_client.py),
and [one-use codes](https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2).
Setup may use practical bounds such as 10 seconds per request and 60 seconds per
operation; existing family read budgets remain unchanged.

## Validation boundary

Focused tests use real AES-GCM with public synthetic credentials and an in-memory
POSIX metadata/FD model. They cover authenticated identity swaps/tampering,
closed records, lifecycle/version constraints, contention, permissions, inode
changes, short/zero writes, rename/fsync uncertainty, exclusive-temp collisions,
cleanup and redacted errors. They block socket/DNS use. Windows model tests do
not prove native Linux `flock`, fsync/rename durability, actual key-reader
integration, mount isolation or every concurrent-write scenario. Independent
native Linux validation and consumer/orchestrator review are required before
activation. No production account, key, token, policy or provider was accessed.

# Fixed-path Google operator bootstrap

```python
provision_google_operator_storage(*, enabled: bool = False) -> OperatorStorageReceipt
```

This internal helper prepares storage for the eventual one Home MCP operator
command. It has no CLI, OAuth/account/network action, policy/member/database
change, grants, callback listener, scheduler or active runtime export. It accepts
only an exact enabled boolean; it returns three readiness booleans (`key_ready`,
`client_ready`, `registry_ready`). No key/client/token value, path selector, UID,
endpoint, secret digest or operator-authority assertion is an argument or result.
Default OFF and unsupported platforms fail before filesystem I/O.

## Fixed layout and operator assumptions

Enabled operation requires Linux effective UID0 and GID10001. These fixed paths
are selected by server code:

| Path | Purpose / required protected profile |
| --- | --- |
| `/operator-input/desktop-client.json` | Optional one-file read-only input from the operator's downloaded Google Desktop JSON |
| `/operator-private/desktop-client.json` | Exclusive protected client copy, root:10001 `0440` |
| `/operator-private/tokens/` | Existing token store directory, root:10001 `0700` |
| `/operator-key/token-key` | Independent exact32-byte AES key, root:10001 `0440` |
| `/source-read/specs.json` | Complete existing public registry schema, root:10001 `0440` |
| `/source-read/access/` | Immutable bearer versions, root:10001 `0750` |

The three storage roots `/operator-private`, `/operator-key`, `/source-read` must
already exist. There is no fallback creating these directories on an unmounted
root filesystem. Each is opened FD-relative with nofollow and checked for root
ownership, allowed kind/mode and absence of group/other write, special bits and
POSIX ACLs. Only a newly empty owned mount root may be set to GID10001/`0750`.
The only ownership operation retains UID (`fchown(-1,10001)`) and selects the
operator's own effective group; no capability addition or arbitrary UID knob.
An existing nonempty incompatible root fails without repair. Newly created
child directories receive their exact mode before any data; existing children
must already match. There is no recursive chmod/chown or migration.

These are file-profile observations, not proof of a named volume, mount producer,
read-only deployment, namespace isolation or administrator authority. The actual
operator wrapper must establish its trusted OS identity and fixed mounts. In
particular private client/token/key mounts must be absent from family processes;
the source-read data must have an independently verified read-only family view.
A name or successful profile check cannot prove that isolation.

## Downloaded Desktop file

The fixed incoming FILE is an untrusted read-only transport, distinct from
protected Linux storage. The helper opens it read-only/nofollow/nonblocking with
CLOEXEC and a32768-byte raw cap, including JSON whitespace and terminal LF. It
requires actual `os.fstatvfs(open_fd).f_flag & os.ST_RDONLY` before and after the
read and readback. A caller flag, an O_RDONLY open on a writable mount, missing
platform support or missing/zero readonly flags cannot substitute for this check.
Writable input fails before any key/client/registry data creation; empty storage
root preparation may already have happened.

The file must still be regular, single-link, correctly bounded and stable across
same-FD device/inode/mode/UID/GID/link/size/mtime/ctime observations. A bounded
same-FD seek and second read must return identical bytes; final nofollow leaf
device/inode must match. At most two32768-byte reads plus overflow probes occur.
This detects ordinary host-content changes, not every concurrent privileged
mutation or a filesystem snapshot. Readonly container mounts do not freeze the
host's file contents.

Only for this ONE incoming file, projected NTFS UID/GID/mode/ACL values are
observations rather than authorization: a Windows bind reported as0:0/0777 is
acceptable only with the real FD readonly flag and all the other checks. The
fixed Linux-created `/operator-input` parent retains its existing strict root
ownership/no-group-other-write/no-ACL/nofollow guard. Whole-directory NTFS binds,
arbitrary incoming paths and writable fallbacks are not supported. The outer
Windows launcher must independently enforce its fixed selected file, user/SYSTEM
ACL, no-reparse policy and single-file read-only mount provenance. This helper
cannot infer host Windows ACLs or trusted provenance from Linux projected bits.

Copied Linux client/key files remain exact `0440`, root:10001, single-link,
no-ACL and fresh unchanged public protected-file reader validated. All private
token, registry, output directory and global reader profiles are unchanged.
No host file chmod/chown, capability addition or general reader relaxation is
performed. The data remains untrusted until the closed Desktop JSON/fixed-URL
validation below, which still happens before key generation or client copying.

Client JSON must contain only `installed`, with required `client_id`,
`client_secret`, `auth_uri`, `token_uri`, `redirect_uris`; optional `project_id`
and `auth_provider_x509_cert_url` are bounded and validated. Web clients, duplicate
keys, numbers/nonfinite values, invalid UTF-8, unknown authority fields, oversized
input and unrecognized endpoints fail. Client ID must have the Google public
client suffix; the secret is bounded printable ASCII and never exported.

Allowed auth metadata is exactly Google's `/o/oauth2/auth` or `/o/oauth2/v2/auth`
on `accounts.google.com`; token metadata must be
`https://oauth2.googleapis.com/token`. Optional certificate metadata is exactly
`https://www.googleapis.com/oauth2/v1/certs`. Legacy token endpoint files are
unsupported rather than followed or rewritten. Downloaded redirect declarations
may contain only the exact loopback metadata `http://localhost`,
`http://127.0.0.1`, with no duplicates, port, path or arbitrary URL. IPv6 downloaded
metadata is rejected to match the current IPv4-only operator input contract.
`http://localhost` is valid downloaded Desktop metadata; it is NOT selected as
the actual callback and need not contain our configured127.0.0.1 port/path.
The actual trusted OAuth factory independently chooses/validates its supported
IP-loopback `OAuthClientProfile`; this helper never returns a callback selector.
The 32768-byte copied-file limit and localhost/IPv4 metadata subset match the
current operator's accepted boundary. This is a deliberately narrower supported
input profile, not a claim to accept every valid Google client file: the helper
also requires redirect metadata, unique entries (at most3), a secret of at most
4096 characters and strict optional project IDs. It does not widen the operator's
endpoint, callback, network or runtime profile.

Google's official [Desktop OAuth guide](https://developers.google.com/identity/protocols/oauth2/native-app)
describes downloaded Desktop credentials and loopback redirects. Its
[client-file format documentation](https://developers.google.com/api-client-library/dotnet/guide/aaa_client_secrets)
distinguishes `installed` from `web` and shows downloaded localhost metadata.
The latter also shows an older token endpoint; the narrower modern token
allowlist above is a Home MCP compatibility decision, not a claim to accept all
historical Google client files. Official documentation was checked2026-12-13;
no Google account or credential endpoint was contacted.

Input is validated before key generation. If the destination exists, it is
validated and never overwritten; a present incoming file must match its complete
validated semantic configuration (JSON whitespace may differ). Input may be
absent only when an existing valid destination can be reused. Changed/invalid
client data requires explicit operator attention, not automatic replacement.

## Key, registry and partial recovery

One new32-byte key is generated locally using the OS CSPRNG, created O_EXCL with
nofollow, set to `0440` before writing, file-fsynced, parent-fsynced and read back
through unchanged `read_protected_linux_file(max_bytes=32)`. Existing key reuse
requires that same strict exact-length/file-profile validation. No trimming,
regeneration, overwrite, deletion or automatic retry is performed. The key is
not reused for context, ingress, delivery, backup or other cryptographic domains.
Bytes are internal `SecretValue`/private helper data, not an API return; Python
memory is not zeroized.

An absent registry initializes ONLY the existing public codec's empty generation1
document. An existing registry is fully decoded/fingerprint-validated and retained
byte-for-byte, including foreign/inactive/other-provider entries. Existing token
and access file contents are never read or modified. Missing key alongside
surviving token data, or missing registry alongside token/access data, is ambiguous
recovery and fails without generating a replacement key or resetting generation.
No backup rollback/CAS/history provenance claim is made.

All new files use O_EXCL, bounded complete writes, fsync and strict readback.
Existing files are never overwritten. Partial or uncertain creation remains for
explicit operator investigation: e.g. a zero-length key is not repaired on rerun.
There is no cross-file transaction, rollback journal, keyring, service, SQLite,
HKDF hierarchy or automatic cleanup of existing data. A later explicit rerun
may reuse valid completed pieces, but incompatible/partial pieces fail closed.
The eventual command must serialize cooperating initialization operations; this
helper does not add a second generic lock framework. No actual provisioning is
triggered by import.

## Evidence boundary

Named tests exercise modeled POSIX FD/ownership/mode/ACL behavior on Windows,
the actual public protected reader and registry codec, and real AES-GCM through
the existing token-file lease using an in-memory generated dummy key. They block
socket/DNS calls and use no actual key/client/config file or container. They cover
default OFF/profile rejection, empty-root-only preparation, fixed paths, existing
data preservation, client/endpoint/schema failures, strict key/file protection,
incomplete writes and ambiguous missing-state rejection. They do not prove native
capability-free fchown, named-volume permissions, fsync/power-loss durability,
mount isolation or production OAuth behavior. Those require later composed native
acceptance; no Docker resource or production storage was created here.

R3 adds explicit modeled FD-readonly flags, native-shaped0777 positive input,
writable/missing/lost flags, metadata/path/content drift and missing platform
capability tests. The earlier one-container c55 native attempt observed an actual
readonly Windows bind with0777 bits and failed at the old stricter input profile;
its failed receipt remains historical. R3 code/tests do not retroactively turn
that attempt into native acceptance. A new native attempt requires separate
authorization after independent review.

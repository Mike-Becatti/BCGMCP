# Protected Linux file observations

`home_mcp_server.security.protected_files.read_protected_linux_file(path: str,
*, max_bytes: int) -> bytes` is a stdlib-only, unregistered in-process utility.
The path is selected by trusted server code, never from a request or tool argument.
There is no default path, environment lookup, credential backend, fallback,
authorization decision, configuration loader, permission change, or runtime export.
The current Core registry is unchanged and does not consume this utility.

The limit must be an exact integer in `1..1_048_576`; booleans are rejected.
Paths must be exact strings, canonical absolute Linux paths with no double slash,
dot components, parent traversal, backslash, whitespace or control character.
They must encode as UTF-8 within 4096 bytes and contain at most 128 components.
Validation and unsupported-platform detection happen before opening any file.
No path normalization or alternate-path retry occurs.

On Linux, the function walks from `/` with owned directory descriptors and
`O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`. The final open also uses `O_NOFOLLOW`,
`O_CLOEXEC` and `O_NONBLOCK`; only a regular file with exactly one link is accepted.
Every component must be root owned, nonwritable by group/other, and traversable
by intended runtime UID:GID `10001:10001`. Directory special bits are rejected.
The immediate parent must be private: root:`10001`, mode `0750` or `0550`.
The file must be root:`10001`, mode `0640` or `0440`, with no other access or
executable/special bits. Root-only `0700`/`0500` parents and `0600`/`0400` files
are protected but rejected as unreadable by the intended runtime identity.
System ancestors may use ordinary nonwritable public traversal modes such as
`0755`. POSIX permission selection uses exactly one class: owner, matching group,
then other. It never combines insufficient permissions across classes.

Any POSIX access or default ACL xattr on any component is rejected. Inability to
inspect required metadata or ACLs fails closed. The utility makes no claim about
non-POSIX ACL schemes; actual supported filesystem behavior needs separate proof.
OS opens additionally enforce the real process credentials, which deployment
must independently establish. Metadata checks do not prove the current process
is running as the intended identity or has only the intended supplementary groups.

The initial size must be nonzero and within the supplied bound. Reads are at most
64 KiB, and at most one extra byte is observed to detect growth beyond the bound.
Truncation, growth, incomplete reads and metadata changes fail without returning
a prefix. Device, inode, mode, owner/group, link count, size and nanosecond
mtime/ctime are compared after reading. The entire path chain is then reopened
and compared with the original chain, including protection and ACL checks.
All owned descriptors are closed on success and all failure paths; every close
is attempted even if another close fails. A close failure prevents a byte result.
Close is never retried because Linux may have released/reused the descriptor.

`ProtectedFileError` reports only a stable `protected_file.*` code. Underlying
filesystem errors, path names and contents are not copied into its message,
cause or context. No logs are emitted. Limits and private source bytes are never
loaded from ambient configuration. Returning ordinary bytes is intentional;
callers must avoid logging them or putting them in model-visible responses.

This is one filesystem observation, **not** user permission, secret access
authority, trusted-producer evidence, a read-only-mount proof, a filesystem CAS,
or restart/rollback protection. Root or another privileged producer can change
files after validation. A read-only mount, trusted mount origin/producer and
supported filesystem remain future consumer/deployment requirements. Bounded
paths and bytes do not impose a strict wall-clock deadline on a stalled filesystem.
No source, account, credential, policy, grant or connector is activated here.

Focused validation uses only `tests.security.test_protected_files` with synthetic
FD/metadata operations. It covers valid group layouts, root-only unreadability,
permission-class precedence, strict paths and limits, ACLs, symlinks, hardlinks,
nonregular files, inode/ancestor replacement, late errors, cleanup, size bounds,
and redaction. Windows metadata mocks are **not native Linux permission proof**.
Actual Linux UID/GID, no-follow, ACL and mount behavior requires independent
isolated validation before production adoption. No actual private files or keys
are used. The existing Core registry implementation is intentionally untouched;
any later adoption must be separately coordinated and reviewed.

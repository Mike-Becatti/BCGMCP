# Finite operator task smoke test

`python -m home_mcp_server.task_smoke` is a private operator utility. Importing it
or running it without the execution flag performs no provider IO. It is not an
MCP tool, app route, production auto-confirmation option, or real PWA login test.
The committed family task feature does not import it. Source review and a routed
live go-ahead remain prerequisites; this document grants no live authority.

The fixed `home-task-smoke-v1` workflow permits three new roots: one private
Todoist recurring task (TA), one private Trello card (CA), and one shared,
unassigned Trello card (CS). Checklist CL and item CI are children of CA. Every
name starts with `[Home MCP Test]` and a fresh run nonce. Names are identification
only: no prefix search, same-name adoption, existing item repair, or bulk cleanup.

## Execution and confirmations

The twelve positive steps are TA create; CA create; CS create; TA edit; TA recurring
complete; CA edit; CA move; CA complete; CL create; CI create; CI edit; CI complete.
Todoist completion must advance the recurring date, preserving the task identity.
No timed recurrence, subtask creation, member assignment, marker changes, project
changes, list creation, or household item mutation is permitted.

Original intent is generated only by the fixed step table and closed Domain
schema. The harness creates a canonical proposal through the real dispatcher,
checks the concrete immutable preview, operation and intent binding against a
fresh canonical Domain plan, then explicitly calls `confirm_prepared` for that
predeclared operator-approved **TEST** step. It never waits for twelve additional
human clicks or represents these events as human UI approval. TEST confirmations
are recorded by proposal/binding/intent hashes. Family app confirmation behavior
is unchanged. `tools/call` repeats original intent; Core claims the proposal and
uses its canonical final gate after Domain's final provider GETs.

The transport independently reduces authority to the fixed method, exact path,
full effective payload, once-only step and receipt-derived parent/target IDs.
Root CREATE is allowed only in its unique armed slot with the run's exact new
name and classification. A returned ID allows typed readback only. It becomes
existing-write authority only after Domain verification, canonical success and
immutable protected receipt persistence. IDs observed in the initial locked
inventory cannot be adopted as creation results.

The dispatch-possible latch is flushed and protected **before** `tools/call` and
its final GETs. After final authorization, the transport performs bounded
in-memory comparisons and its one HTTP request; there is no extra GET or disk
write. A lost response, unverified readback, failed receipt persistence, denied
guard or process interruption stops the run. There is no automatic retry or
resume with the same run directory. Root and child creation collisions cannot be
reconciled by looking for the title prefix.

## Isolated security and private inputs

Only after review, prepare a protected read-only ignored approval JSON with these
exact keys:

- `schema_version`: `1`; `plan`: `home-task-smoke-v1`.
- `run_nonce`: a fresh 32-character lowercase hexadecimal nonce.
- `harness_sha256`: SHA256 of the reviewed `home_mcp_server/task_smoke.py` bytes.
- `runtime_commit`: exact reviewed feature commit. All other package Python/SQL
  source and the existing protected-file helper scripts must match its Git blobs;
  extra package code or changed dependencies stop before provider IO. Later
  unrelated maintenance commits are allowed if that cohort still matches.
- `policy_path`, `policy_sha256`: the reviewed canonical feature policy and hash.
- `metadata_files`: exactly two `{path, sha256}` records for the independently
  verified Trello marker and Todoist label metadata.
- `actor_a`, `actor_b`: two different approved current principal UUIDs; A has the
  exact manager/routine grants needed by the fixed plan, B has own-item grants.
- `todoist_project_id`, `trello_board_id`: the locked project and full stable
  board ID from those approved inputs.
- `root_env_path`: existing protected root credentials, read only for the named
  Trello API key/token settings; `todoist_token_path`: existing protected token.

Input files must pass the existing protected-file/redirect checks and exact hash
checks. Credentials stay in memory. No production cookie, context key, session,
security database, delivery secret, model credential or live generation is used.
The isolated canonical configuration preserves the reviewed stable-ID/person
bindings and approved principal grants; it creates synthetic login aliases,
memberships, household, sessions, keys and version-one SQLite state. No new policy
parser or permission matcher is introduced.

The fresh owner/SYSTEM-only `.mcp-auth/task-smoke/<run_nonce>/` directory is an
exclusive creation barrier. The canonical store uses migrations through 0008.
Fresh HMAC envelopes are verified by the canonical durable verifier for audience
`home-mcp-dispatcher`. Isolated keys and encrypted canonical state are retained
privately for reconciliation. This is an integration-test session issuance seam,
not a claim of real user authentication or production PWA login.

The default command is safe to inspect. Following source closure and explicit
live authorization, the operator command is:

```powershell
.venv/Scripts/python.exe -B -m home_mcp_server.task_smoke `
  --approval C:\path\to\protected-approval.json `
  --approval-sha256 <reviewed-approval-sha256> `
  --execute-operator-test-plan
```

The runner chooses two distinct existing open lists from canonical, independently
authorized options on the locked board. No list is created. All provider IO goes
through fixed HTTPS origins, no redirects or environment proxies, ten-second
request timeouts, an eight-MiB response bound, 2,500 GET limit and 45-minute run
deadline. An insufficient option set or exhausted bound stops safely.

## Denials, observed edits and cleanup

B attempts edits of TA and private CA: canonical denial must occur with zero
transport write attempts. Forged context must fail before any provider GET.
Previously used evidence must not dispatch again. B can read CS by its verified
receipt ID. A separate isolated negative fixture unbinds A's assignment marker,
so the unchanged fresh provider item is unknown and cannot generate a proposal.
It changes no provider marker or production directory. Synthetic tests retain
coverage of malformed raw provider combinations; this negative fixture does not
pretend to create a live unknown-label item.

Current root facts, immutable owner/sharing, attachments and available Trello
action history are checked between steps and during cleanup preparation. An
observed external edit, foreign action, unexpected action count, comment,
attachment, changed assignment, or unreceipted child blocks the affected step.
This supported metadata does not enumerate every Butler rule, watcher or webhook.
The harness changes none of those settings and requires no user no-edit window.
Provider-native notifications and effects outside the observed artifacts cannot
be ruled out by this isolated security database.

Cleanup uses a separate isolated canonical coordinator/registry with five exact
receipt-only DELETE capabilities. They are never registered with family MCP/PWA.
Each fixed cleanup intent has its own canonical preview, TEST confirmation,
claim, fresh facts, executing transition and final gate. No production DELETE
grant is added. Cleanup order is CI, CL, CA, CS, TA, at most five requests.

The item path binds CA/CI; the checklist binds CA/CL; every root binds its original
collection, owner and sharing. Remaining children must exactly match this run's
remaining receipts. Todoist active-child checks are supplemented by exact-TA
comment checks and completed-child history from one day before run start through
the current check. Comments must be absent. Completed history uses the documented
locked-project filter and at most ten pages of 100 items; receipt-exact parent
checks run in memory, without relying on a server-side parent filter or retaining
unrelated task contents. Completed children, incomplete pagination, wrong scope,
unknown shapes or an unsupported endpoint block deletion. Todoist DELETE cascades to subtasks;
the bounded history query cannot exclude an older completed child externally
reparented into the fresh task. These fixed API reads are documented in the
[official Todoist API](https://developer.todoist.com/api/v1/). Trello must have no unreceipted checklist/item, attachment or
comment. Post-delete checks are GET-only absence verification. An uncertain DELETE
is ambiguous and never retried, including when its response was lost. No automatic
cleanup runs after an earlier failure or ambiguity. Reconciliation requires a
separate exact-ID operator decision; it never grants prefix-based adoption.

Only counts, stable diagnostic states, receipt-directory paths and receipt hashes
are printed. Actual resource IDs occur only in protected receipts and canonical
state; names, task contents, credentials and provider bodies are not logged.
Private canonical plan contents remain encrypted. Retain interrupted run evidence.

The overall bound is twelve positive effects plus five cleanup effects. There is
no general provider CAS: a remote edit can race the last GET/local committed gate
and the one provider mutation or deletion. Readback and observed-action checks
reduce uncertainty; they cannot establish strict zero external collateral. The
run proves isolated canonical/provider integration only, not deployed image/schema,
real five-user login, ingress/cookies/CSRF, browser rendering, model/email delivery,
or production rollout. Those checks remain separately owned.

# Home MCP threat model

Status: initial model for the canonical identity and authorization layer.

## Protected assets

- household identities, memberships, and recovery capability;
- active sessions and login challenges;
- policy and permission grants;
- external connector credentials and refresh tokens;
- private household, calendar, task, device, and financial metadata;
- security audit evidence;
- source, CI secrets, and deployed artifact integrity.

## Adversaries and failures

- an unauthorized LAN or tailnet device;
- a family member attempting access beyond their grants;
- a lost or stolen authorized device;
- a compromised email mailbox;
- a malicious or prompt-injected model/tool argument;
- a connector returning deceptive identifiers or data;
- a leaked shared service credential;
- an accidentally exposed secret in Git, logs, or errors;
- a buggy UI or connector bypassing policy;
- stale sessions following revocation;
- cross-household or cross-user cache contamination;
- dependency or deployment compromise;
- operator configuration error.

## Threats and required controls

| Threat | Required controls |
|---|---|
| Caller-ID spoofing | Identity only from verified session; immutable `RequestContext`; ignore caller IDs in tool arguments. |
| Forged Tailscale identity/header or direct-container request | Ignore raw identity headers; require a fresh proxy-signed, exact-request assertion with a dedicated ingress key, stable subject mapping, durable nonce/request-ID consumption, and no health/loopback bypass. |
| Direct call to hidden tool | Enforce descriptor and policy on every call; catalog filtering is not authorization. |
| PWA-only authorization bypass | Require and verify `RequestContext` at shared dispatcher for every family call, including direct stdio Trello/Todoist calls. |
| Advisory annotation confusion | Server-owned descriptor action is canonical; ignore `readOnlyHint` and caller/model `is_write` for policy. |
| Cross-household IDOR | Resolve target server-side; require household equality in policy and storage queries. |
| Stolen session or worker-held OTP | Bind challenges and sessions to the keyed stable ingress subject; require a fresh signed assertion for verify, use, and logout in addition to the code/cookie. |
| Email-code guessing | CSPRNG codes, short TTL, single use, attempt limits, resend and source throttling, generic responses. |
| Email mailbox compromise | Tailscale/LAN gate, security notifications, global revocation, offline super-admin recovery, optional stronger admin authentication later. |
| Privilege persistence after role change | Membership session version and policy version checks; revoke or re-evaluate affected sessions. |
| Prompt injection/tool abuse | Closed schemas, server-owned descriptors, target resolution, authorization after model selection, confirmation never treated as authorization. |
| Confirmation substitution | Persist immutable proposal binding to principal/session, descriptor, resource, canonical argument digest, policy version, nonce, and expiry; atomic single claim. |
| Duplicate or ambiguous mutation | Explicit claimed/executing/terminal states; idempotent proposal consumption; no automatic retry after dispatch ambiguity. |
| Connector confused deputy | Audience-bound authorized call, connector-local scope check, no token passthrough, shared credential distinct from actor. |
| Secret leakage | Vault/OS store, opaque references, redaction, suppressed upstream errors, no secrets in Git or tool output. |
| Family-mode financial exposure | Profile gate before configuration/import/registration; no family YNAB catalog or dispatch; negative tests with hostile environment. |
| Audit tampering | Append-only retention, restricted readers, structured redaction, fail closed when pre-execution security audit is required. |
| Audit privacy leak | Metadata only; no raw arguments, messages, financial values, calendar bodies, task notes, tokens, or responses. |
| Cache contamination | Key caches by principal, household, profile, policy version, and resource; never reuse authenticated results globally. |
| Service-account escalation | Exact grants, named owner, independent credential, no human role, no delegation, expiry/review date. |
| SSRF or hostile discovery | Fixed connector endpoints or allowlists, HTTPS validation, bounded redirects, timeouts, response limits. |
| Supply-chain compromise | Pinned dependencies, CI negative tests, secret scanning, protected deployment inputs, deploy reviewed commit/artifact. |
| Configuration ambiguity | Explicit profile and environment schema; invalid/missing security configuration fails closed. |

## Special family-profile abuse cases

The family profile must remain safe when:

- `YNAB_PAT` is present and valid;
- an owner scope file is present;
- an owner connector was used earlier in the same host environment;
- a client caches an owner `tools/list` response;
- a caller directly submits an `ynab_*` method;
- a super-admin role or wildcard grant exists;
- a connector registry contains a YNAB descriptor;
- startup bypasses `run.ps1` and invokes Python directly.

All cases must produce no credential read, no operational YNAB import or instance,
no advertised YNAB tools, and no connector dispatch.

## Required negative tests

1. Unknown or missing startup profile fails before connector construction.
2. Family startup with YNAB environment and files present does not read them.
3. Family process does not import the operational YNAB connector module.
4. Family `tools/list` contains no `ynab_*` names.
5. Family direct `ynab_*` call returns a local profile denial.
6. Super-admin and explicit wildcard-like grants cannot override profile denial.
7. Disabled membership and incremented session version reject an otherwise valid session.
8. Expired, replayed, or over-attempted email challenge fails without account enumeration.
9. Cross-household resource IDs fail before connector execution.
10. Tool without a security descriptor fails closed.
11. Target resolver returning an untrusted or mismatched resource fails closed.
12. Connector credential resolution is not attempted after authorization denial.
13. Audit records decision metadata but excludes secret and sensitive argument fixtures.
14. Service account cannot authenticate through the human email-code path.
15. Development identity headers are rejected outside explicit development mode.
16. Direct family Trello and Todoist stdio calls without verified context are denied
    before connector resolution or network access.
17. A cached or forged family tool call cannot bypass dispatcher authorization.
18. Missing, duplicate, or unknown `ToolSecurityDescriptor` denies before connector
    access.
19. Changing `readOnlyHint` or supplying `is_write` cannot alter the descriptor
    action or authorization decision.
20. Confirmation cannot be reused by a different principal or session.
21. Confirmation cannot be reused with changed tool, descriptor version, arguments,
    resolved resource, startup profile, policy version, or expiry.
22. Concurrent or repeated claims permit exactly one execution attempt.
23. Policy or descriptor changes between proposal and execution require a new
    proposal and confirmation.
24. Connector failure before dispatch records `failed_before_effect`.
25. Timeout or disconnect after dispatch records `ambiguous_after_dispatch` and
    performs no automatic retry.
26. Audit state progression distinguishes proposed, claimed, executing, succeeded,
    failed-before-effect, and ambiguous-after-dispatch without storing raw sensitive
    arguments or results.
27. An upstream `isError` without explicit proof of no effect records
    `ambiguous_after_dispatch`, not `failed_before_effect`, and is not retried.

## Residual risks

Email authentication makes the mailbox a high-value recovery dependency. Tailscale
and device controls reduce but do not eliminate mailbox-compromise risk. The single
super-admin model is also a recovery concentration risk; offline break-glass material
must be protected and tested periodically.

External services may not preserve the Home MCP caller identity when shared service
credentials are used. Canonical local audit is therefore required, and a compromised
shared credential may still permit activity outside Home MCP until revoked upstream.

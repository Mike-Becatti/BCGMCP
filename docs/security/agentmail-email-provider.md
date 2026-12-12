# AgentMail email-code provider

Status: provider and durable worker implementation complete in the uncommitted
security overlay. Candidate examples contain synthetic identities only. Real credential metadata
belongs in the ignored deployment record; worker deployment/live delivery remain
unverified.

## Verified official contract

Verified on 2026-12-11 against AgentMail's current official documentation. The
pages expose the versioned `v0` HTTP surface; they do not identify a separate
semantic specification release.

- Send Message: https://docs.agentmail.to/api-reference/inboxes/messages/send
  documents `POST https://api.agentmail.to/v0/inboxes/{inbox_id}/messages/send`,
  bearer authentication, JSON `to`, `subject`, and `text`, and a `200` object with
  non-empty `message_id` and `thread_id`.
- Agent Onboarding: https://docs.agentmail.to/agent-onboarding documents
  `Authorization: Bearer <api-key>` and keys beginning with `am_`.
- Error Reference: https://docs.agentmail.to/errors documents stable error classes,
  `429`/`Retry-After`, transient failures, send conflicts under an
  `Idempotency-Key`, and the `message_send` permission.
- Threaded Conversations:
  https://docs.agentmail.to/knowledge-base/threaded-conversations documents that
  identical message requests under one idempotency key replay their original
  result within 24 hours, while a changed request under the same key returns `409`.
- Permissions: https://docs.agentmail.to/permissions documents the whitelist model
  and `message_send` as the only permission needed to send a new message.
- Inbox-scoped keys: https://docs.agentmail.to/inboxes documents creation of a key
  scoped to one inbox. The API route is
  `POST /v0/inboxes/{inbox_id}/api-keys`; bearer secrets are returned once.

## Fixed delivery contract

The provider sends only from the inbox explicitly selected by the deployment's
`HOME_MCP_AGENTMAIL_INBOX_ID` setting at worker startup. The provider retains that
inbox for its lifetime; `send_code` has no sender override. Use an inbox-scoped key
for that same approved inbox. Candidate examples use reserved-domain fixtures;
real inbox and member values belong only in ignored deployment configuration. The
HTTP request body has exactly three fields:

```json
{
  "to": "<canonical preapproved member email>",
  "subject": "Your Home MCP access code",
  "text": "Your Home MCP access code is: <six digits>\n\nThis code expires in 10 minutes. If you did not request it, ignore this email."
}
```

There is no caller-controlled sender, subject, template, HTML, CC, BCC, reply-to,
attachment, label, or header. The provider receives its recipient allowlist from
active canonical policy members and refuses any other address before HTTP.

The separate worker supplies a deterministic, non-reversible `Idempotency-Key`
derived from the durable delivery UUID. The provider makes one HTTP attempt and
performs no automatic retry. Definite pre-effect rejections such as `403` and `429`
become `failed_before_effect`; network failures, `409`, `5xx`, malformed successful
responses, and other uncertain outcomes become `ambiguous_after_dispatch`. Both
failure classes asynchronously invalidate the challenge and require a new challenge
after its cooldown. Repeating the exact provider call is duplicate-safe, but the
canonical worker never retries automatically.

Redirects are disabled, the origin is fixed to `https://api.agentmail.to`, the
timeout defaults to 10 seconds and is bounded to 1–15 seconds, and responses are
limited to 64 KiB. Provider bodies, message IDs, API keys, and codes are never
logged or included in exceptions.

## Durable outbox and credential isolation

`begin_login` never calls or awaits AgentMail. It writes a generic canonical login
challenge and, only for an active approved identity, a job in the separate delivery
database. The HTTP-facing result is the same challenge receipt for registered and
unregistered addresses. The two writes deliberately fail closed: completion requires
a `succeeded` delivery row, so a crash after the challenge but before the job leaves
no authenticatable code. Queue errors invalidate the challenge without changing the
generic response.

The delivery database contains no canonical principals, memberships, policy,
sessions, proposals, canonical audit, plaintext recipient address, OTP, API key,
session token, or provider response. It stores a delivery/challenge UUID, a keyed
recipient reference, state, one-attempt claim hash/timestamps, expiry, and record
version. The six-digit OTP and recipient reference are HMAC-derived from the random
challenge UUID/address using a delivery-only key and distinct domain labels. The
canonical database independently stores its OTP verifier under the context key.
Neither key can verify artifacts from the other cryptographic domain.
The canonical challenge is also bound to the keyed stable Tailscale ingress subject;
the delivery worker/provider's knowledge of recipient, challenge, and OTP is
insufficient to verify login without a fresh trusted-ingress assertion for that same
mapped subject.

The worker loads a delivery-only recipient directory with exact approved addresses.
It maps the keyed recipient reference to an address in memory immediately before
dispatch. The directory and delivery key are narrow worker data, not canonical
identity/policy authority. The recipient exists in worker memory and the outbound
AgentMail request, but not in the delivery database or logs. Terminal delivery data
is purged after 30 days once the canonical outcome is acknowledged; unacknowledged
outcomes are retained so a crash cannot erase required invalidation. Canonical audit
retains only a generic outcome for 30 days.

There is no reversibly encrypted delivery payload in SQLite: the OTP is derived only
when claimed, and the database stores only one-way keyed references/hashes. The
recipient directory itself contains email-address PII at rest and must therefore be
mounted as a read-only secret (`0400`) from encrypted host storage, excluded from
database backups, and readable only by the outbound worker identity. The independent
delivery key is owned by the household security administrator and mounted read-only
to the PWA/reconciler/worker processes that require it. Loss or rotation of that key
intentionally makes pending jobs unrecoverable: cancel/invalidate them, replace the
key and recipient directory under approval, and issue new challenges. A restored
delivery database must always be paired with its canonical database and passed
through the staged restore sanitizer before either file is published.

The state machine is `pending -> claimed -> executing -> succeeded |
failed_before_effect | ambiguous_after_dispatch`; `expired` and `cancelled` are also
terminal. Each delivery has at most one attempt. Stale claimed work is terminalized
as failed before effect; stale executing work is conservatively marked ambiguous.
Neither is retried.

## Worker-only production configuration

```text
HOME_MCP_SECURITY_EMAIL_WORKER_FACTORY=home_mcp_server.security.email_worker:create_email_delivery_worker
HOME_MCP_SECURITY_EMAIL_WORKER_ENVIRONMENT=production
HOME_MCP_SECURITY_DELIVERY_DATABASE=/security/delivery.sqlite3
HOME_MCP_SECURITY_DELIVERY_KEY_FILE=/run/secrets/home-mcp-delivery-key
HOME_MCP_SECURITY_DELIVERY_RECIPIENTS_FILE=/run/secrets/home-mcp-delivery-recipients.json
HOME_MCP_SECURITY_EMAIL_PROVIDER=home_mcp_server.security.agentmail_delivery:create_agentmail_email_provider
HOME_MCP_AGENTMAIL_INBOX_ID=login-sender@example.invalid
HOME_MCP_AGENTMAIL_API_KEY_FILE=/run/secrets/home-mcp-agentmail-api-key
HOME_MCP_AGENTMAIL_TIMEOUT_SECONDS=10
HOME_MCP_SECURITY_EMAIL_WORKER_CONCURRENCY=1
HOME_MCP_SECURITY_EMAIL_WORKER_POLL_SECONDS=1
HOME_MCP_SECURITY_EMAIL_WORKER_STALE_SECONDS=120
```

The worker must not receive or mount `HOME_MCP_SECURITY_DATABASE`,
`HOME_MCP_SECURITY_POLICY_FILE`, or `HOME_MCP_SECURITY_CONTEXT_KEY_FILE`; its factory
rejects startup if any are present. Its standalone entry point is
`python -m home_mcp_server.security.email_worker`; `--once` processes one bounded
batch. The recipients file is JSON shaped as
`{"recipients":["approved@example.com"]}` and must contain only exact, currently
approved canonical login addresses.

The PWA/MCP process must not receive `HOME_MCP_SECURITY_EMAIL_PROVIDER`, any
`HOME_MCP_AGENTMAIL_*` setting, or the AgentMail key-file mount. Its canonical PWA
factory queues delivery without importing or loading the provider. The PWA and a
non-networked canonical reconciler receive the delivery database/key; only the
reconciler receives canonical state and it explicitly rejects AgentMail credentials.

The reconciler factory is
`home_mcp_server.security.delivery_reconciler:create_delivery_outcome_reconciler`;
its entry point is `python -m home_mcp_server.security.delivery_reconciler`. It
commits an idempotent canonical outcome before acknowledging the delivery row.
Failure/ambiguous/expired/cancelled outcomes invalidate the challenge. A crash before
ack replays the same unique outcome without duplicate audit or authority gain.

The key path must be absolute, a regular file, and mounted without any write bits
(recommended owner-only mode `0400`). The file contains only the complete AgentMail
key and a trailing newline is optional. The key is never placed in ordinary
environment variables, policy JSON, browser storage, command arguments, or logs.

## Deployment credential record

Maintain the actual inbox, owner, key label, creation date, expiry decision, and
rotation history in the ignored deployment record. The values below are synthetic
examples, not evidence of a deployed credential.

- Name: `Example Home Login Codes`
- Inbox/scope: `login-sender@example.invalid` (inbox-scoped)
- Permission whitelist: `message_send` only
- Created: record at provisioning time
- Expiration: Never, pending a rotation-policy decision
- Owner: household administrator
- Current status: consult the ignored deployment record; runtime usability and
  worker-only mounting are not verified by this workstream

## Revocation and rotation procedure

Each action requires the household administrator's approval at execution time:

1. Sign in to the approved AgentMail organization in the AgentMail Console.
2. Select inbox `login-sender@example.invalid`.
3. Create a replacement inbox-scoped bearer key with the `message_send`-only
   whitelist, a distinct rotation name/date, and the approved expiry policy.
4. Copy the one-time value directly into a new owner-only (`0400`) worker secret
   file. Never place it in chat, source, ordinary environment variables, or logs.
5. Restart only the email worker with the replacement secret and verify a single
   approved login delivery plus redacted worker/audit state.
6. Revoke the prior key in AgentMail only after the replacement is verified.
7. If compromise is suspected, stop the worker, revoke the affected key immediately,
   invalidate pending challenges, create a replacement under fresh approval, and
   record the incident and rotation date without secret material.

No key was created, rotated, revoked, deleted, or read, and no email was sent by
this workstream.

## Synthetic member shape for deployment policy

These reserved-domain fixtures and example UUIDs are not deployable identities.
Retain the deployment's existing household, principal, and membership IDs. `tailscale_subject` and
`tailscale_login` must be copied from a trusted ingress observation for each person;
they cannot be inferred from the delivery email and the placeholders below are not
deployable. Relationship text is deliberately not an authorization field.

```json
[
  {
    "principal_id": "00000000-0000-4000-8000-000000000001",
    "membership_id": "00000000-0000-4000-8000-000000000011",
    "login": "admin@example.invalid",
    "tailscale_subject": "<tailscale-stable-subject-for-admin>",
    "tailscale_login": "<tailscale-login-for-admin>",
    "display_name": "Admin",
    "role": "super_admin",
    "session_version": 1,
    "active": true
  },
  {
    "principal_id": "00000000-0000-4000-8000-000000000002",
    "membership_id": "00000000-0000-4000-8000-000000000012",
    "login": "adult@example.invalid",
    "tailscale_subject": "<tailscale-stable-subject-for-adult>",
    "tailscale_login": "<tailscale-login-for-adult>",
    "display_name": "Adult",
    "role": "adult_member",
    "session_version": 1,
    "active": true
  }
]
```

# Canonical security contracts

These contracts describe the authority boundary between the security package,
shared MCP core, Family PWA, and connector adapters. Names are provisional until
implementation review, but competing identity or policy authorities are not
permitted.

## Core value types

```python
class StartupProfile(str, Enum):
    OWNER = "owner"
    FAMILY = "family"

class Action(str, Enum):
    VIEW = "view"
    CREATE = "create"
    UPDATE = "update"
    DELETE = "delete"
    COMPLETE = "complete"
    CONTROL = "control"
    ADMINISTER = "administer"

@dataclass(frozen=True)
class RequestContext:
    startup_profile: StartupProfile
    principal_id: UUID
    household_id: UUID
    membership_id: UUID
    role: str
    session_id: UUID
    client_id: str
    device_id: str | None
    authenticated_at: datetime
    trace_id: str
    policy_version: int

@dataclass(frozen=True)
class ResourceRef:
    household_id: UUID
    resource_type: str
    resource_id: str
    owner_principal_id: UUID | None
    sensitivity: str

@dataclass(frozen=True)
class ToolSecurityDescriptor:
    descriptor_id: str
    descriptor_version: int
    tool_name: str
    action: Action
    operation: str
    resource_type: str
    connector_audience: str
    risk_class: str
    required_auth_freshness: timedelta | None
    target_resolver: TargetResolver

@dataclass(frozen=True)
class AuthorizationDecision:
    allowed: bool
    reason_code: str
    policy_version: int
    matched_rule_id: UUID | None
    operation: str | None
    risk_class: str | None
```

Identifiers returned to callers are opaque. Mutable display names, email addresses,
roles, or client-provided subject identifiers are never substituted for internal
principal, membership, or resource IDs.

## Security kernel

The shared core consumes one canonical service:

```python
class SecurityKernel(Protocol):
    def authenticate(self, evidence: AuthenticationEvidence) -> Principal: ...
    def build_context(
        self,
        *,
        profile: StartupProfile,
        session_token: SecretInput,
        client: ClientEvidence,
        trace_id: str,
    ) -> RequestContext: ...
    def authorize_tool(
        self,
        context: RequestContext,
        descriptor: ToolSecurityDescriptor,
        arguments: Mapping[str, object],
    ) -> AuthorizedToolCall: ...
    def batch_authorize(
        self,
        context: RequestContext,
        tool_name: str,
        resources: tuple[ResourceRef, ...],
    ) -> tuple[AuthorizationDecision, ...]: ...
    def list_authorized_resources(
        self,
        context: RequestContext,
        tool_name: str,
        resources: tuple[ResourceRef, ...],
    ) -> tuple[ResourceRef, ...]: ...
    def audit(self, event: SecurityAuditEvent) -> None: ...
    def revoke(self, command: RevocationCommand) -> RevocationResult: ...
```

`AuthorizedToolCall` contains the immutable context, descriptor, resolved
`ResourceRef`, validated arguments, decision, and connector audience. A connector
must not receive unvalidated raw arguments as its only input.

## Profile gate

The profile gate is evaluated before connector factories and policy rules:

```python
def connector_enabled(profile: StartupProfile, connector: str) -> bool:
    if profile is StartupProfile.FAMILY and connector == "ynab":
        return False
    ...
```

The shared core must not import or construct the owner YNAB implementation on a
family startup path. The dispatcher separately rejects the `ynab_` tool family in
family mode so a cached or forged call cannot reach a connector.

Stable denial reason codes include:

- `profile.connector_disabled`
- `authentication.required`
- `session.expired`
- `session.revoked`
- `membership.inactive`
- `resource.cross_household`
- `authentication.freshness_required`
- `policy.explicit_deny`
- `policy.no_matching_allow`
- `tool.descriptor_missing`
- `tool.target_invalid`

Caller-visible messages remain generic. Detailed, non-secret reason codes are
available to authorized audit viewers.

`ToolSecurityDescriptor.action` and exact `operation` are authoritative. Policy
must match both; a broad `control` grant for one operation cannot authorize another
operation on the same resource. Friendly labels and tool names do not substitute
for the operation key. `readOnlyHint`,
`destructiveHint`, UI labels, a caller-supplied `is_write`, or a model's
classification cannot select or weaken the action. Unknown tools and tools with a
missing, duplicate, or invalid descriptor deny before target resolution or
connector access.

## Family PWA contract

The PWA owns presentation, chat workflow, confirmations, and transport adaptation.
It does not own canonical users, roles, tool allowlists, session validity, or policy.

The PWA supplies trusted transport/session evidence to `SecurityKernel`, receives a
`RequestContext`, and passes that context with every operation. Its UI may hide
unavailable tools but must treat `AuthorizationDecision` as authoritative.

Development identity headers are allowed only in an explicit test/development mode,
bound to loopback or a test client, and must be rejected in production.

Production authentication adds these canonical gateway operations:

```python
async def begin_login(request, email: str) -> LoginChallengeReceipt: ...
async def complete_login(
    request, challenge_id: str, code: str
) -> LoginSession: ...
def write_session_cookie(response, session: LoginSession) -> None: ...
async def logout(request, response) -> None: ...
def authenticate(request) -> Actor: ...
```

`begin_login` always returns the same receipt shape and discloses no registration
status. `complete_login` returns an opaque high-entropy application session token
only after the single-use code succeeds. The PWA must set that token as the
`home_mcp_session` cookie with `Secure`, `HttpOnly`, and `SameSite=Strict`; it must
never expose the token to JavaScript, conversation state, MCP metadata, or logs.
`authenticate` accepts only that cookie after `verify_ingress(request)` has consumed
a fresh trusted-ingress assertion. The session is bound to the assertion's stable
Tailscale subject hash. A cookie from another subject, a raw
`Tailscale-User-Login` header, or a cookie without a fresh assertion always fails.

`write_session_cookie` canonically sets the cookie attributes; the PWA must not set
the token through a weaker path. `logout` is idempotent: it hashes the supplied
cookie, revokes only the exactly matching server-side session, writes a redacted
audit event, and always issues the canonical cookie deletion. Missing, forged,
expired, or already-revoked tokens do not reveal session existence and cannot
revoke another session. The method returns `None`; only unexpected persistence or
audit failure raises.

The PWA may retain operational conversation audit, but security audit events go
through the canonical `AuditSink`. UI confirmation does not replace authorization.

### Trusted Tailscale ingress assertion

Every production HTTP request, including request-code, verify-code, session,
logout, chat, and `/healthz`, carries exactly one
`X-BCGMCP-Ingress-Assertion` string generated by the authenticated ingress proxy.
There is no loopback/container/health exception. Raw Tailscale identity headers are
ignored as authority and must be stripped by the proxy before it adds the canonical
assertion.

The opaque wire format is
`v1.<key-id>.<base64url-canonical-JSON>.<base64url-HMAC>`. Canonical JSON is UTF-8,
sorted, compact, and contains exactly `aud`, `deployment`, `exp`, `host`, `iat`,
`iss`, `login`, `method`, `name`, `nonce`, `origin`, `path`, `profile`, `query`,
`request_id`, and `subject`. `query` is the base64url encoding of the exact raw ASGI
query bytes. HMAC-SHA-256 uses separate signature and stable-binding domain labels.

Method, NFC/strict-percent-decoded path, raw query, IDNA/case-normalized host,
audience `home-family-pwa`, family profile, deployment, issuer, origin, request ID,
Tailscale subject/login/name, issue time, expiry, and nonce are bound. Login is
case-folded; RFC2047 encoded words are rejected rather than decoded. Assertions
default to 15 seconds and cannot exceed 30 seconds. Verification requires
`now < exp`; the assertion is expired at exactly `exp`, without a grace period.
Up to 30 seconds of future-`iat` clock skew is allowed independently and never
extends expiration. Nonce and request-ID hashes are consumed once in canonical SQLite under
`BEGIN IMMEDIATE`; duplicate or unavailable replay state denies with no in-memory
fallback. Assertions issued at or before the most recent restore marker also deny.

Policy members explicitly map `tailscale_subject` and `tailscale_login` to the
canonical principal and delivery `login`; these values are independently unique and
the delivery email is never inferred from the Tailscale login. Challenges and
sessions store only the keyed Tailscale subject binding. Request-code queues email
only when the requested delivery login belongs to the mapped principal; verify-code,
session use, and logout require the same subject binding.

For stdio integration, the PWA obtains a short-lived, audience-bound request-context
envelope from the canonical security kernel and places it in protected request
metadata. The envelope is not a tool argument. The shared dispatcher verifies its
signature or resolves its opaque handle, audience, expiry, unique token ID,
principal/session binding, startup profile, and policy version. A family stdio call
without a valid envelope is denied. Direct possession of the stdio launcher is not
family authorization.

The request-context metadata key is exactly
`com.becatti.bcgmcp/request-context`; its value is a non-empty opaque string with
audience exactly `home-mcp-dispatcher`. The proposal-evidence metadata key is
exactly `com.becatti.bcgmcp/proposal` and is also a non-empty opaque string.

## Connector contract

Connector owners provide:

- tool schema and handler;
- one `ToolSecurityDescriptor` per tool;
- a target resolver that derives a `ResourceRef` from validated arguments and
  trusted connector metadata;
- connector-local scope verification;
- credential ownership metadata via `SecretReference`;
- a classification of sensitive output for audit redaction.

Connector owners do not define household roles, parse login identity, trust caller
IDs in arguments, or bypass the profile gate. Domain-specific permissions remain
policy data evaluated through the canonical engine.

Shared service credentials must be selected only after authorization and must never
be interpreted as the human caller.

## Shared MCP dispatcher contract

For family `tools/list`, shared core requires a verified context and filters
descriptors using it while retaining deterministic ordering. For every family
`tools/call`, including Trello and Todoist calls received directly over stdio, it
must:

1. require a valid `RequestContext` for family requests;
2. find the registered descriptor;
3. validate the closed argument schema;
4. call `authorize_tool`, which resolves and checks the target;
5. emit an authorization audit event;
6. invoke the connector with `AuthorizedToolCall`;
7. emit an outcome audit event;
8. return a safe error on any failure.

Unknown tools and tools without descriptors fail closed. A tool being returned by
`tools/list` never proves that a later call is authorized.

The shared dispatcher accepts a canonical `ContextVerifier`/`SecurityKernel`
dependency rather than trusting PWA policy output. A verified context is carried
separately from tool arguments. The connector receives `AuthorizedToolCall`, not an
untrusted `(tool_name, arguments)` pair.

## Confirmation and proposal contract

A write confirmation approves one immutable proposal, not a general tool or a
caller-provided `is_write` flag.

```python
@dataclass(frozen=True)
class ProposalBinding:
    proposal_id: UUID
    nonce: bytes
    startup_profile: StartupProfile
    principal_id: UUID
    session_id: UUID
    descriptor_id: str
    descriptor_version: int
    tool_name: str
    action: Action
    operation: str
    risk_class: str
    resource: ResourceRef
    normalized_arguments_sha256: str
    policy_version: int
    issued_at: datetime
    expires_at: datetime

class MutationState(str, Enum):
    PROPOSED = "proposed"
    CONFIRMED = "confirmed"
    CLAIMED = "claimed"
    EXECUTING = "executing"
    SUCCEEDED = "succeeded"
    FAILED_BEFORE_EFFECT = "failed_before_effect"
    AMBIGUOUS_AFTER_DISPATCH = "ambiguous_after_dispatch"
    REJECTED = "rejected"
    EXPIRED = "expired"
```

Arguments are normalized using one versioned canonical JSON algorithm: validated
schema values only, deterministic object-key ordering, deterministic number and
Unicode representation, and no transport-only metadata. The normalized bytes are
hashed with SHA-256. The normalization algorithm version is part of the descriptor
or proposal format version.

The server persists the proposal binding in the security-owned SQLite database. A
proposal response carries only its opaque ID; explicit confirmation atomically
changes it from `proposed` to `confirmed` and returns opaque evidence. The PWA never
claims the canonical proposal. The shared dispatcher loads the binding and
requires the same active principal and session, unexpired proposal, unchanged
descriptor/action/operation/risk class, matching normalized arguments and resolved
resource, and the same current policy version. It re-authorizes immediately before
an atomic transition from `confirmed` to `claimed`.

Only one worker can claim a proposal. A claimed, expired, rejected, or terminal
proposal cannot be replayed. A new session, different principal, changed tool,
changed arguments, changed target, changed policy, or changed descriptor requires a
new proposal and confirmation.

`claimed` means the confirmation was consumed but connector dispatch has not begun.
`executing` is recorded immediately before invoking the connector. `succeeded`
requires an affirmative connector result. `failed_before_effect` is used only when
the system knows no external effect occurred. A connector or upstream `isError`
response alone does not prove that; without an explicit no-effect assertion it is
`ambiguous_after_dispatch`. Timeout, disconnect, or any other unknown result after
dispatch is also ambiguous; the system warns the caller and does not retry
automatically.

## Secret-reference contract

```python
@dataclass(frozen=True)
class SecretReference:
    provider: str
    opaque_id: str
    version: int
    owner_principal_id: UUID | None
    service_account_id: UUID | None
```

Only a secret-store adapter can resolve a `SecretReference`, and resolution occurs
inside the connector boundary after authorization. Secret values cannot be
serialized, logged, compared in policy data, or returned from public interfaces.

## Audit contract

`AuditSink.append` accepts structured metadata with an explicit redaction policy.
Failure to record a required security decision prevents a protected operation from
executing. Outcome-audit failure after an irreversible external mutation is reported
as an operational incident and never triggers an automatic retry.

Mutation audit records use the proposal ID and state machine. At minimum they
record proposal creation, confirmation acceptance/rejection, atomic claim,
execution start, and exactly one known terminal state when determinable. They store
argument and result digests/classifications, not raw sensitive values. If the final
effect cannot be determined, the durable state remains
`ambiguous_after_dispatch` until reconciled by an explicit connector-specific
process.

## Production factory and persistence contract

Both adapters are supplied by the canonical security package:

- `HOME_MCP_SECURITY_FACTORY=home_mcp_server.security.factories:create_mcp_security_runtime`
- `HOME_PWA_SECURITY_FACTORY=home_mcp_server.security.factories:create_pwa_security_gateway`

Production also requires absolute paths in `HOME_MCP_SECURITY_DATABASE`,
`HOME_MCP_SECURITY_POLICY_FILE`, and `HOME_MCP_SECURITY_CONTEXT_KEY_FILE`. The PWA
and MCP child mount the same database and key files. The context key file contains
at least 32 bytes and is mounted read-only; it is never stored in policy JSON or
the database. Optional bounded settings are
`HOME_MCP_SECURITY_CONTEXT_TTL_SECONDS` (default 300, maximum 900),
`HOME_MCP_SECURITY_SESSION_DAYS` (default 30), and
`HOME_MCP_SECURITY_IDLE_DAYS` (default 7).

Trusted ingress additionally requires
`HOME_MCP_SECURITY_INGRESS_KEYRING_FILE`, `HOME_MCP_SECURITY_DEPLOYMENT_ID`,
`HOME_MCP_SECURITY_INGRESS_ISSUER`, and `HOME_MCP_SECURITY_INGRESS_ORIGIN`.
The absolute key-ring file is read-only JSON with `active_key_id`, a base64url
`binding_key`, and a `keys` map of key IDs to base64url signing keys. Every key is
at least 32 random bytes; PWA startup rejects reuse of the context or delivery key.
Routine signing rotation adds a new verifier key, changes `active_key_id`, retains
the prior key for at least 60 seconds, then removes it. The stable binding key is
rotated only with explicit session/challenge invalidation.

The PWA also requires the distinct absolute
`HOME_MCP_SECURITY_DELIVERY_DATABASE` and read-only
`HOME_MCP_SECURITY_DELIVERY_KEY_FILE`. `begin_login` writes the canonical challenge,
then a purpose-specific delivery job, and returns without awaiting external I/O.
Login completion requires the delivery job to be `succeeded`; a missing job or
cross-database enqueue crash can only invalidate/deny the challenge.
The delivery key must be independently generated and byte-distinct from the
canonical context key; factory startup rejects accidental key reuse.

The outbound worker loads only the delivery database/key, a delivery-only approved
recipient directory, and `HOME_MCP_SECURITY_EMAIL_PROVIDER=module:function`. It
rejects canonical database, policy, and context-key settings. The delivery database
contains no canonical identity, membership, session, policy, proposal, or audit
tables. Missing providers and providers not marked production-ready fail worker
startup. The bundled synthetic provider is accepted only in development/test and
must never be configured in production. The approved production implementation is
`home_mcp_server.security.agentmail_delivery:create_agentmail_email_provider`.
Its fixed inbox, official API evidence, least-privilege key requirements, exact
environment settings, and deployment-member IDs are recorded in
`docs/security/agentmail-email-provider.md`.

Neither production factory has a development fallback. The MCP factory accepts
`expected_profile`, the server-owned descriptor `registry`, and absolute
`database_path`, and returns the shared runtime's `FamilySecurityDependencies`.
The returned kernel retains that exact registry object. Startup fails if canonical
policy descriptors differ from the server registry or contain YNAB.

### Offline store bootstrap

Network-disabled activation initializes the two security-owned databases through
`home_mcp_server.security.bootstrap:initialize_security_stores_from_environment`
or the equivalent CLI `python -m home_mcp_server.security.bootstrap`. It requires
only these existing inputs:

- `HOME_MCP_SECURITY_DATABASE`
- `HOME_MCP_SECURITY_DELIVERY_DATABASE`
- `HOME_MCP_SECURITY_POLICY_FILE`
- `HOME_MCP_SECURITY_CONTEXT_KEY_FILE`
- `HOME_MCP_SECURITY_DELIVERY_KEY_FILE`

The lower-level `initialize_security_stores(...)` function accepts those five
absolute paths explicitly and returns only the canonical schema version, delivery
schema version, and policy version. The bootstrap module does not construct the
PWA gateway, load an ingress key ring, read AgentMail/provider configuration,
create a session, start an HTTP adapter, or perform network I/O. Canonical and
delivery databases must be separate files and their keys must be byte-distinct.

Each database migration chain is transactional and guarded by a per-database
cross-process file lock. Concurrent or repeated bootstrap calls are idempotent.
Policy seeding retains the canonical `BEGIN IMMEDIATE`, monotonic-version, stable
rule-identity, role/session-revocation, and rollback semantics. A future schema,
missing migration, incomplete schema/history, foreign-key violation, or failed
SQLite integrity check fails closed. The two files cannot share one SQLite
transaction; if a process stops after one file completes, rerunning the same
bootstrap safely completes or revalidates both before activation publishes them.

## Migration contract

Security migrations are ordered, transactional, idempotent where practical, and
recorded in a schema-version table. Fresh databases apply the complete chain.
Version-1 databases apply `0002_membership_roles.sql`, which rebuilds SQLite's
membership `CHECK` constraint to add `child_member` and `guest` while preserving
membership IDs and dependent sessions; foreign keys are verified before policy
seeding continues. Version-2 databases apply `0003_policy_rule_identity.sql`.
A policy-rule UUID is the stable logical identity across policy revisions, while
the stored occurrence is identified by `(household_id, policy_version, id)`. This
keeps historical snapshots and permits the same stable ID in a later version.
Versions are monotonic and snapshot content is immutable: a downgrade or changed
content under an already-current version fails before any seed mutation.

Version-3 databases apply `0004_email_delivery_outbox.sql`. Version-4 databases
then apply `0005_delivery_isolation_and_restore.sql`, which invalidates every
pre-isolation unconsumed code, cancels the legacy canonical outbox, and adds
idempotent delivery-outcome and staged-restore markers. New delivery work lives in
the separate versioned delivery database under `delivery_migrations/`.

The delivery database stores a keyed recipient reference, never the plaintext
address or OTP. OTPs, recipient references, claims, and idempotency keys derive
from a purpose-specific delivery key with separate domain labels. The canonical
context key independently hashes the OTP verifier; the delivery key cannot produce
session hashes, context envelopes, proposal evidence, or a valid canonical OTP
verifier. Delivery claims are single-attempt; stale claimed/executing work becomes
failed-before-effect/ambiguous and is never automatically retried.

Canonical outcome reconciliation runs without AgentMail credentials through
`home_mcp_server.security.delivery_reconciler:create_delivery_outcome_reconciler`
or `python -m home_mcp_server.security.delivery_reconciler`. Commit-before-ack and
the unique delivery ID make crash replay idempotent. A delivery outcome can only
retain or remove challenge authority; it cannot create a session.

Offline restores must run `python -m home_mcp_server.security.restore_sanitize`
against staged canonical and delivery databases before publication. The command
migrates the complete chain and uses one attached rollback-journal transaction to
revoke every active session, invalidate every unconsumed challenge (including a
succeeded-but-unconsumed OTP), cancel all nonterminal legacy/delivery work, and
write matching restore reason/marker records plus a redacted canonical audit event.
The files must be distinct, offline, and in the same staged directory/filesystem;
an unsuccessful command means neither staged file may be published.

Version-5 databases apply `0006_trusted_ingress.sql`. It revokes every pre-binding
session, invalidates every pre-binding unconsumed challenge, adds ingress subject
hashes to new challenges/sessions, and creates durable nonce/request-ID replay state.

Policy reseeding runs under one `BEGIN IMMEDIATE` transaction. Modified and removed
rules affect only the new snapshot; a malformed or conflicting snapshot rolls back
the household version, rules, session changes, and all other seed mutations. A
successful policy-version change monotonically increments active membership session
versions and revokes active sessions with `policy_version_changed`, so new policy
grants cannot be acquired through an authentication performed under the prior
snapshot. Existing proposals and audit records remain intact, but stale proposals
cannot dispatch because claim rechecks the current policy version.

Bootstrap must not infer administrative identity from the first network request.

## Candidate privacy regression check

Run `python -m unittest tests.security.test_privacy` before review or image builds.
It scans security-owned source, docs, and fixtures for email addresses outside
reserved example/test domains. To also detect household names, actual Tailscale
labels, addresses, and identifiers, maintain one private value per line in the
already-ignored `.mcp-auth/security-privacy-denylist.txt`. This local input must
never be committed or copied into test fixtures. Failures report only file names
and reason categories, never the matching private value. Set
`HOME_MCP_SECURITY_PRIVACY_REQUIRE_DENYLIST=1` when a local release check must
require that file. Without it, the automated domain scan still runs but cannot
identify arbitrary personal names or labels. Public wire-protocol namespace keys
remain unchanged; use full private identities in the deny-list rather than a
substring of a published protocol namespace.

## Task ownership metadata and exact collection scopes

The canonical factories expose immutable `kernel.person_labels`, parsed from the
existing policy file's `person_labels: [{label, principal_id: UUID | null}]` list.
It exports `known_labels`, `label_for_principal(UUID)`, and
`owner_for_person_labels(Iterable[str])`. The latter resolves only a single known,
non-null person binding; missing/mixed/unknown labels return `None`. The domain
classifies facts using the complete known-person directory, including people who
cannot log in. Core drops unresolved tasks before canonical per-item authorization.
Metadata itself grants no access.

`ResourceRef` appends optional `collection_id`. `PolicyRule` appends optional
`collection_id` and `ownership_scope: OwnershipScope` (`ANY`/`SELF`, JSON `any`/`self`).
Specified collections match exactly; `self` requires a non-null actual resource
owner equal to the verified principal. All existing policy checks and denial
precedence remain authoritative. The exact runtime registry gate is unchanged.

For VIEW catalog parity, descriptor JSON may declare `target_scope=self_collection`,
an exact `collection_id`, and matching `resource_id=collection:<id>`. This virtual
target is an own-filtered view, never authorization of returned tasks. Core must
batch-authorize every trusted domain-resolved task resource under the same list
descriptor before text/structured/metadata projection. No project snapshot grant
or named-user visibility policy is inferred from this capability.

Schema 7 stores all new rule/directory fields with immutable policy snapshots;
same-version drift fails and upgrades use existing session invalidation. The full
resource digest binds owner/collection during durable proposal claim. See
`task-read-scope-proposal.md` for the shared enforcement seam and release gates.

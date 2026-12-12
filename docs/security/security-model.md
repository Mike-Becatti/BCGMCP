# Home MCP security model

Status: initial canonical cross-cutting model and isolated security kernel implemented.
Connector-specific permissions and
Family PWA presentation are deliberately outside this document.

## Security objectives

The Home MCP security layer must provide one stable identity for each household
member, authenticate that identity, create an immutable request context, authorize
every tool call on the server, isolate connector credentials, support immediate
revocation, and retain privacy-preserving audit evidence for 30 days.

The security layer is the authority. UIs and connectors consume its decisions; they
must not define competing roles, user allowlists, or bypass rules.

## Hard invariants

1. Default deny. Missing identity, membership, descriptor, target, policy, or
   configuration produces a denial.
2. Caller identity comes from an authenticated session. A tool argument, model
   message, connector response, forwarded header, or display name cannot select or
   override the caller.
3. Every tool call is authorized server-side after resolving its actual target.
   Filtering `tools/list` is only a usability feature.
   Family calls without a verified `RequestContext` are denied at the shared
   dispatcher even when they arrive over a local stdio pipe. PWA-only enforcement
   is not an authorization boundary.
4. Household boundaries are checked before role or per-person grants.
5. `administer` is separate from operational actions and does not imply access to
   every sensitive resource.
6. Startup profile restrictions are evaluated before all roles and overrides.
7. The `family` startup profile has complete YNAB absence: it does not read YNAB
   credentials or scope, instantiate or import an operational YNAB connector,
   advertise `ynab_*` tools, or dispatch `ynab_*` calls. No role can override this.
8. Secrets never appear in Git, database rows, tool output, error details, or audit
   details. Persistent records contain opaque secret references only.
9. Authorization and audit failures fail closed for protected operations.
10. Revocation and material role changes invalidate existing sessions immediately.

## Trust boundaries

The service is reachable only through the authenticated Tailscale ingress proxy.
TLS is still required. Network admission reduces exposure but is not a substitute
for application authentication or authorization.

The principal trust boundaries are:

- browser or MCP client to authenticated ingress;
- ingress to canonical identity/session service;
- MCP dispatcher to policy engine;
- policy engine to connector adapter;
- connector adapter to external service;
- application to secret store and audit store;
- source repository and CI to deployed artifact.

Only the explicitly configured ingress proxy may issue the dedicated signed
request assertion. Raw `Tailscale-User-Login` and name headers are ignored. Missing,
forged, stale, replayed, or direct-container assertions are denied before identity,
session, or tool logic.
Assertions expire at exactly `exp` (15 seconds by default); future-issued-time
clock-skew tolerance never extends that deadline, including cached verification
within a request.

## Identity and membership

Every human receives an immutable internal `principal_id`. Login email addresses
are identities linked to that principal, not authorization keys. Changing an email
requires a controlled relink and never creates or merges a principal implicitly.

Initial household roles are:

- `super_admin`: security, identity, policy, credential, and operational authority;
- `household_manager`: broad operational authority without security administration;
- `adult_member`: ordinary adult defaults refined by resource grants;
- `teen_member`: conservative defaults refined by guardian-approved grants;
- `child_member`: child-safe defaults with explicit guardian grants;
- `guest`: time-bounded, minimal household access;
- `service_account`: nonhuman identity with exact grants and no human role inheritance.

Roles provide defaults. Versioned per-principal allow and deny overrides provide
exceptions. Connector-specific resource grants are intentionally deferred.

## Passwordless authentication

The intended user experience is a one-time code sent to a preapproved email
address. A managed passwordless OIDC provider is preferred when it can provide the
same experience, but the security layer depends on a provider interface rather
than a vendor-specific identity.

The production adapter establishes an application session only after a one-time
code for the canonical email mapped from a verified Tailscale subject is verified.
It returns an opaque random session token;
the PWA stores it only in a `Secure`, `HttpOnly`, `SameSite=Strict` cookie. The
server stores a keyed hash, rechecks principal/membership/session versions on every
request, and requires each request's signed ingress subject hash to match the
challenge/session binding. A delivery worker holding an OTP, a raw Tailscale header,
or a stolen cookie cannot mint or use a session without a fresh assertion for the
same mapped subject.

Email delivery is provider-neutral. Production startup fails closed without an
explicit production-ready provider. The package includes only an in-memory
synthetic provider for tests; selection and credentials for a real delivery vendor
remain a deployment decision.

Requirements:

- no public self-registration;
- cryptographically random, single-use codes stored only as hashes;
- ten-minute code lifetime;
- five verification attempts per challenge;
- resend cooldown and per-identity/source rate limits;
- responses that do not disclose whether an email is registered;
- issuing a new challenge invalidates the preceding challenge;
- successful and failed attempts are audited;
- authorization-code flows use state, PKCE, exact redirect matching, issuer
  validation, and audience-bound access tokens where applicable.

Because the household has one super-admin and no two-person approval requirement,
the super-admin must have an offline, single-use break-glass recovery method.

## Sessions

Session duration is configurable. The provisional baseline is:

- five-minute dispatcher context envelope;
- 30-day maximum remembered-device session;
- seven-day idle expiration;
- 12-hour non-remembered or shared-device session;
- fresh authentication for identity, role, policy, recovery, credential, or
  cross-user permission changes.

Persistent session tokens are stored as hashes. A session records principal,
household membership, client and device label, authentication time, creation and
last-use times, absolute and idle expiry, session version, and revocation state.

Memberships carry a monotonically increasing `session_version`. Disabling a
membership, recovering an account, changing its login identity, or making a
security-sensitive role change increments that version so older sessions fail.

## Authorization

Authorization evaluates this tuple:

`principal + household + startup profile + resource + action + exact operation + request context`

The generic action vocabulary is:

- `view`
- `create`
- `update`
- `delete`
- `complete`
- `control`
- `administer`

Decision precedence is:

1. invalid startup profile or hard profile restriction: deny;
2. unauthenticated, disabled, expired, or revoked caller: deny;
3. inactive household membership or cross-household target: deny;
4. system hard restriction or authentication-freshness failure: deny;
5. explicit per-principal denial: deny;
6. explicit, active per-principal grant: allow;
7. matching role baseline: allow;
8. otherwise: deny.

Each tool registers a server-owned security descriptor containing its generic
action, exact operation key, risk class, resource type, target resolver contract,
sensitivity, connector audience, and authentication-freshness requirement. Tool arguments are schema-validated,
then the target is resolved server-side before authorization.

`ToolSecurityDescriptor.action` and `operation` are canonical. Policy must match
the exact operation; a `light.turn_on` grant does not imply `light.turn_off` even
though both use the generic `control` action. MCP annotations such as
`readOnlyHint`, presentation labels, and caller-supplied fields such as `is_write`
are advisory or untrusted and never select the authorization rule. A missing or
unknown descriptor denies the call.

The dispatcher enforces the decision before connector execution. The connector
also validates that the target belongs to its configured scope. This defense in
depth prevents a connector bug from becoming an authorization bypass.

Mutations requiring human confirmation use a server-minted proposal. Approval is
bound to the principal and session, descriptor identity and version, resolved
resource, canonical normalized arguments, policy version, expiry, and a unique
nonce, including exact operation and risk class. The proposal is explicitly
confirmed, then atomically claimed once by the dispatcher; authorization is re-evaluated
immediately before dispatch. Any changed binding or policy requires a new proposal.

Mutation outcome records distinguish `proposed`, `confirmed`, `claimed`, `executing`, `succeeded`,
`failed_before_effect`, and `ambiguous_after_dispatch`. An ambiguous outcome is
never retried automatically.

## Startup profiles

`owner` and `family` are explicit startup profiles. Profile selection happens
before connector settings are read and before the tool catalog is constructed.
Missing, invalid, or ambiguous profile configuration fails closed.

The owner profile may preserve current personal connector behavior. The family
profile must be safe even when YNAB-related environment variables or files exist.
Clearing an environment variable in a launcher is defense in depth, not the
primary boundary.

`startup_profile` is immutable in `RequestContext`. It cannot be changed by tool
arguments, policy overrides, UI state, or connector output.

## Credential isolation

Connector accounts belong to a named principal or a service account. The canonical
database stores only an opaque `SecretReference`, connector/account metadata,
version, status, rotation timestamps, and ownership.

There is no automatic fallback from a missing personal credential to another
person's credential. Shared service credentials identify the connector upstream;
they never become the caller identity. Audit records both the actual principal and
the service account used for execution.

## Service accounts

A service account cannot authenticate with an email code, inherit a human role,
invite users, delegate permissions, or impersonate a person. It has a named human
owner, purpose, exact resource/action grants, credential version, expiration or
review date, and independent revocation.

## Audit

Security audit events are retained for 30 days and remain append-only during that
period. Every member may view their own events. The super-admin may view all
household events. Household-manager supervisory access is restricted to lower-role
operational events and excludes secret material and protected content.

Events include actor, membership, session/client/device, startup profile, tool,
connector, action, opaque resource reference, decision and stable reason code,
policy and credential versions, authentication freshness, trace ID, timestamp, and
outcome. Events never include tokens, authorization headers, financial values,
calendar bodies, task notes, or raw connector responses.

Conversation and workflow telemetry owned by a UI may remain separate, but login,
session, policy, revocation, and sensitive-tool decisions use the canonical audit
interface.

## Account lifecycle

- Invitation: the super-admin preapproves the email, household, role, and expiry.
- Activation: the first verified login activates the membership.
- Recovery: controlled identity relink plus global session revocation; super-admin
  break-glass recovery works without the unavailable mailbox.
- Revocation: membership disabled, session version incremented, sessions revoked,
  and owned connector credentials independently revoked as policy requires.
- Role change: policy version incremented and affected sessions re-evaluated or
  revoked.

## Canonical persistence

The security-owned schema contains households, principals, login identities,
memberships, role permissions, permission overrides, sessions, login challenges,
invitations, service accounts, connector accounts, secret references, audit events,
and policy versions. Every household-owned row carries or derives `household_id`.

Schema and migration ownership remains in `home_mcp_server/security/migrations/`.
The persistence implementation must support foreign keys, transactions, uniqueness
of provider subject identities, and atomic challenge/session revocation.

Fresh activation and offline migration use the security-owned bootstrap API rather
than constructing a PWA gateway. That path has no ingress, email-provider, HTTP, or
network dependency; it can only migrate/validate the canonical and delivery stores
and seed canonical policy from explicit local files. Runtime authentication still
requires the full trusted-ingress gateway after activation.

## Deferred decisions

This model intentionally does not decide individual YNAB budgets, Trello columns,
Todoist projects, calendar providers, or Home Assistant entities. Connector owners
define resource resolution and domain behavior through the canonical contracts.

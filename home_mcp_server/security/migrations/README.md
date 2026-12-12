# Security migrations

Security migrations are ordered, transactional schema artifacts owned by the
canonical security package. `0001_security.sql` creates the initial SQLite schema.
`0002_membership_roles.sql` upgrades version-1 databases to accept `child_member`
and `guest` while preserving memberships and dependent sessions. The security store
applies every missing numbered migration in order and verifies the resulting schema
version and foreign keys before seeding policy data.

`0003_policy_rule_identity.sql` makes policy-rule identity version-aware.
`0004_email_delivery_outbox.sql` is the retired version-4 queue retained only for
upgrade compatibility. `0005_delivery_isolation_and_restore.sql` invalidates all
pre-isolation unconsumed codes, cancels the legacy queue, and adds idempotent
delivery-outcome and staged-restore markers. New outbound work uses the independent
`delivery_migrations/` chain and delivery-only database/key.
`0006_trusted_ingress.sql` revokes sessions and codes created before signed-ingress
binding, adds the keyed Tailscale subject binding to challenges/sessions, and creates
durable one-use assertion nonce/request-ID state.

`0007_task_resource_scopes.sql` adds exact collection and self/any ownership rule
selectors, immutable per-policy person-label mappings, and a full resource-binding
digest for durable proposals. Legacy rule scope defaults to `any`; the migration
does not grant new permissions. Person-directory/scope changes require a new
policy version. Pre-v7 proposal history is retained, but its empty legacy resource
digest cannot be claimed. Bootstrap and restore apply and validate the whole
chain through version 7; the separate delivery schema remains version 1.

`0008_prepared_mutations.sql` preserves all previous snapshots while adding
SHARED/ASSIGNED ownership selectors, versioned connector directories, explicit
legacy/prepared proposal kinds, and authenticated encrypted prepared-plan storage.
Bootstrap and staged restore now validate the full chain through schema 8. Legacy
proposal APIs cannot confirm/claim/execute prepared rows. Restore terminalizes
nonterminal proposals and removes encrypted plans in the sanitation transaction.
See `docs/security/prepared-mutations.md` for the exact coordinator and wire seam.

The schema stores passwordless challenge and session hashes, policy metadata,
opaque secret references, redacted audit metadata, and immutable proposal bindings.
It never stores plaintext login codes, session tokens, connector secrets, or raw
sensitive tool arguments/results.

Offline activation invokes
`home_mcp_server.security.bootstrap:initialize_security_stores_from_environment`
(or `python -m home_mcp_server.security.bootstrap`). The initializer applies and
validates this complete canonical chain plus the separate delivery chain under
cross-process migration locks, then seeds policy without constructing operational
session, proposal, ingress, HTTP, or email-provider adapters.

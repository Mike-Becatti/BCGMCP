PRAGMA foreign_keys = ON;
BEGIN IMMEDIATE;

CREATE TABLE IF NOT EXISTS security_schema_versions (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS households (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('active', 'disabled')),
    policy_version INTEGER NOT NULL CHECK (policy_version >= 1),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS principals (
    id TEXT PRIMARY KEY,
    principal_type TEXT NOT NULL CHECK (principal_type IN ('human', 'service')),
    display_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'disabled')),
    created_at TEXT NOT NULL,
    disabled_at TEXT
);

CREATE TABLE IF NOT EXISTS login_identities (
    id TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    provider_subject TEXT NOT NULL,
    normalized_email TEXT,
    verified_at TEXT,
    status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'disabled')),
    UNIQUE(provider, provider_subject)
);

CREATE TABLE IF NOT EXISTS memberships (
    id TEXT PRIMARY KEY,
    household_id TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE,
    principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN (
        'super_admin', 'household_manager', 'adult_member', 'teen_member',
        'child_member', 'guest', 'service_account'
    )),
    status TEXT NOT NULL CHECK (status IN ('invited', 'active', 'disabled')),
    session_version INTEGER NOT NULL DEFAULT 1 CHECK (session_version >= 1),
    created_at TEXT NOT NULL,
    disabled_at TEXT,
    UNIQUE(household_id, principal_id)
);

CREATE TABLE IF NOT EXISTS policy_versions (
    household_id TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE,
    version INTEGER NOT NULL CHECK (version >= 1),
    created_at TEXT NOT NULL,
    created_by_principal_id TEXT REFERENCES principals(id),
    PRIMARY KEY(household_id, version)
);

CREATE TABLE IF NOT EXISTS role_permissions (
    id TEXT PRIMARY KEY,
    household_id TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE,
    policy_version INTEGER NOT NULL,
    role TEXT NOT NULL,
    effect TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
    action TEXT NOT NULL,
    exact_operation TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    expires_at TEXT,
    FOREIGN KEY(household_id, policy_version)
        REFERENCES policy_versions(household_id, version) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS permission_overrides (
    id TEXT PRIMARY KEY,
    household_id TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE,
    policy_version INTEGER NOT NULL,
    principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    effect TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
    action TEXT NOT NULL,
    exact_operation TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    expires_at TEXT,
    granted_by_principal_id TEXT NOT NULL REFERENCES principals(id),
    created_at TEXT NOT NULL,
    FOREIGN KEY(household_id, policy_version)
        REFERENCES policy_versions(household_id, version) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    membership_id TEXT NOT NULL REFERENCES memberships(id) ON DELETE CASCADE,
    token_hash BLOB NOT NULL UNIQUE,
    client_id TEXT NOT NULL,
    device_id TEXT,
    authenticated_at TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_used_at TEXT NOT NULL,
    idle_expires_at TEXT NOT NULL,
    absolute_expires_at TEXT NOT NULL,
    session_version INTEGER NOT NULL CHECK (session_version >= 1),
    revoked_at TEXT,
    revocation_reason TEXT
);

CREATE TABLE IF NOT EXISTS login_challenges (
    id TEXT PRIMARY KEY,
    login_identity_id TEXT REFERENCES login_identities(id) ON DELETE CASCADE,
    lookup_hash BLOB NOT NULL,
    code_hash BLOB NOT NULL,
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    max_attempts INTEGER NOT NULL CHECK (max_attempts > 0),
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed_at TEXT,
    invalidated_at TEXT,
    source_hash BLOB
);

CREATE TABLE IF NOT EXISTS invitations (
    id TEXT PRIMARY KEY,
    household_id TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE,
    normalized_email TEXT NOT NULL,
    intended_role TEXT NOT NULL,
    token_hash BLOB NOT NULL UNIQUE,
    invited_by_principal_id TEXT NOT NULL REFERENCES principals(id),
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    accepted_at TEXT,
    invalidated_at TEXT
);

CREATE TABLE IF NOT EXISTS service_accounts (
    principal_id TEXT PRIMARY KEY REFERENCES principals(id) ON DELETE CASCADE,
    household_id TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE,
    owner_principal_id TEXT NOT NULL REFERENCES principals(id),
    purpose TEXT NOT NULL,
    review_at TEXT NOT NULL,
    expires_at TEXT,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS connector_accounts (
    id TEXT PRIMARY KEY,
    household_id TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE,
    connector_type TEXT NOT NULL,
    owner_principal_id TEXT REFERENCES principals(id),
    service_account_id TEXT REFERENCES service_accounts(principal_id),
    external_subject TEXT,
    status TEXT NOT NULL CHECK (status IN ('pending', 'active', 'revoked')),
    created_at TEXT NOT NULL,
    CHECK ((owner_principal_id IS NULL) <> (service_account_id IS NULL))
);

CREATE TABLE IF NOT EXISTS secret_references (
    id TEXT PRIMARY KEY,
    connector_account_id TEXT NOT NULL REFERENCES connector_accounts(id) ON DELETE CASCADE,
    provider TEXT NOT NULL,
    opaque_id TEXT NOT NULL,
    secret_version INTEGER NOT NULL CHECK (secret_version >= 1),
    created_at TEXT NOT NULL,
    rotated_at TEXT,
    revoked_at TEXT,
    UNIQUE(provider, opaque_id, secret_version)
);

CREATE TABLE IF NOT EXISTS tool_descriptors (
    descriptor_id TEXT PRIMARY KEY,
    descriptor_version INTEGER NOT NULL CHECK (descriptor_version >= 1),
    tool_name TEXT NOT NULL UNIQUE,
    action TEXT NOT NULL,
    exact_operation TEXT NOT NULL,
    risk_class TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    static_resource_id TEXT,
    connector_audience TEXT NOT NULL,
    active INTEGER NOT NULL CHECK (active IN (0, 1)),
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mutation_proposals (
    id TEXT PRIMARY KEY,
    household_id TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE,
    principal_id TEXT NOT NULL REFERENCES principals(id),
    session_id TEXT NOT NULL REFERENCES sessions(id),
    startup_profile TEXT NOT NULL CHECK (startup_profile IN ('owner', 'family')),
    nonce_hash BLOB NOT NULL,
    normalization_version TEXT NOT NULL,
    descriptor_id TEXT NOT NULL,
    descriptor_version INTEGER NOT NULL CHECK (descriptor_version >= 1),
    tool_name TEXT NOT NULL,
    action TEXT NOT NULL,
    exact_operation TEXT NOT NULL,
    risk_class TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    normalized_arguments_sha256 TEXT NOT NULL,
    policy_version INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN (
        'proposed', 'confirmed', 'claimed', 'executing', 'succeeded', 'failed_before_effect',
        'ambiguous_after_dispatch', 'rejected', 'expired'
    )),
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    record_version INTEGER NOT NULL DEFAULT 1 CHECK (record_version >= 1)
);

CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    household_id TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE,
    principal_id TEXT REFERENCES principals(id),
    session_id TEXT REFERENCES sessions(id),
    startup_profile TEXT NOT NULL,
    trace_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    tool_name TEXT,
    action TEXT,
    exact_operation TEXT,
    risk_class TEXT,
    resource_type TEXT,
    resource_id TEXT,
    decision_code TEXT,
    policy_version INTEGER NOT NULL,
    proposal_id TEXT REFERENCES mutation_proposals(id),
    mutation_state TEXT,
    outcome TEXT,
    redacted_metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    purge_after TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_membership_active ON sessions(membership_id, revoked_at, absolute_expires_at);
CREATE INDEX IF NOT EXISTS idx_challenges_lookup ON login_challenges(lookup_hash, expires_at);
CREATE INDEX IF NOT EXISTS idx_audit_household_time ON audit_events(household_id, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_principal_time ON audit_events(principal_id, created_at);
CREATE INDEX IF NOT EXISTS idx_proposals_session_state ON mutation_proposals(session_id, state, expires_at);
CREATE INDEX IF NOT EXISTS idx_descriptors_active_name ON tool_descriptors(active, tool_name);

INSERT OR IGNORE INTO security_schema_versions(version, applied_at)
VALUES (1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));

PRAGMA user_version = 1;
COMMIT;

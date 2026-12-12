PRAGMA foreign_keys = OFF;
BEGIN IMMEDIATE;
CREATE TABLE role_permissions_v8 (
    id TEXT NOT NULL, household_id TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE,
    policy_version INTEGER NOT NULL, role TEXT NOT NULL,
    effect TEXT NOT NULL CHECK(effect IN ('allow','deny')), action TEXT NOT NULL,
    exact_operation TEXT NOT NULL, resource_type TEXT NOT NULL, resource_id TEXT,
    expires_at TEXT, collection_id TEXT,
    ownership_scope TEXT NOT NULL DEFAULT 'any' CHECK(ownership_scope IN ('any','self','shared','assigned')),
    PRIMARY KEY(household_id,policy_version,id),
    FOREIGN KEY(household_id,policy_version) REFERENCES policy_versions(household_id,version) ON DELETE CASCADE
);
INSERT INTO role_permissions_v8 SELECT id,household_id,policy_version,role,effect,action,exact_operation,resource_type,resource_id,expires_at,collection_id,ownership_scope FROM role_permissions;
CREATE TABLE permission_overrides_v8 (
    id TEXT NOT NULL, household_id TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE,
    policy_version INTEGER NOT NULL, principal_id TEXT NOT NULL REFERENCES principals(id) ON DELETE CASCADE,
    effect TEXT NOT NULL CHECK(effect IN ('allow','deny')), action TEXT NOT NULL,
    exact_operation TEXT NOT NULL, resource_type TEXT NOT NULL, resource_id TEXT,
    expires_at TEXT, granted_by_principal_id TEXT NOT NULL REFERENCES principals(id), created_at TEXT NOT NULL,
    collection_id TEXT,
    ownership_scope TEXT NOT NULL DEFAULT 'any' CHECK(ownership_scope IN ('any','self','shared','assigned')),
    PRIMARY KEY(household_id,policy_version,id),
    FOREIGN KEY(household_id,policy_version) REFERENCES policy_versions(household_id,version) ON DELETE CASCADE
);
INSERT INTO permission_overrides_v8 SELECT id,household_id,policy_version,principal_id,effect,action,exact_operation,resource_type,resource_id,expires_at,granted_by_principal_id,created_at,collection_id,ownership_scope FROM permission_overrides;
DROP TABLE role_permissions;
ALTER TABLE role_permissions_v8 RENAME TO role_permissions;
DROP TABLE permission_overrides;
ALTER TABLE permission_overrides_v8 RENAME TO permission_overrides;

CREATE TABLE policy_connector_directories (
    household_id TEXT NOT NULL, policy_version INTEGER NOT NULL,
    connector_audience TEXT NOT NULL, collection_id TEXT NOT NULL,
    directory_json TEXT NOT NULL,
    PRIMARY KEY(household_id,policy_version,connector_audience,collection_id),
    FOREIGN KEY(household_id,policy_version) REFERENCES policy_versions(household_id,version) ON DELETE CASCADE
);
ALTER TABLE mutation_proposals ADD COLUMN proposal_kind TEXT NOT NULL DEFAULT 'legacy'
    CHECK(proposal_kind IN ('legacy','prepared'));
CREATE TABLE prepared_mutation_plans (
    proposal_id TEXT PRIMARY KEY REFERENCES mutation_proposals(id) ON DELETE CASCADE,
    binding_sha256 TEXT NOT NULL,
    nonce BLOB NOT NULL,
    ciphertext BLOB,
    receipt_nonce BLOB,
    receipt_ciphertext BLOB
);
INSERT INTO security_schema_versions(version,applied_at) VALUES(8,strftime('%Y-%m-%dT%H:%M:%fZ','now'));
PRAGMA user_version=8;
COMMIT;
PRAGMA foreign_keys=ON;

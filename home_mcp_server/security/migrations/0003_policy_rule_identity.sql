-- A rule UUID is a stable logical identifier.  Each policy version stores its
-- own immutable occurrence of that rule, so the database identity includes the
-- household and policy version as well as the stable UUID.
PRAGMA foreign_keys = OFF;
BEGIN IMMEDIATE;

CREATE TABLE role_permissions_v3 (
    id TEXT NOT NULL,
    household_id TEXT NOT NULL REFERENCES households(id) ON DELETE CASCADE,
    policy_version INTEGER NOT NULL,
    role TEXT NOT NULL,
    effect TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
    action TEXT NOT NULL,
    exact_operation TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    resource_id TEXT,
    expires_at TEXT,
    PRIMARY KEY(household_id, policy_version, id),
    FOREIGN KEY(household_id, policy_version)
        REFERENCES policy_versions(household_id, version) ON DELETE CASCADE
);

INSERT INTO role_permissions_v3(
    id,household_id,policy_version,role,effect,action,exact_operation,
    resource_type,resource_id,expires_at
)
SELECT
    id,household_id,policy_version,role,effect,action,exact_operation,
    resource_type,resource_id,expires_at
FROM role_permissions;

CREATE TABLE permission_overrides_v3 (
    id TEXT NOT NULL,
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
    PRIMARY KEY(household_id, policy_version, id),
    FOREIGN KEY(household_id, policy_version)
        REFERENCES policy_versions(household_id, version) ON DELETE CASCADE
);

INSERT INTO permission_overrides_v3(
    id,household_id,policy_version,principal_id,effect,action,exact_operation,
    resource_type,resource_id,expires_at,granted_by_principal_id,created_at
)
SELECT
    id,household_id,policy_version,principal_id,effect,action,exact_operation,
    resource_type,resource_id,expires_at,granted_by_principal_id,created_at
FROM permission_overrides;

DROP TABLE role_permissions;
ALTER TABLE role_permissions_v3 RENAME TO role_permissions;
DROP TABLE permission_overrides;
ALTER TABLE permission_overrides_v3 RENAME TO permission_overrides;

INSERT OR IGNORE INTO security_schema_versions(version, applied_at)
VALUES (3, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));

PRAGMA user_version = 3;
COMMIT;
PRAGMA foreign_keys = ON;

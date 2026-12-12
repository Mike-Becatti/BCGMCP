-- Expand household roles without dropping existing memberships or sessions.
-- SQLite requires a table rebuild to change a CHECK constraint.
PRAGMA foreign_keys = OFF;
BEGIN IMMEDIATE;

CREATE TABLE memberships_v2 (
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

INSERT INTO memberships_v2(
    id,household_id,principal_id,role,status,session_version,created_at,disabled_at
)
SELECT
    id,household_id,principal_id,role,status,session_version,created_at,disabled_at
FROM memberships;

DROP TABLE memberships;
ALTER TABLE memberships_v2 RENAME TO memberships;

INSERT OR IGNORE INTO security_schema_versions(version, applied_at)
VALUES (2, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));

PRAGMA user_version = 2;
COMMIT;
PRAGMA foreign_keys = ON;

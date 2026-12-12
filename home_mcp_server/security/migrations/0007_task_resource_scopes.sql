PRAGMA foreign_keys = ON;
BEGIN IMMEDIATE;

ALTER TABLE role_permissions ADD COLUMN collection_id TEXT;
ALTER TABLE role_permissions ADD COLUMN ownership_scope TEXT NOT NULL DEFAULT 'any'
    CHECK (ownership_scope IN ('any', 'self'));
ALTER TABLE permission_overrides ADD COLUMN collection_id TEXT;
ALTER TABLE permission_overrides ADD COLUMN ownership_scope TEXT NOT NULL DEFAULT 'any'
    CHECK (ownership_scope IN ('any', 'self'));
ALTER TABLE mutation_proposals ADD COLUMN resource_binding_sha256 TEXT NOT NULL DEFAULT '';

CREATE TABLE policy_person_labels (
    household_id TEXT NOT NULL,
    policy_version INTEGER NOT NULL,
    label TEXT NOT NULL CHECK (length(label) > 0),
    principal_id TEXT REFERENCES principals(id),
    PRIMARY KEY (household_id, policy_version, label),
    UNIQUE (household_id, policy_version, principal_id),
    FOREIGN KEY (household_id, policy_version)
        REFERENCES policy_versions(household_id, version) ON DELETE CASCADE
);

INSERT INTO security_schema_versions(version, applied_at)
VALUES (7, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
PRAGMA user_version = 7;
COMMIT;

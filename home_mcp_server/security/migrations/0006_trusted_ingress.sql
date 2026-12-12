-- Bind login/session authority to one fresh, replay-protected trusted-ingress
-- assertion. Pre-binding sessions and unconsumed challenges fail closed.
PRAGMA foreign_keys = ON;
BEGIN IMMEDIATE;

ALTER TABLE login_challenges ADD COLUMN ingress_subject_hash BLOB;
ALTER TABLE sessions ADD COLUMN ingress_subject_hash BLOB;

UPDATE sessions
SET revoked_at=COALESCE(revoked_at, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    revocation_reason=CASE
        WHEN revocation_reason IS NULL THEN 'trusted_ingress_binding_added'
        ELSE revocation_reason
    END;

UPDATE login_challenges
SET invalidated_at=COALESCE(invalidated_at, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
WHERE consumed_at IS NULL;

CREATE TABLE IF NOT EXISTS ingress_assertion_nonces (
    nonce_hash BLOB PRIMARY KEY,
    request_id_hash BLOB NOT NULL UNIQUE,
    subject_hash BLOB NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    consumed_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ingress_nonce_expiry
ON ingress_assertion_nonces(expires_at);

INSERT OR IGNORE INTO security_schema_versions(version, applied_at)
VALUES (6, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));

PRAGMA user_version = 6;
COMMIT;

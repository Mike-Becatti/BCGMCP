-- Durable, credential-isolated delivery queue for passwordless login codes.
-- The queue stores no recipient address, OTP, session token, or provider secret.
PRAGMA foreign_keys = ON;
BEGIN IMMEDIATE;

CREATE TABLE IF NOT EXISTS email_delivery_outbox (
    id TEXT PRIMARY KEY,
    challenge_id TEXT NOT NULL UNIQUE
        REFERENCES login_challenges(id) ON DELETE CASCADE,
    state TEXT NOT NULL CHECK (state IN (
        'pending', 'claimed', 'executing', 'succeeded', 'failed_before_effect',
        'ambiguous_after_dispatch', 'expired', 'cancelled'
    )),
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count BETWEEN 0 AND 1),
    claim_token_hash BLOB,
    claimed_at TEXT,
    executing_at TEXT,
    completed_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    record_version INTEGER NOT NULL DEFAULT 1 CHECK (record_version >= 1)
);

CREATE INDEX IF NOT EXISTS idx_email_delivery_pending
ON email_delivery_outbox(state, created_at, expires_at);

INSERT OR IGNORE INTO security_schema_versions(version, applied_at)
VALUES (4, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));

PRAGMA user_version = 4;
COMMIT;

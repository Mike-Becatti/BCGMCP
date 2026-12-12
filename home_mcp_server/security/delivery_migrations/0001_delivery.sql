-- Purpose-specific outbound email delivery state.
-- This database deliberately contains no canonical identity, session, policy,
-- proposal, audit, plaintext recipient, plaintext OTP, or provider credential.
PRAGMA foreign_keys = ON;
BEGIN IMMEDIATE;

CREATE TABLE IF NOT EXISTS delivery_schema_versions (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS email_deliveries (
    id TEXT PRIMARY KEY,
    challenge_id TEXT NOT NULL UNIQUE,
    recipient_ref BLOB NOT NULL,
    state TEXT NOT NULL CHECK (state IN (
        'pending', 'claimed', 'executing', 'succeeded', 'failed_before_effect',
        'ambiguous_after_dispatch', 'expired', 'cancelled'
    )),
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count BETWEEN 0 AND 1),
    claim_token_hash BLOB,
    claimed_at TEXT,
    executing_at TEXT,
    completed_at TEXT,
    outcome_acknowledged_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    record_version INTEGER NOT NULL DEFAULT 1 CHECK (record_version >= 1)
);

CREATE TABLE IF NOT EXISTS delivery_restore_sanitizations (
    marker TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    sanitized_at TEXT NOT NULL,
    cancelled_delivery_count INTEGER NOT NULL CHECK (cancelled_delivery_count >= 0)
);

CREATE INDEX IF NOT EXISTS idx_email_deliveries_pending
ON email_deliveries(state, created_at, expires_at);

CREATE INDEX IF NOT EXISTS idx_email_deliveries_outcome
ON email_deliveries(outcome_acknowledged_at, state, completed_at);

INSERT OR IGNORE INTO delivery_schema_versions(version, applied_at)
VALUES (1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));

PRAGMA user_version = 1;
COMMIT;

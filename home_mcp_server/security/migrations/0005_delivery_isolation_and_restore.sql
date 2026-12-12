-- Retire the canonical-database outbound queue and add idempotent outcome and
-- staged-restore markers. Existing unconsumed codes are invalidated because a
-- version-4 worker may have derived them from the canonical context key.
PRAGMA foreign_keys = ON;
BEGIN IMMEDIATE;

UPDATE login_challenges
SET invalidated_at=COALESCE(invalidated_at, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
WHERE consumed_at IS NULL;

UPDATE email_delivery_outbox
SET state='cancelled',claim_token_hash=NULL,
    completed_at=COALESCE(completed_at, strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at=strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
    record_version=record_version+1
WHERE state IN ('pending','claimed','executing');

CREATE TABLE IF NOT EXISTS email_delivery_outcomes (
    delivery_id TEXT PRIMARY KEY,
    challenge_id TEXT NOT NULL REFERENCES login_challenges(id) ON DELETE CASCADE,
    state TEXT NOT NULL CHECK (state IN (
        'succeeded', 'failed_before_effect', 'ambiguous_after_dispatch',
        'expired', 'cancelled'
    )),
    recorded_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS restore_sanitizations (
    marker TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    sanitized_at TEXT NOT NULL,
    revoked_session_count INTEGER NOT NULL CHECK (revoked_session_count >= 0),
    invalidated_challenge_count INTEGER NOT NULL CHECK (invalidated_challenge_count >= 0),
    cancelled_legacy_delivery_count INTEGER NOT NULL CHECK (cancelled_legacy_delivery_count >= 0)
);

INSERT OR IGNORE INTO security_schema_versions(version, applied_at)
VALUES (5, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));

PRAGMA user_version = 5;
COMMIT;

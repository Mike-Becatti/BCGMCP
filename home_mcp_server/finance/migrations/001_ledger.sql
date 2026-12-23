-- One household, source, plan and currency per private database.
CREATE TABLE source_state (
    household TEXT PRIMARY KEY, singleton INTEGER UNIQUE NOT NULL CHECK(singleton = 1),
    source TEXT NOT NULL, plan TEXT NOT NULL, currency TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0, checkpoint INTEGER, batch_digest TEXT,
    last_success TEXT, stale INTEGER NOT NULL DEFAULT 1 CHECK(stale IN (0, 1))
);
CREATE TABLE imported_entries (
    household TEXT NOT NULL REFERENCES source_state(household),
    entry_id TEXT NOT NULL, posted TEXT NOT NULL, kind TEXT NOT NULL,
    amount INTEGER NOT NULL, parent_id TEXT, original_id TEXT,
    deleted INTEGER NOT NULL CHECK(deleted IN (0, 1)),
    PRIMARY KEY(household, entry_id)
);
CREATE INDEX by_posting ON imported_entries(household, posted);
CREATE TABLE funding_shares (
    household TEXT NOT NULL, entry_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('coverage', 'forecast_use')),
    fund TEXT NOT NULL, amount INTEGER NOT NULL CHECK(amount >= 0),
    PRIMARY KEY(household, entry_id, kind, fund),
    FOREIGN KEY(household, entry_id) REFERENCES imported_entries(household, entry_id)
);
CREATE TABLE periods (
    household TEXT NOT NULL, payday TEXT NOT NULL, next_payday TEXT NOT NULL,
    payroll_id TEXT NOT NULL, adjustments INTEGER NOT NULL, opened_at TEXT NOT NULL,
    PRIMARY KEY(household, payday), UNIQUE(household, payroll_id),
    FOREIGN KEY(household, payroll_id) REFERENCES imported_entries(household, entry_id),
    CHECK(payday < next_payday)
);
CREATE TABLE allocations (
    household TEXT NOT NULL, payday TEXT NOT NULL, kind TEXT NOT NULL,
    fund TEXT NOT NULL, amount INTEGER NOT NULL CHECK(amount >= 0),
    PRIMARY KEY(household, payday, kind, fund),
    FOREIGN KEY(household, payday) REFERENCES periods(household, payday)
);
CREATE TABLE pending_entries (
    household TEXT NOT NULL, pending_id TEXT NOT NULL, payday TEXT NOT NULL,
    purchased TEXT NOT NULL, label TEXT NOT NULL, amount INTEGER NOT NULL CHECK(amount > 0),
    PRIMARY KEY(household, pending_id),
    FOREIGN KEY(household, payday) REFERENCES periods(household, payday)
);
CREATE TABLE matches (
    household TEXT NOT NULL, pending_id TEXT NOT NULL, entry_id TEXT NOT NULL,
    PRIMARY KEY(household, pending_id), UNIQUE(household, entry_id),
    FOREIGN KEY(household, pending_id) REFERENCES pending_entries(household, pending_id),
    FOREIGN KEY(household, entry_id) REFERENCES imported_entries(household, entry_id)
);
CREATE TABLE audit_events (
    household TEXT NOT NULL REFERENCES source_state(household),
    revision INTEGER NOT NULL, occurred_at TEXT NOT NULL, actor TEXT NOT NULL,
    operation TEXT NOT NULL, reference TEXT NOT NULL,
    PRIMARY KEY(household, revision)
);

CREATE TABLE deferred_items (
    household TEXT NOT NULL REFERENCES source_state(household),
    item_id TEXT NOT NULL, added TEXT NOT NULL, label TEXT NOT NULL,
    category TEXT NOT NULL, priority TEXT NOT NULL CHECK(priority IN ('need now','need soon','want')),
    amount INTEGER NOT NULL CHECK(amount > 0), resolved_at TEXT,
    PRIMARY KEY(household,item_id)
);

CREATE TABLE proposals (
    household TEXT NOT NULL REFERENCES source_state(household),
    proposal_id TEXT NOT NULL, actor TEXT NOT NULL, review TEXT NOT NULL,
    PRIMARY KEY(household, proposal_id)
);
CREATE TABLE receipts (
    household TEXT NOT NULL, proposal_id TEXT NOT NULL, result TEXT NOT NULL,
    PRIMARY KEY(household, proposal_id),
    FOREIGN KEY(household, proposal_id) REFERENCES proposals(household, proposal_id)
);
CREATE TABLE statements (
    household TEXT NOT NULL, payday TEXT NOT NULL, revision INTEGER NOT NULL,
    snapshot TEXT NOT NULL, facts_digest TEXT NOT NULL,
    PRIMARY KEY(household, payday),
    FOREIGN KEY(household, payday) REFERENCES periods(household, payday)
);
CREATE TABLE adjustments (
    household TEXT NOT NULL, payday TEXT NOT NULL, revision INTEGER NOT NULL,
    facts_digest TEXT NOT NULL, revised_remainder INTEGER,
    PRIMARY KEY(household, payday, revision),
    FOREIGN KEY(household, payday) REFERENCES statements(household, payday),
    FOREIGN KEY(household, revision) REFERENCES audit_events(household, revision)
);
CREATE TABLE ledger_entries (
    household TEXT NOT NULL, payday TEXT NOT NULL, kind TEXT NOT NULL,
    fund TEXT NOT NULL, amount INTEGER NOT NULL,
    PRIMARY KEY(household, payday, kind, fund),
    FOREIGN KEY(household, payday) REFERENCES statements(household, payday),
    CHECK(kind IN ('goal', 'opening', 'protected', 'used'))
);

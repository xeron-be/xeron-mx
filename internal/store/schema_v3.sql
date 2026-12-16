CREATE TABLE filters (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT    NOT NULL,
    field         TEXT    NOT NULL CHECK (field IN ('from', 'to', 'subject')),
    pattern       TEXT    NOT NULL,
    action        TEXT    NOT NULL CHECK (action IN ('reject', 'quarantine', 'allow')),
    enabled       INTEGER NOT NULL DEFAULT 1,
    priority      INTEGER NOT NULL DEFAULT 100,
    match_count   INTEGER NOT NULL DEFAULT 0,
    last_match_at TEXT,
    created_at    TEXT    NOT NULL
);

CREATE INDEX idx_filters_order ON filters(enabled, priority, id);

ALTER TABLE queue ADD COLUMN quarantined_at TEXT;
ALTER TABLE queue ADD COLUMN quarantine_reason TEXT NOT NULL DEFAULT '';

CREATE INDEX idx_queue_quarantine ON queue(quarantined_at);

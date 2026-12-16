ALTER TABLE queue ADD COLUMN replica_node TEXT NOT NULL DEFAULT '';

CREATE TABLE replicas (
    id           TEXT    PRIMARY KEY,
    origin_node  TEXT    NOT NULL,
    domain_name  TEXT    NOT NULL,
    envelope     TEXT    NOT NULL,
    size_bytes   INTEGER NOT NULL,
    received_at  TEXT    NOT NULL,
    expires_at   TEXT    NOT NULL,
    stored_at    TEXT    NOT NULL,
    checked_at   TEXT
);

CREATE INDEX idx_replicas_origin ON replicas(origin_node, stored_at);

CREATE TABLE replica_promotions (
    id          TEXT PRIMARY KEY,
    origin_node TEXT NOT NULL,
    promoted_at TEXT NOT NULL
);

CREATE INDEX idx_replica_promotions_origin ON replica_promotions(origin_node);

CREATE TABLE usage_daily (
    domain_id      INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    day            TEXT    NOT NULL,
    received       INTEGER NOT NULL DEFAULT 0,
    received_bytes INTEGER NOT NULL DEFAULT 0,
    delivered      INTEGER NOT NULL DEFAULT 0,
    failed         INTEGER NOT NULL DEFAULT 0,
    expired        INTEGER NOT NULL DEFAULT 0,
    sent           INTEGER NOT NULL DEFAULT 0,
    peak_held      INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (domain_id, day)
);

CREATE TABLE domain_status_pages (
    domain_id  INTEGER PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
    token      TEXT    NOT NULL UNIQUE,
    title      TEXT    NOT NULL DEFAULT '',
    show_counts INTEGER NOT NULL DEFAULT 1,
    created_at TEXT    NOT NULL
);

CREATE TABLE domain_flush_tokens (
    domain_id    INTEGER PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
    token_hash   TEXT    NOT NULL UNIQUE,
    prefix       TEXT    NOT NULL,
    created_at   TEXT    NOT NULL,
    last_used_at TEXT
);

CREATE TABLE emergency_domains (
    domain_id  INTEGER PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
    enabled_at TEXT    NOT NULL,
    enabled_by TEXT    NOT NULL DEFAULT ''
);

CREATE TABLE emergency_links (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    domain_id    INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    recipient    TEXT    NOT NULL,
    token_hash   TEXT    NOT NULL UNIQUE,
    created_by   TEXT    NOT NULL DEFAULT '',
    created_at   TEXT    NOT NULL,
    expires_at   TEXT    NOT NULL,
    revoked_at   TEXT,
    last_used_at TEXT,
    views        INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX idx_emergency_links_domain ON emergency_links(domain_id, created_at);

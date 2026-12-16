ALTER TABLE domains ADD COLUMN fallback_hosts TEXT NOT NULL DEFAULT '[]';
ALTER TABLE domains ADD COLUMN probe_interval_seconds INTEGER;
ALTER TABLE domains ADD COLUMN accept_mode TEXT NOT NULL DEFAULT 'always'
    CHECK (accept_mode IN ('always', 'outage'));
ALTER TABLE domains ADD COLUMN verify_recipients INTEGER NOT NULL DEFAULT 0;
ALTER TABLE domains ADD COLUMN mx_hostname TEXT NOT NULL DEFAULT '';
ALTER TABLE domains ADD COLUMN report_to TEXT NOT NULL DEFAULT '[]';
ALTER TABLE primary_status ADD COLUMN failing_since TEXT;

CREATE TABLE outages (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    domain_id      INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    started_at     TEXT    NOT NULL,
    ended_at       TEXT,
    error          TEXT    NOT NULL DEFAULT '',
    report_sent_at TEXT
);

CREATE INDEX idx_outages_domain ON outages(domain_id, started_at);
CREATE INDEX idx_outages_report ON outages(report_sent_at, ended_at);

CREATE TABLE recipient_checks (
    domain_id  INTEGER NOT NULL REFERENCES domains(id) ON DELETE CASCADE,
    address    TEXT    NOT NULL,
    valid      INTEGER NOT NULL,
    checked_at TEXT    NOT NULL,
    PRIMARY KEY (domain_id, address)
);

CREATE TABLE recipient_sources (
    domain_id    INTEGER PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
    provider     TEXT    NOT NULL,
    url          TEXT    NOT NULL,
    username     TEXT    NOT NULL DEFAULT '',
    secret       BLOB,
    last_sync_at TEXT,
    last_error   TEXT    NOT NULL DEFAULT '',
    last_count   INTEGER NOT NULL DEFAULT 0,
    created_at   TEXT    NOT NULL
);

CREATE TABLE webauthn_credentials (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id BLOB    NOT NULL UNIQUE,
    public_key    BLOB    NOT NULL,
    sign_count    INTEGER NOT NULL DEFAULT 0,
    name          TEXT    NOT NULL DEFAULT '',
    created_at    TEXT    NOT NULL,
    last_used_at  TEXT
);

CREATE INDEX idx_webauthn_user ON webauthn_credentials(user_id);

CREATE TABLE node_keys (
    purpose     TEXT PRIMARY KEY,
    selector    TEXT NOT NULL,
    algorithm   TEXT NOT NULL,
    private_key BLOB NOT NULL,
    public_key  TEXT NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 0,
    created_at  TEXT NOT NULL
);

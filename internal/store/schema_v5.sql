CREATE TABLE api_tokens (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT    NOT NULL,
    prefix        TEXT    NOT NULL,
    token_hash    TEXT    NOT NULL UNIQUE,
    role          TEXT    NOT NULL DEFAULT 'viewer' CHECK (role IN ('admin', 'viewer')),
    created_by    INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at    TEXT    NOT NULL,
    expires_at    TEXT,
    last_used_at  TEXT
);

CREATE INDEX idx_api_tokens_hash ON api_tokens(token_hash);

CREATE TABLE webhooks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL,
    url         TEXT    NOT NULL,
    secret      BLOB,
    events      TEXT    NOT NULL DEFAULT '[]',
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT    NOT NULL,
    last_error  TEXT    NOT NULL DEFAULT '',
    last_success_at TEXT
);

CREATE TABLE webhook_deliveries (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    webhook_id      INTEGER NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    event_type      TEXT    NOT NULL,
    payload         TEXT    NOT NULL,
    status          TEXT    NOT NULL DEFAULT 'pending'
                            CHECK (status IN ('pending', 'delivered', 'failed')),
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT    NOT NULL,
    status_code     INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT    NOT NULL DEFAULT '',
    created_at      TEXT    NOT NULL,
    delivered_at    TEXT
);

CREATE INDEX idx_webhook_deliveries_pickup ON webhook_deliveries(status, next_attempt_at);
CREATE INDEX idx_webhook_deliveries_hook   ON webhook_deliveries(webhook_id, id DESC);

CREATE TABLE cluster_nodes (
    node_id       TEXT    PRIMARY KEY,
    advertise_url TEXT    NOT NULL DEFAULT '',
    version       TEXT    NOT NULL DEFAULT '',
    role          TEXT    NOT NULL DEFAULT 'follower' CHECK (role IN ('primary', 'follower')),
    config_hash   TEXT    NOT NULL DEFAULT '',
    queue_pending INTEGER NOT NULL DEFAULT 0,
    queue_bytes   INTEGER NOT NULL DEFAULT 0,
    domains       INTEGER NOT NULL DEFAULT 0,
    first_seen    TEXT    NOT NULL,
    last_seen     TEXT    NOT NULL
);

ALTER TABLE users ADD COLUMN oidc_subject TEXT;
ALTER TABLE users ADD COLUMN oidc_issuer  TEXT;

CREATE UNIQUE INDEX idx_users_oidc ON users(oidc_issuer, oidc_subject)
    WHERE oidc_subject IS NOT NULL;

CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

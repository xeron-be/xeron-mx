CREATE TABLE dkim_keys (
    domain_id   INTEGER PRIMARY KEY REFERENCES domains(id) ON DELETE CASCADE,
    selector    TEXT    NOT NULL,
    algorithm   TEXT    NOT NULL DEFAULT 'rsa' CHECK (algorithm IN ('rsa', 'ed25519')),
    private_key BLOB    NOT NULL,
    public_key  TEXT    NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT    NOT NULL
);

CREATE TABLE routes (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    destination TEXT    NOT NULL UNIQUE,
    mode        TEXT    NOT NULL CHECK (mode IN ('relay', 'direct')),
    relay_host  TEXT    NOT NULL DEFAULT '',
    relay_port  INTEGER NOT NULL DEFAULT 587,
    relay_tls   TEXT    NOT NULL DEFAULT 'starttls'
                        CHECK (relay_tls IN ('none', 'opportunistic', 'starttls', 'tls')),
    relay_username TEXT NOT NULL DEFAULT '',
    relay_password BLOB,
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_at  TEXT    NOT NULL
);

CREATE INDEX idx_routes_destination ON routes(enabled, destination);

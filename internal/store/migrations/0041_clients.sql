-- Machines a person enrolled to report here through netgraph-client, each with
-- the roles the server may run on it (sensor, agent, edge, vpn), and its own
-- credential, kept only as a SHA-256 hash. The machine's own allow-list of
-- roles can narrow these, never widen them. What it last said it runs is
-- reported when it asks for its manifest.
CREATE TABLE clients (
    name           TEXT PRIMARY KEY,
    created        INTEGER NOT NULL,
    roles          TEXT    NOT NULL DEFAULT '[]', -- JSON array
    enroll_hash    BLOB,                          -- the one-time token's hash, NULL once spent
    enroll_expires INTEGER,
    secret_hash    BLOB UNIQUE,                   -- the credential's hash, NULL until it enrolls
    enrolled       INTEGER,
    last_seen      INTEGER,
    version        TEXT    NOT NULL DEFAULT '',
    os             TEXT    NOT NULL DEFAULT '',
    arch           TEXT    NOT NULL DEFAULT '',
    allowed        TEXT    NOT NULL DEFAULT '[]', -- the roles the machine itself allows, as it last said
    running        TEXT    NOT NULL DEFAULT '{}', -- role -> version it runs, as it last said
    vpn_key        TEXT    NOT NULL DEFAULT '',   -- its WireGuard public key, for the vpn role: never a private key
    vpn            TEXT    NOT NULL DEFAULT ''    -- the edge, listener and peer a person connected it to, JSON
);

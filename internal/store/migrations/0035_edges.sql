-- Edges a person enrolled, and the configuration the controller signed for
-- each. The secrets an edge proves itself with are kept only as SHA-256
-- hashes; config holds the signed bundle as served, which carries listener
-- keys and passwords, so it is never archived, exported or logged.
CREATE TABLE edges (
    name              TEXT PRIMARY KEY,
    created           INTEGER NOT NULL,
    enroll_hash       BLOB,               -- the one-time enrollment token's hash, NULL once used
    secret_hash       BLOB,               -- the edge's credential's hash, NULL until it enrolls
    enrolled          INTEGER,
    version           INTEGER NOT NULL DEFAULT 0,
    config            BLOB,               -- the signed bundle (edgeconf.Signed, JSON)
    updated           INTEGER,
    confirmed_version INTEGER NOT NULL DEFAULT 0,
    confirmed_at      INTEGER,
    report            TEXT    NOT NULL DEFAULT '' -- what the edge said when it confirmed, JSON
);

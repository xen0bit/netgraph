-- Sessions a person asked to end, until the edge running them says it did or
-- the request expires: the edge fetches them, signed, and ends each through
-- its protocol. The session's own close, reported by the edge, is the record.
CREATE TABLE edge_kicks (
    id       INTEGER PRIMARY KEY,
    edge     TEXT    NOT NULL,
    session  INTEGER NOT NULL, -- vpn_sessions.id
    boot     TEXT    NOT NULL,
    edge_id  INTEGER NOT NULL, -- the edge's number for the session (vpn_sessions.session)
    opened   INTEGER NOT NULL, -- vpn_sessions.t_start
    created  INTEGER NOT NULL,
    expires  INTEGER NOT NULL
);
CREATE INDEX edge_kicks_edge ON edge_kicks (edge, expires);

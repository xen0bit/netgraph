-- WireGuard peers the controller made for an edge's listener: who each is,
-- the public key and address it holds, and the preshared key both ends
-- share. The peer's private key is handed out once, in its client config,
-- and never stored.
CREATE TABLE wg_peers (
    id         INTEGER PRIMARY KEY,
    edge       TEXT    NOT NULL,
    listener   TEXT    NOT NULL,
    name       TEXT    NOT NULL,
    public_key TEXT    NOT NULL,
    psk        TEXT    NOT NULL DEFAULT '',
    address    TEXT    NOT NULL,          -- the peer's tunnel address, a host prefix
    created    INTEGER NOT NULL,
    UNIQUE (edge, listener, name),
    UNIQUE (edge, listener, address),
    UNIQUE (edge, listener, public_key)
);
CREATE INDEX wg_peers_key ON wg_peers (public_key);

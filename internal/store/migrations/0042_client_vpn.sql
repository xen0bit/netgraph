-- The server's VPN certificate authority, made the first time a client needs
-- a certificate: it signs the certificate a netgraph-client's vpn role
-- authenticates with to a listener that takes certificates (IKEv2, OpenVPN),
-- for a key the client made and keeps. Listeners that take managed clients
-- trust it. One row.
CREATE TABLE vpn_ca (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    cert    TEXT    NOT NULL, -- PEM
    key     TEXT    NOT NULL, -- PEM, PKCS#8
    created INTEGER NOT NULL
);

-- What each client's vpn role authenticates with, on the listener a person
-- connected it to (clients.vpn). A protocol that checks a password the client
-- sends keeps only a bcrypt verifier; one that computes its answer from the
-- secret (MS-CHAPv2, SoftEther's challenge) keeps the secret, as a WireGuard
-- peer's preshared key is kept: random, made for one machine, and gone when
-- it's forgotten. secret_sum is the SHA-256 the client reports holding.
CREATE TABLE client_vpn_creds (
    client     TEXT PRIMARY KEY,
    edge       TEXT    NOT NULL,
    listener   TEXT    NOT NULL,
    protocol   TEXT    NOT NULL,
    secret     TEXT    NOT NULL DEFAULT '',
    verifier   TEXT    NOT NULL DEFAULT '',
    secret_sum TEXT    NOT NULL DEFAULT '',
    cert       TEXT    NOT NULL DEFAULT '', -- PEM, signed by vpn_ca
    key_sum    TEXT    NOT NULL DEFAULT '', -- SHA-256 of the certified public key
    not_after  INTEGER NOT NULL DEFAULT 0,
    updated    INTEGER NOT NULL
);
CREATE INDEX client_vpn_creds_listener ON client_vpn_creds (edge, listener);

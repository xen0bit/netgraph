-- The server's Nebula CA, made the first time a listener that takes managed
-- clients over Nebula needs it: it signs the certificate each client's vpn role
-- holds, for the X25519 key the client made, and the lighthouse trusts it
-- beside its own CA. One row.
CREATE TABLE nebula_ca (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    cert    TEXT    NOT NULL, -- PEM, NEBULA CERTIFICATE
    key     TEXT    NOT NULL, -- PEM, NEBULA ED25519 PRIVATE KEY
    created INTEGER NOT NULL
);

-- A managed client's overlay address on a Nebula listener, which its
-- certificate names; empty for other protocols.
ALTER TABLE client_vpn_creds ADD COLUMN address TEXT NOT NULL DEFAULT '';

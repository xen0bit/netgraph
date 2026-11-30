-- Managed clients' certificates the server took back before they ran out: a
-- forgotten or disconnected machine's, or one for a key it no longer holds.
-- Listeners that take them refuse what this names, from the list the VPN CA
-- signs (vpn_ca.crl). A row goes once its certificate would have expired.
CREATE TABLE vpn_revoked (
    serial    TEXT    PRIMARY KEY, -- hex
    client    TEXT    NOT NULL,
    not_after INTEGER NOT NULL,
    revoked   INTEGER NOT NULL
);

-- The VPN CA's revocation list as last signed (PEM), kept so the bundles that
-- carry it stay the same until what it names changes.
ALTER TABLE vpn_ca ADD COLUMN crl TEXT NOT NULL DEFAULT '';

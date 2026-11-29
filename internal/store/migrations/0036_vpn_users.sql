-- People who may log in to an edge's listeners, kept by the controller. Only
-- a bcrypt verifier is stored, never a password: a listener whose protocol
-- needs the password itself (MS-CHAPv2) can't take its users from here.
CREATE TABLE vpn_users (
    name     TEXT PRIMARY KEY,
    verifier TEXT    NOT NULL,          -- bcrypt
    disabled INTEGER NOT NULL DEFAULT 0,
    created  INTEGER NOT NULL,
    updated  INTEGER NOT NULL
);
CREATE TABLE vpn_user_groups (
    user TEXT NOT NULL,                 -- deleted with its user (store.DeleteVPNUser)
    grp  TEXT NOT NULL,
    PRIMARY KEY (user, grp)
);
-- What a person wrote for an edge, before the server expanded users and
-- groups into it and signed it.
ALTER TABLE edges ADD COLUMN draft BLOB;

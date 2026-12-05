-- The server's own machine: a client row the server makes for itself when it
-- runs roles in-process (internal/local), with a credential minted each boot
-- and kept only as a hash. A person turns its roles on and off as any other
-- machine's; it can't be enrolled or forgotten.
ALTER TABLE clients ADD COLUMN local INTEGER NOT NULL DEFAULT 0;

-- Settings a person changes from the web UI, for what the server itself runs:
-- the interfaces its own sensor captures, its DNS server. A flag, when set,
-- wins over what's here. One JSON value a key.
CREATE TABLE server_settings (
    key     TEXT PRIMARY KEY,
    value   TEXT    NOT NULL,
    updated INTEGER NOT NULL
);

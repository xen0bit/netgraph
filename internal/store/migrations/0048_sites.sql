-- Sites: the networks a person runs, each with its own address space. Two
-- Docker hosts both use 172.17.0.0/16 and two homes may both use
-- 192.168.1.0/24: a site keeps them apart. Site 1 is where everything that
-- came before sites lives, and is never deleted. Ids are never reused, as
-- keys outside site 1 carry them.
CREATE TABLE sites (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    name     TEXT    NOT NULL UNIQUE,
    prefixes TEXT    NOT NULL DEFAULT '[]', -- JSON array of prefixes it owns, beyond its sensors' own
    notes    TEXT    NOT NULL DEFAULT '',
    created  INTEGER NOT NULL
);
INSERT INTO sites (id, name, created) VALUES (1, 'default', 0);

-- A person's statement that a sensor, agent or client (and the roles it runs)
-- is at a site. It may name one that hasn't reported yet, and it beats what
-- the machine suggests.
CREATE TABLE site_assignments (
    kind    TEXT    NOT NULL, -- sensor, agent or client
    name    TEXT    NOT NULL,
    site_id INTEGER NOT NULL,
    PRIMARY KEY (kind, name)
) WITHOUT ROWID;

-- The site each reporter is at now (what its rows are recorded under), and
-- the site it suggested with -site, as it last said.
ALTER TABLE sensors ADD COLUMN site_id INTEGER NOT NULL DEFAULT 1;
ALTER TABLE sensors ADD COLUMN site_hint TEXT NOT NULL DEFAULT '';
ALTER TABLE agents ADD COLUMN site_id INTEGER NOT NULL DEFAULT 1;
ALTER TABLE agents ADD COLUMN site_hint TEXT NOT NULL DEFAULT '';

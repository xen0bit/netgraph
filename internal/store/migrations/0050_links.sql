-- Links: two sensors a person says see the same path (a router and the edge
-- behind it, both ends of a site-to-site tunnel). A connection both record
-- is kept once.
CREATE TABLE sensor_links (
    sensor_a TEXT    NOT NULL,
    sensor_b TEXT    NOT NULL,
    created  INTEGER NOT NULL,
    PRIMARY KEY (sensor_a, sensor_b),
    CHECK (sensor_a < sensor_b)
) WITHOUT ROWID;

-- The connections of linked sensors, for a day: which copies of one
-- connection were seen, and which is kept. ends is a hash of the protocol
-- and both ends, never an address.
CREATE TABLE link_copies (
    flow_key   TEXT    PRIMARY KEY,
    sensor_id  INTEGER NOT NULL,
    ends       TEXT    NOT NULL,
    first_seen INTEGER NOT NULL,
    rank       INTEGER NOT NULL,
    kept       INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX link_copies_ends ON link_copies (ends, first_seen);

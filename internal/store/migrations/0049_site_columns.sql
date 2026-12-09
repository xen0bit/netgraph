-- The site each row was recorded at: the site its sensor was at then. Moving a
-- sensor later never reinterprets what it recorded. A constant default makes
-- each of these instant, whatever the table's size; queries reach these rows by
-- time or device, so a site is a predicate on rows already being read and needs
-- no index.
ALTER TABLE flows ADD COLUMN site_id INTEGER NOT NULL DEFAULT 1;
ALTER TABLE connections ADD COLUMN site_id INTEGER NOT NULL DEFAULT 1;
ALTER TABLE dns ADD COLUMN site_id INTEGER NOT NULL DEFAULT 1;
ALTER TABLE observations ADD COLUMN site_id INTEGER NOT NULL DEFAULT 1;
ALTER TABLE traffic_hourly ADD COLUMN site_id INTEGER NOT NULL DEFAULT 1;
ALTER TABLE traffic_minute ADD COLUMN site_id INTEGER NOT NULL DEFAULT 1;
ALTER TABLE dns_hourly ADD COLUMN site_id INTEGER NOT NULL DEFAULT 1;

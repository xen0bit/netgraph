-- How each role a client runs is doing, as it last said: version, when it
-- started, restarts, and why it last stopped. JSON, by role.
ALTER TABLE clients ADD COLUMN health TEXT NOT NULL DEFAULT '{}';

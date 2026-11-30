-- A sensor or host agent a person forgot: when (unix ms), or 0. The row stays,
-- because what it recorded refers to it; lists leave it out until it reports
-- again, which puts it back.
ALTER TABLE sensors ADD COLUMN forgotten INTEGER NOT NULL DEFAULT 0;
ALTER TABLE agents ADD COLUMN forgotten INTEGER NOT NULL DEFAULT 0;

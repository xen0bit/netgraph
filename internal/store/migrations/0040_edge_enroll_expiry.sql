-- An enrollment token is good for a day: one left lying in a chat or a ticket
-- shouldn't make an edge out of whoever finds it next month. NULL is a token
-- issued before this, which keeps working until it's spent or re-issued.
ALTER TABLE edges ADD COLUMN enroll_expires INTEGER;

-- 1 for the run the server adds after a verification read; nobody started it, so it
-- does not count in the hourly limit of manual runs.
ALTER TABLE jobs ADD COLUMN follow_up BIGINT NOT NULL DEFAULT 0;

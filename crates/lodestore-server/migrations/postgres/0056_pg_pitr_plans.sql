CREATE TABLE pg_pitr_plans (
    job_id TEXT NOT NULL PRIMARY KEY REFERENCES jobs (id) ON DELETE CASCADE,
    plan_json TEXT NOT NULL
);

DELETE FROM pg_facts
WHERE EXISTS (
    SELECT 1 FROM pg_wal_files f
    WHERE f.repository_id = pg_facts.repository_id
      AND f.snapshot_id = pg_facts.snapshot_id
      AND f.kind = 'segment'
      AND f.mtime_ms >= pg_facts.verified_at_ms
) OR EXISTS (
    SELECT 1 FROM pg_backup_ends e
    WHERE e.repository_id = pg_facts.repository_id
      AND e.snapshot_id = pg_facts.snapshot_id
      AND e.stop_time_ms >= pg_facts.verified_at_ms
);
UPDATE pg_streams SET facts_version = facts_version + 1;

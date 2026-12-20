ALTER TABLE pg_wal_files ADD COLUMN page_tli BIGINT;

DELETE FROM pg_wal_files;
DELETE FROM pg_timelines;
DELETE FROM pg_backup_ends;
DELETE FROM pg_facts
WHERE EXISTS (
    SELECT 1 FROM snapshots s
    WHERE s.repository_id = pg_facts.repository_id
      AND s.id = pg_facts.snapshot_id
      AND s.source_type = 'postgres-wal'
);
DELETE FROM pg_windows;
UPDATE pg_streams SET facts_version = facts_version + 1;

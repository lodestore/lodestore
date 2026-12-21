CREATE INDEX pg_wal_files_conflict_idx ON pg_wal_files (host_id, sysid, name, digest);

CREATE TABLE pg_wal_conflicts (
    host_id TEXT NOT NULL,
    sysid TEXT NOT NULL,
    name TEXT,
    dirty BIGINT NOT NULL,
    seq BIGINT NOT NULL,
    checked_at BIGINT NOT NULL,
    PRIMARY KEY (host_id, sysid)
);

INSERT INTO pg_wal_conflicts (host_id, sysid, name, dirty, seq, checked_at)
SELECT f.host_id, f.sysid, MIN(CASE WHEN f.n > 1 THEN f.name END), 0, 0, 0
FROM (
    SELECT host_id, sysid, name, COUNT(DISTINCT digest) AS n
    FROM pg_wal_files
    GROUP BY host_id, sysid, name
) f
GROUP BY f.host_id, f.sysid;

CREATE TABLE pg_wal_files (
    repository_id TEXT NOT NULL REFERENCES repositories (id),
    host_id TEXT NOT NULL,
    sysid TEXT NOT NULL,
    snapshot_id TEXT NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    tli BIGINT NOT NULL,
    segno BIGINT,
    size BIGINT NOT NULL,
    mtime_ms BIGINT NOT NULL,
    digest BYTEA NOT NULL,
    PRIMARY KEY (repository_id, snapshot_id, name)
);

CREATE INDEX pg_wal_files_stream_idx ON pg_wal_files (repository_id, host_id, sysid, tli, segno);

CREATE TABLE pg_timelines (
    repository_id TEXT NOT NULL REFERENCES repositories (id),
    host_id TEXT NOT NULL,
    sysid TEXT NOT NULL,
    snapshot_id TEXT NOT NULL,
    tli BIGINT NOT NULL,
    digest BYTEA NOT NULL,
    entries_json TEXT NOT NULL,
    PRIMARY KEY (repository_id, snapshot_id, tli)
);

CREATE INDEX pg_timelines_stream_idx ON pg_timelines (repository_id, host_id, sysid);

CREATE TABLE pg_backup_ends (
    repository_id TEXT NOT NULL REFERENCES repositories (id),
    host_id TEXT NOT NULL,
    sysid TEXT NOT NULL,
    snapshot_id TEXT NOT NULL,
    name TEXT NOT NULL,
    digest BYTEA NOT NULL,
    start_lsn BIGINT NOT NULL,
    start_tli BIGINT NOT NULL,
    stop_lsn BIGINT NOT NULL,
    stop_tli BIGINT NOT NULL,
    stop_time_ms BIGINT,
    PRIMARY KEY (repository_id, snapshot_id, name)
);

CREATE INDEX pg_backup_ends_stream_idx ON pg_backup_ends (repository_id, host_id, sysid);

CREATE TABLE pg_base_backups (
    repository_id TEXT NOT NULL REFERENCES repositories (id),
    snapshot_id TEXT NOT NULL,
    host_id TEXT NOT NULL,
    sysid TEXT NOT NULL,
    start_lsn BIGINT NOT NULL,
    start_tli BIGINT NOT NULL,
    checkpoint_lsn BIGINT NOT NULL,
    label_time_ms BIGINT,
    time_ms BIGINT NOT NULL,
    complete BIGINT NOT NULL,
    PRIMARY KEY (repository_id, snapshot_id)
);

CREATE INDEX pg_base_backups_stream_idx ON pg_base_backups (repository_id, host_id, sysid);

CREATE TABLE pg_facts (
    repository_id TEXT NOT NULL REFERENCES repositories (id),
    snapshot_id TEXT NOT NULL,
    state TEXT NOT NULL,
    verified_at_ms BIGINT NOT NULL,
    PRIMARY KEY (repository_id, snapshot_id)
);

CREATE TABLE pg_streams (
    repository_id TEXT NOT NULL REFERENCES repositories (id),
    host_id TEXT NOT NULL,
    sysid TEXT NOT NULL,
    facts_version BIGINT NOT NULL,
    PRIMARY KEY (repository_id, host_id, sysid)
);

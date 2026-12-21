CREATE TABLE pg_windows (
    repository_id TEXT NOT NULL REFERENCES repositories (id),
    host_id TEXT NOT NULL,
    sysid TEXT NOT NULL,
    facts_version BIGINT NOT NULL,
    summary_json TEXT NOT NULL,
    computed_at BIGINT NOT NULL,
    gap_after_lsn BIGINT,
    gap_seen_at BIGINT,
    PRIMARY KEY (repository_id, host_id, sysid)
);

CREATE TABLE pg_archive_status (
    host_id TEXT NOT NULL,
    sysid TEXT NOT NULL,
    received_at BIGINT NOT NULL,
    facts_json TEXT NOT NULL,
    conflicts_total BIGINT NOT NULL,
    conflicts_seen_at BIGINT,
    unavailable_since BIGINT,
    last_wal_refusal TEXT,
    last_wal_refusal_at BIGINT,
    PRIMARY KEY (host_id, sysid)
);

CREATE TABLE vm_ingest_pending (
    snapshot_id TEXT PRIMARY KEY,
    repository_id TEXT NOT NULL,
    job_id TEXT,
    retry_at BIGINT NOT NULL,
    error TEXT
);

CREATE TABLE vm_unreliable_marks (
    snapshot_id TEXT NOT NULL,
    disk TEXT NOT NULL,
    verification_id TEXT NOT NULL,
    marked_at BIGINT NOT NULL,
    PRIMARY KEY (snapshot_id, disk)
);

CREATE TABLE vm_disk_sightings (
    repository_id TEXT NOT NULL,
    policy TEXT NOT NULL,
    source_ref TEXT NOT NULL,
    disk TEXT NOT NULL,
    kind TEXT NOT NULL,
    snapshot_id TEXT NOT NULL,
    received_at BIGINT NOT NULL,
    host_id TEXT,
    label TEXT,
    verified TEXT,
    mismatch BIGINT NOT NULL,
    PRIMARY KEY (repository_id, policy, source_ref, disk, kind)
);

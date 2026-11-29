CREATE TABLE vm_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    vm_mode TEXT NOT NULL,
    fs_freeze TEXT NOT NULL,
    verification_result TEXT,
    verification_checked_at BIGINT,
    verification_checked_by TEXT
);

CREATE TABLE vm_snapshot_disks (
    snapshot_id TEXT NOT NULL,
    disk TEXT NOT NULL,
    position BIGINT NOT NULL,
    size_bytes BIGINT NOT NULL,
    read_mode TEXT NOT NULL,
    full_reason TEXT,
    bytes_read BIGINT NOT NULL,
    bytes_new BIGINT NOT NULL,
    verification TEXT,
    verification_snapshot TEXT,
    checked BIGINT,
    total BIGINT,
    unreliable BIGINT NOT NULL DEFAULT 0,
    unreliable_at BIGINT,
    unreliable_verification_id TEXT,
    PRIMARY KEY (snapshot_id, disk)
);

CREATE INDEX vm_snapshot_disks_snapshot_idx ON vm_snapshot_disks (snapshot_id);

ALTER TABLE agents ADD COLUMN pve_scope TEXT;

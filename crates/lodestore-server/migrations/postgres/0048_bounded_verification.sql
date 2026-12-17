CREATE TABLE verified_packs (
    repository_id TEXT NOT NULL REFERENCES repositories (id),
    pack_id TEXT NOT NULL,
    pack_size BIGINT NOT NULL,
    key_digest BYTEA NOT NULL,
    modified_ms BIGINT NOT NULL,
    etag TEXT,
    frames BYTEA NOT NULL,
    verified_at BIGINT NOT NULL,
    PRIMARY KEY (repository_id, pack_id)
);

ALTER TABLE jobs ADD COLUMN verify_next_at BIGINT;

ALTER TABLE repositories ADD COLUMN attest_consolidated_at BIGINT;

ALTER TABLE repositories ADD COLUMN attest_tick_paused_at BIGINT;

ALTER TABLE repositories ADD COLUMN attest_rejected_at BIGINT;

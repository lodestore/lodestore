ALTER TABLE snapshots ADD COLUMN bytes_total BIGINT NOT NULL DEFAULT 0;
UPDATE snapshots SET bytes_total = COALESCE(CAST(json_extract(stats_json, '$.bytes_total') AS INTEGER), 0);
CREATE INDEX snapshots_host_source_received_idx ON snapshots (host_id, source_type, received_at);
CREATE INDEX snapshots_host_source_time_idx ON snapshots (host_id, source_type, time_ms);

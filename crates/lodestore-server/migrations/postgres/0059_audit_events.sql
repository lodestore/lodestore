-- One row per record, appended only. `body` is the exact text the hash covers, so it is
-- TEXT on both databases: JSONB would rewrite it. The other columns are read from the body.
CREATE TABLE audit_events (
    seq BIGINT PRIMARY KEY,
    hash TEXT NOT NULL,
    body TEXT NOT NULL,
    seals TEXT NOT NULL,
    at BIGINT NOT NULL,
    kind TEXT NOT NULL,
    of_seq BIGINT NOT NULL,
    actor_kind TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    actor_name TEXT NOT NULL,
    owner_id TEXT NOT NULL,
    address TEXT NOT NULL,
    action TEXT NOT NULL,
    object_kind TEXT NOT NULL,
    object_id TEXT NOT NULL,
    object_name TEXT NOT NULL,
    outcome TEXT NOT NULL,
    -- The number of an event's latest outcome record, 0 while it has none.
    outcome_seq BIGINT NOT NULL,
    follow_kind TEXT NOT NULL,
    follow_id TEXT NOT NULL,
    count BIGINT NOT NULL,
    search TEXT NOT NULL
);
CREATE INDEX audit_events_at ON audit_events (at);
CREATE INDEX audit_events_of ON audit_events (of_seq);
CREATE INDEX audit_events_kind_outcome ON audit_events (kind, outcome);
CREATE INDEX audit_events_actor ON audit_events (actor_id);
CREATE INDEX audit_events_object ON audit_events (object_kind, object_id);
CREATE INDEX audit_events_action ON audit_events (action);

-- The end of the chain: a writer updates this row first and keeps it locked until it commits.
CREATE TABLE audit_head (
    id BIGINT PRIMARY KEY,
    log_id TEXT NOT NULL,
    seq BIGINT NOT NULL,
    hash TEXT NOT NULL,
    started_at BIGINT NOT NULL,
    expire_seq BIGINT,
    expire_noted_at BIGINT
);
INSERT INTO audit_head (id, log_id, seq, hash, started_at) VALUES (
    1,
    replace(gen_random_uuid()::text, '-', ''),
    0,
    '0000000000000000000000000000000000000000000000000000000000000000',
    (EXTRACT(EPOCH FROM now()) * 1000)::BIGINT
);

-- When a job was first sent to its agent and when an archive began to leave. Never cleared.
ALTER TABLE jobs ADD COLUMN sent_at BIGINT;
ALTER TABLE downloads ADD COLUMN sent_at BIGINT;

-- What the server remembers about the repositories of its audit log, sealed with the unlock key,
-- which is not in the database.
CREATE TABLE audit_memory (
    id BIGINT PRIMARY KEY CHECK (id = 1),
    nonce BYTEA NOT NULL,
    ciphertext BYTEA NOT NULL
);

-- What the server remembers about the repositories of its audit log, sealed with the unlock key,
-- which is not in the database.
CREATE TABLE audit_memory (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    nonce BLOB NOT NULL,
    ciphertext BLOB NOT NULL
);

-- No role by default: an INSERT that forgets it creates an account with no rights.
ALTER TABLE admin_users ADD COLUMN role TEXT NOT NULL DEFAULT '';
ALTER TABLE admin_users ADD COLUMN disabled_at BIGINT;
ALTER TABLE admin_users ADD COLUMN auth_source TEXT NOT NULL DEFAULT 'local';
ALTER TABLE admin_users ADD COLUMN external_subject TEXT;
ALTER TABLE admin_users ADD COLUMN last_sign_in_at BIGINT;
ALTER TABLE admin_users ADD COLUMN joined_at BIGINT;
ALTER TABLE admin_users ADD COLUMN link_hash BYTEA;
ALTER TABLE admin_users ADD COLUMN link_expires_at BIGINT;
ALTER TABLE admin_users ADD COLUMN link_created_by TEXT;
CREATE UNIQUE INDEX admin_users_link_hash ON admin_users (link_hash);
-- Until now every account was a full administrator.
UPDATE admin_users SET role = 'admin', joined_at = created_at;

-- A visitor's session unless the INSERT says otherwise, so a server of the previous
-- version still running on this database cannot create a session that counts here.
ALTER TABLE sessions ADD COLUMN demo BIGINT NOT NULL DEFAULT 1;
UPDATE sessions SET demo = 0 WHERE authenticated_at IS NOT NULL;

ALTER TABLE api_tokens ADD COLUMN owner_user_id TEXT;
ALTER TABLE join_tokens ADD COLUMN owner_user_id TEXT;
UPDATE api_tokens SET owner_user_id = COALESCE(
    (SELECT id FROM admin_users WHERE username = api_tokens.created_by),
    (SELECT id FROM admin_users ORDER BY created_at, id LIMIT 1)
);
UPDATE join_tokens SET owner_user_id = (SELECT id FROM admin_users ORDER BY created_at, id LIMIT 1);

-- The row every change of who has access locks first.
INSERT INTO settings (key, value) VALUES ('users_lock', '1');

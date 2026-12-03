ALTER TABLE users ADD COLUMN username TEXT;
ALTER TABLE users ADD COLUMN nickname TEXT NOT NULL DEFAULT '';
ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('admin','user','guest'));
UPDATE users SET username='user_' || replace(id,'-',''), nickname=name;
CREATE UNIQUE INDEX users_username ON users(username COLLATE NOCASE);
CREATE TABLE identities (
 provider TEXT NOT NULL, subject TEXT NOT NULL,
 user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 PRIMARY KEY(provider,subject), UNIQUE(user_id,provider)
);
CREATE TABLE oauth_states (
 token_hash TEXT PRIMARY KEY, browser_hash TEXT NOT NULL,
 provider TEXT NOT NULL, user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
 session_hash TEXT, authorization TEXT NOT NULL, expires_at INTEGER NOT NULL
);
CREATE INDEX oauth_states_expiry ON oauth_states(expires_at);

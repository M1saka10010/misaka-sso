ALTER TABLE users ADD COLUMN auth_version INTEGER NOT NULL DEFAULT 0;
ALTER TABLE codes ADD COLUMN session_hash TEXT REFERENCES sessions(token_hash) ON DELETE CASCADE;
CREATE TABLE reauth (session_hash TEXT PRIMARY KEY REFERENCES sessions(token_hash) ON DELETE CASCADE, expires_at INTEGER NOT NULL);
CREATE TABLE security_events (id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id TEXT NOT NULL, action TEXT NOT NULL, created_at INTEGER NOT NULL);
DELETE FROM codes;
DELETE FROM oauth_states;
CREATE TRIGGER revoke_user_credentials AFTER UPDATE OF password_hash,disabled ON users
WHEN NEW.password_hash != OLD.password_hash OR NEW.disabled != OLD.disabled
BEGIN
 UPDATE users SET auth_version=auth_version+1 WHERE id=NEW.id;
 DELETE FROM sessions WHERE user_id=NEW.id;
 DELETE FROM codes WHERE user_id=NEW.id;
 DELETE FROM oauth_states WHERE user_id=NEW.id;
END;

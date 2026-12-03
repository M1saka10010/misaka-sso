-- An existing email address is not evidence of verification.
ALTER TABLE users ADD COLUMN email_verified_at INTEGER;

CREATE TABLE account_action_tokens (
  token_hash TEXT NOT NULL PRIMARY KEY,
  purpose TEXT NOT NULL CHECK (purpose IN ('verify_email','reset_email','reset_github')),
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  user_version INTEGER NOT NULL,
  email_snapshot TEXT COLLATE NOCASE,
  provider TEXT,
  subject TEXT,
  provider_generation INTEGER,
  issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
  UNIQUE (user_id, purpose),
  FOREIGN KEY (provider, subject) REFERENCES identities(provider, subject) ON DELETE CASCADE,
  CHECK (
    (purpose IN ('verify_email','reset_email') AND email_snapshot IS NOT NULL
      AND provider IS NULL AND subject IS NULL AND provider_generation IS NULL)
    OR (purpose = 'reset_github' AND email_snapshot IS NULL
      AND provider IS NOT NULL AND provider = 'github'
      AND subject IS NOT NULL AND provider_generation IS NOT NULL)
  )
);
CREATE INDEX account_action_expiry ON account_action_tokens(expires_at);

-- Claimed states remain revocable while the provider exchange is in flight.
CREATE TABLE github_recovery_states (
  token_hash TEXT NOT NULL PRIMARY KEY,
  browser_hash TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  user_version INTEGER NOT NULL,
  provider TEXT NOT NULL CHECK (provider = 'github'),
  subject TEXT NOT NULL,
  provider_generation INTEGER NOT NULL,
  issued_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL CHECK (expires_at > issued_at),
  claimed_at INTEGER,
  FOREIGN KEY (provider, subject) REFERENCES identities(provider, subject) ON DELETE CASCADE
);
CREATE INDEX github_recovery_state_user ON github_recovery_states(user_id);
CREATE INDEX github_recovery_state_expiry ON github_recovery_states(expires_at);

DROP TRIGGER revoke_user_credentials;
CREATE TRIGGER revoke_user_credentials AFTER UPDATE OF password_hash, disabled, email ON users
WHEN NEW.password_hash IS NOT OLD.password_hash OR NEW.disabled IS NOT OLD.disabled
  OR NEW.email COLLATE NOCASE IS NOT OLD.email
BEGIN
  UPDATE users SET auth_version = OLD.auth_version + 1,
    email_verified_at = iif(NEW.email COLLATE NOCASE IS NOT OLD.email, NULL, NEW.email_verified_at)
  WHERE id = NEW.id;
END;

CREATE TRIGGER purge_user_credentials_on_version AFTER UPDATE OF auth_version ON users
WHEN NEW.auth_version IS NOT OLD.auth_version
BEGIN
  DELETE FROM sessions WHERE user_id = NEW.id;
  DELETE FROM codes WHERE user_id = NEW.id;
  DELETE FROM oauth_states WHERE user_id = NEW.id;
  DELETE FROM github_recovery_states WHERE user_id = NEW.id;
  DELETE FROM account_action_tokens WHERE user_id = NEW.id;
END;

-- ON DELETE CASCADE handles unbinding, but not in-place transfers of the identity.
CREATE TRIGGER purge_moved_github_recovery BEFORE UPDATE OF user_id, provider, subject ON identities
WHEN OLD.provider = 'github' AND (OLD.user_id IS NOT NEW.user_id
  OR OLD.provider IS NOT NEW.provider OR OLD.subject IS NOT NEW.subject)
BEGIN
  DELETE FROM github_recovery_states WHERE provider = OLD.provider AND subject = OLD.subject;
  DELETE FROM account_action_tokens WHERE provider = OLD.provider AND subject = OLD.subject;
END;

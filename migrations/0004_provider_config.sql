CREATE TABLE provider_configs (
 provider TEXT PRIMARY KEY, client_id TEXT NOT NULL,
 secret_encrypted TEXT NOT NULL, enabled INTEGER NOT NULL CHECK(enabled IN (0,1))
);

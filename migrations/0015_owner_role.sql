ALTER TABLE users RENAME COLUMN role TO role_legacy;
ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('owner','admin','user','guest'));
UPDATE users SET role=role_legacy;
ALTER TABLE users DROP COLUMN role_legacy;

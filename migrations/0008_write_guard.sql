CREATE TABLE write_guards (
 id TEXT PRIMARY KEY,
 authorized INTEGER NOT NULL CONSTRAINT admin_write_authorized CHECK (authorized=1)
);

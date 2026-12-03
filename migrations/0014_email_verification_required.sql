ALTER TABLE users ADD COLUMN email_verification_required INTEGER NOT NULL DEFAULT 0 CHECK (email_verification_required IN (0, 1));

ALTER TABLE clients ADD COLUMN auth_version INTEGER NOT NULL DEFAULT 0;
ALTER TABLE codes ADD COLUMN client_version INTEGER NOT NULL DEFAULT 0;
DELETE FROM codes;
CREATE TRIGGER revoke_client_credentials AFTER UPDATE OF disabled,redirect_uris ON clients
WHEN NEW.disabled != OLD.disabled OR NEW.redirect_uris != OLD.redirect_uris
BEGIN
 UPDATE clients SET auth_version=OLD.auth_version+1 WHERE id=NEW.id;
 DELETE FROM codes WHERE client_id=NEW.id;
END;

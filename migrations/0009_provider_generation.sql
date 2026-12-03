ALTER TABLE provider_configs ADD COLUMN generation INTEGER NOT NULL DEFAULT 1;
ALTER TABLE oauth_states ADD COLUMN generation INTEGER NOT NULL DEFAULT 0;
DELETE FROM oauth_states;

-- Retain epochs across deletion so env fallback and re-created configs cannot revive old states.
CREATE TABLE provider_generations (provider TEXT PRIMARY KEY, generation INTEGER NOT NULL);
INSERT INTO provider_generations(provider,generation) SELECT provider,generation FROM provider_configs;

CREATE TRIGGER provider_generation_insert AFTER INSERT ON provider_configs
BEGIN
 INSERT INTO provider_generations(provider,generation) VALUES(NEW.provider,1)
 ON CONFLICT(provider) DO UPDATE SET generation=generation+1;
 UPDATE provider_configs SET generation=(SELECT generation FROM provider_generations WHERE provider=NEW.provider) WHERE provider=NEW.provider;
END;

CREATE TRIGGER provider_generation_update AFTER UPDATE OF client_id,secret_encrypted,enabled ON provider_configs
WHEN NEW.client_id IS NOT OLD.client_id OR NEW.secret_encrypted IS NOT OLD.secret_encrypted OR NEW.enabled IS NOT OLD.enabled
BEGIN
 UPDATE provider_generations SET generation=generation+1 WHERE provider=NEW.provider;
 UPDATE provider_configs SET generation=(SELECT generation FROM provider_generations WHERE provider=NEW.provider) WHERE provider=NEW.provider;
END;

CREATE TRIGGER provider_generation_delete AFTER DELETE ON provider_configs
BEGIN
 UPDATE provider_generations SET generation=generation+1 WHERE provider=OLD.provider;
END;

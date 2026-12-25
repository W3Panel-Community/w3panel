-- Migration 0047 : tâches des modules externes lancées par l'API (todo_modules-officiels.md,
-- lot O6). Ajout seulement.
--   api_key_id, api_key_name : clé d'API qui a lancé la tâche ; vide : tâche du panneau. Une
--                        tâche de l'API n'est montrée que par l'API. user_id vaut 0 pour une clé
--                        sans utilisateur (droits d'administrateur).
--   secret_names       : noms des secrets de la tâche (JSON), gardés après leur lecture : l'API
--                        rend alors null.
ALTER TABLE w3panel_extmodule_job ADD COLUMN api_key_id VARCHAR(32) NOT NULL DEFAULT '';
ALTER TABLE w3panel_extmodule_job ADD COLUMN api_key_name VARCHAR(64) NOT NULL DEFAULT '';
ALTER TABLE w3panel_extmodule_job ADD COLUMN secret_names TEXT NOT NULL DEFAULT '[]';
CREATE INDEX w3panel_extmodule_job_key ON w3panel_extmodule_job (api_key_id, created_at);

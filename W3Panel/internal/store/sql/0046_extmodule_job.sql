-- Migration 0046 : tâches des modules externes et sites qu'ils ont créés
-- (todo_modules-officiels.md, lot O5a). Ajout seulement.
-- w3panel_extmodule_job : une ligne par tâche, gardée 30 jours après sa fin.
--   id                 : j_<32 caractères hexadécimaux>
--   user_id, user_name, user_role : compte qui l'a lancée (seul à la voir)
--   state              : running, undoing (échec, retrait des sites en cours), done, failed
--   step, steps, text  : avancement donné par le module
--   error_code, error_text : cause d'un échec
--   result             : résultat (JSON), sans les secrets
--   secrets            : secrets chiffrés (JSON), effacés une fois lus ou au bout de 24 h
--   undo               : '' (rien à défaire, ou fait), failed (nouvel essai au prochain
--                        démarrage du panneau), abandoned (second échec)
-- w3panel_extmodule_site : sites d'un module. La ligne est écrite avant la création du site
-- (site_id vide), pour qu'un arrêt brutal du panneau n'en laisse pas un sans propriétaire.
CREATE TABLE w3panel_extmodule_job (
    id VARCHAR(64) NOT NULL PRIMARY KEY,
    module VARCHAR(20) NOT NULL,
    name VARCHAR(40) NOT NULL,
    label VARCHAR(128) NOT NULL DEFAULT '',
    user_id INTEGER NOT NULL,
    user_name VARCHAR(180) NOT NULL,
    user_role VARCHAR(64) NOT NULL,
    state VARCHAR(16) NOT NULL,
    step INTEGER NOT NULL DEFAULT 0,
    steps INTEGER NOT NULL DEFAULT 0,
    text TEXT NOT NULL DEFAULT '',
    error_code VARCHAR(40) NOT NULL DEFAULT '',
    error_text TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL DEFAULT '{}',
    secrets TEXT DEFAULT NULL,
    undo VARCHAR(16) NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL,
    finished_at DATETIME DEFAULT NULL
);
CREATE INDEX w3panel_extmodule_job_state ON w3panel_extmodule_job (state);
CREATE TABLE w3panel_extmodule_site (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    module VARCHAR(20) NOT NULL,
    job_id VARCHAR(64) NOT NULL,
    site_id INTEGER DEFAULT NULL REFERENCES site (id) ON DELETE CASCADE,
    domain_name VARCHAR(255) NOT NULL,
    site_user VARCHAR(64) NOT NULL,
    created_at DATETIME NOT NULL
);
CREATE INDEX w3panel_extmodule_site_job ON w3panel_extmodule_site (job_id);
CREATE UNIQUE INDEX w3panel_extmodule_site_site ON w3panel_extmodule_site (site_id);

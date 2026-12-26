-- Module Staging, migration 1 (G-451, lot C2). Ajout seulement. Lignes rattachées aux sites (ON
-- DELETE CASCADE) : l'un des deux sites supprimé, le lien part avec lui, même module désactivé ou
-- absent du binaire ; un Staging sans production devient un site ordinaire.
--
-- w3panel_staging : Staging d'un site (un par production). Le préfixe du nom ne suffit pas à
-- reconnaître un Staging : un site créé avant G-451 peut déjà s'appeler ainsi.
--   excludes   : dossiers exclus de la dernière copie (liste JSON)
--   result     : compte rendu de la dernière copie réussie (JSON, module.StagingResult), sans
--                aucun mot de passe ; vide tant que la création n'est pas finie
--   copied_at  : fin de la dernière copie réussie
CREATE TABLE w3panel_staging (
    production_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    staging_id INTEGER NOT NULL UNIQUE REFERENCES site (id) ON DELETE CASCADE,
    excludes TEXT NOT NULL DEFAULT '[]',
    result TEXT NOT NULL DEFAULT '',
    created_by VARCHAR(180) NOT NULL,
    created_at DATETIME NOT NULL,
    copied_at DATETIME
);

-- w3panel_staging_operation : dernière opération lancée pour un site de production.
--   kind   : create, refresh, recover
--   status : running, done, failed ; « running » sans opération dans le panneau : coupée par un arrêt
--   error  : message pour tous ; detail : texte technique, administrateurs et gestionnaires
CREATE TABLE w3panel_staging_operation (
    production_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    kind VARCHAR(16) NOT NULL,
    status VARCHAR(16) NOT NULL,
    error TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    user_name VARCHAR(180) NOT NULL,
    started_at DATETIME NOT NULL,
    finished_at DATETIME
);

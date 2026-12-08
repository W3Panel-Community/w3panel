-- Migration 0038 : modules permis site par site (todo_console.md, lot M1, G-350). Ajout seulement.
-- Un module à onglet de site (Git, Console) n'est utilisable sur un site que s'il est activé
-- (module.<nom>.enabled) et si une ligne le permet pour ce site, pour tout le monde
-- (administrateur compris). Sans ligne : non permis.
--   module     : nom du module
--   site_id    : site où il est permis
--   created_at : date de l'accord (UTC)
CREATE TABLE w3panel_module_site (
    module VARCHAR(32) NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL,
    PRIMARY KEY (module, site_id)
);
CREATE INDEX w3panel_module_site_site ON w3panel_module_site (site_id);

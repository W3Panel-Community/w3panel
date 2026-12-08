-- Migration 0042 : bases SQLite3 liées à un site. Ajout seulement. Une ligne ne fait que
-- signaler au panneau un fichier SQLite du site (onglet Databases, Adminer SQLite du site) : le
-- fichier n'est jamais créé, copié, déplacé ni supprimé par le panneau ; délier retire la ligne.
--   site_id    : site de la base (supprimée avec lui)
--   path       : chemin réel du fichier, relatif au dossier du site (sans « / » de tête)
--   created_at : date de la liaison (UTC)
--   created_by : compte du panneau qui l'a liée
CREATE TABLE w3panel_site_sqlite (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    path VARCHAR(4096) NOT NULL,
    created_at DATETIME NOT NULL,
    created_by VARCHAR(255) NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX w3panel_site_sqlite_path ON w3panel_site_sqlite (site_id, path);

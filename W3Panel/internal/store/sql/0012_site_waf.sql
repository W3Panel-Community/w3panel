-- Migration 0012 : pare-feu applicatif d'un site (décision G-101, lot W2).
-- Tables propres au Go. Sans ligne dans w3panel_site_waf : pare-feu coupé (mode off).
--   mode    : off, detection (événements seulement) ou blocking
--   profile : none, wordpress, nextcloud ou drupal (extension d'exclusion de CRS activée)
-- Exclusions : une règle de CRS retirée pour tout le site (path vide) ou pour les chemins qui
-- commencent par path ; note libre de l'administrateur. Tout part avec le site (clé étrangère).
CREATE TABLE w3panel_site_waf (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    mode VARCHAR(16) NOT NULL,
    profile VARCHAR(16) NOT NULL
);
CREATE TABLE w3panel_site_waf_exclusion (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL,
    rule_id INTEGER NOT NULL,
    path VARCHAR(255) NOT NULL DEFAULT '',
    note VARCHAR(255) NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX w3panel_site_waf_exclusion_unique ON w3panel_site_waf_exclusion (site_id, rule_id, path);

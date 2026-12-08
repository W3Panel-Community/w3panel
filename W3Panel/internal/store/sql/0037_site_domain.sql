-- Migration 0037 : domaines associés (alias) d'un site, servis par son vhost
-- (todo_domaines-multiples.md, lot D0, G-343). Ajout seulement. Le domaine principal reste
-- site.domain_name ; la forme www / nue redirigée en est déduite. Seuls les alias sont ici.
--   site_id    : site qui sert le nom
--   name       : nom en minuscules, sans point final ; « *.<domaine> » pour un joker
--   redirect   : 1 si l'alias est redirigé en 301 vers le domaine principal
--   created_at : date d'ajout (UTC)
CREATE TABLE w3panel_site_domain (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    redirect INTEGER NOT NULL DEFAULT 0,
    created_at DATETIME NOT NULL
);
CREATE UNIQUE INDEX w3panel_site_domain_name ON w3panel_site_domain (name);
CREATE INDEX w3panel_site_domain_site ON w3panel_site_domain (site_id);

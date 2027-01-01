-- Migration 0049 : zone de cache d'un reverse proxy dont le vhost est tenu par un module
-- (todo_advanced-proxy.md, lot P3, G-483). Ajout seulement. Un site y a une ligne quand son
-- vhost cite sa zone de cache ({{proxy_cache_zone}}) : « w3panel-root cache zones » la déclare
-- alors avec celles du cache de pages (internal/pagecache). La ligne est écrite et retirée par le
-- cœur (internal/siteproxy), dans la transaction qui enregistre le vhost : un module ne l'écrit
-- pas lui-même.
--   size_mib : taille de la zone demandée par le module (NULL : réglage par défaut du serveur)
CREATE TABLE w3panel_site_proxy_cache (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    size_mib INTEGER,
    updated_at DATETIME NOT NULL
);

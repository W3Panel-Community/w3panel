-- Migration 0035 : cache de pages de nginx de chaque site WordPress ou Generic
-- (todo_cache-nginx.md, lot C4 ; remplace Varnish). Ajout seulement. La base est la référence :
-- le fichier ~/.wpanel-cache/settings.json, lu par le contrôleur PHP du site, en est une copie
-- écrite par le panneau, et les zones de nginx (w3panel-root cache zones) en sont tirées.
--   controller      : contrôleur PHP du site (wordpress ou generic), repris de son modèle
--   enabled         : 1 si le cache est actif
--   purge_token     : jeton de purge du site (hexadécimal), comparé par son vhost
--   cache_lifetime  : durée de garde d'une page, en secondes
--   excludes        : adresses jamais gardées (JSON, liste)
--   excluded_params : paramètres qui empêchent la garde (JSON, liste)
--   size_mib        : taille de la zone, fixée par l'administrateur (NULL : réglage par défaut)
CREATE TABLE w3panel_site_page_cache (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    controller VARCHAR(32) NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0,
    purge_token VARCHAR(128) NOT NULL,
    cache_lifetime INTEGER NOT NULL,
    excludes TEXT NOT NULL DEFAULT '[]',
    excluded_params TEXT NOT NULL DEFAULT '[]',
    size_mib INTEGER,
    updated_at DATETIME NOT NULL
);

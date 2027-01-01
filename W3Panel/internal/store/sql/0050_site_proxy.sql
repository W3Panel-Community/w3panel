-- Migration 0050 : configuration d'un reverse proxy (todo_reverse-proxy-natif.md, lot R0, G-488).
-- Ajout seulement. Un document JSON par site : groupes de backends, règles de routage, cache.
-- La ligne existe dès qu'un réglage a été enregistré : le vhost du site est alors écrit par
-- W3Panel à partir du document, et ne se modifie plus à la main. Sans ligne : reverse proxy
-- simple vers site.reverse_proxy_url, ou vhost modifié à la main. Elle part avec le site.
--   document   : configuration en service
--   previous   : configuration précédente ; vide tant qu'il n'y en a pas
--   updated_by : compte qui a enregistré la configuration
CREATE TABLE w3panel_site_proxy (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    document TEXT NOT NULL,
    previous TEXT NOT NULL DEFAULT '',
    updated_by VARCHAR(180) NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);

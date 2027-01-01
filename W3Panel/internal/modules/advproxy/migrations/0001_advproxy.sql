-- Module Advanced Proxy, migration 1 (G-480, lot P0 de todo_advanced-proxy.md). Ajout seulement.
-- Ligne rattachée au site (ON DELETE CASCADE) : elle part avec lui, même module désactivé ou
-- absent du binaire.
--
-- w3panel_advproxy_site : configuration d'un proxy avancé, un document JSON par site. Le site
-- est un proxy avancé tant qu'il est coché pour le module (w3panel_module_site) ; décoché, il
-- redevient un reverse proxy simple et sa ligne est gardée.
--   document   : document en service, ou dernier document en service d'un site décoché
--   previous   : document précédent (retour arrière) ; vide tant qu'il n'y en a pas
--   updated_by : compte qui a enregistré le document
CREATE TABLE w3panel_advproxy_site (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    document TEXT NOT NULL,
    previous TEXT NOT NULL DEFAULT '',
    updated_by VARCHAR(180) NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);

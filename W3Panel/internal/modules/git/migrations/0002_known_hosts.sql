-- Module Git, migration 2 (lot G3, G-335). Ajout seulement.
--   known_hosts : clé d'hôte acceptée par l'utilisateur pour un serveur personnel (ligne
--                 known_hosts sous le nom de l'hôte) ; vide pour GitHub, GitLab et Bitbucket,
--                 dont les clés sont épinglées dans le module
ALTER TABLE w3panel_site_git ADD COLUMN known_hosts TEXT NOT NULL DEFAULT '';

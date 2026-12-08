-- Identifiant interne des sites (docs/todo_identifiant-site.md, lot I1, G-358) : les fichiers et
-- services du serveur d'un site sont nommés par son compte Linux au lieu de son domaine.
-- names_by_account : vhost, certificat, pare-feu applicatif, cache de pages, basic auth ;
-- fpm_by_account : pool, fichier principal et unité PHP-FPM (renommés au prochain redémarrage du
-- PHP du site, décision 7). Sites existants : 0, migrés par wpanelctl site:names:migrate (lot I2) ;
-- nouveaux sites : 1 dès leur création.
ALTER TABLE site ADD COLUMN names_by_account BOOLEAN NOT NULL DEFAULT 0;
ALTER TABLE site ADD COLUMN fpm_by_account BOOLEAN NOT NULL DEFAULT 0;

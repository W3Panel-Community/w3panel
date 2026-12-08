-- Migration 0044 : suspension d'un site (G-412, todo_suspension-sites.md). Ajout seulement.
--   suspended_at : date de la suspension (UTC) ; NULL : site actif
--   suspended_by : compte du panneau (ou « api:<clé> », « wpanelctl ») qui l'a suspendu
-- Le modèle du vhost n'est pas modifié : le bloc 503 est ajouté au rendu tant que suspended_at
-- n'est pas NULL.
ALTER TABLE site ADD COLUMN suspended_at DATETIME DEFAULT NULL;
ALTER TABLE site ADD COLUMN suspended_by VARCHAR(255) DEFAULT NULL;

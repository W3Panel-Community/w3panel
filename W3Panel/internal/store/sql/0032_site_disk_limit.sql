-- Migration 0032 : seuil de disque d'un site (lot Q2 de docs/todo_quotas-disque.md, G-301).
-- Ajout seulement.
--   disk_mb : seuil en Mio (0 : illimité, valeur par défaut, décision 1 du 28 nov. 2026), posé
--             par quota utilisateur sur le compte du site quand les quotas de disque sont
--             actifs ; limite dure à 10 % au-dessus, 256 Mio au moins (rootop.HardLimitMiB).
ALTER TABLE w3panel_site_limits ADD COLUMN disk_mb INTEGER NOT NULL DEFAULT 0;

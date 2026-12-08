-- Module Git, migration 3 (G-403). Ajout seulement.
--   commands : commandes shell lancées après une mise à jour qui applique des commits, dans le
--              dossier du dépôt, sous le compte du site ; écrites par l'administrateur ou le
--              gestionnaire de sites seulement ; vide : aucune
ALTER TABLE w3panel_site_git ADD COLUMN commands TEXT NOT NULL DEFAULT '';

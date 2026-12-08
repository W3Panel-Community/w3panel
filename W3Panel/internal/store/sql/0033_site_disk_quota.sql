-- Migration 0033 : état du quota de disque de chaque site (lot Q3 de docs/todo_quotas-disque.md,
-- G-303), relevé toutes les 5 minutes par « wpanelctl quota:check » quand les quotas sont actifs
-- (table vidée quand ils ne le sont pas). Ajout seulement.
--   used_kib, soft_kib, hard_kib : utilisé, seuil et limite dure (Kio ; 0 : pas de limite)
--   grace_until   : fin de la marge de 7 jours au-delà du seuil (NULL : pas de marge en cours)
--   level         : 0 normal, 1 à 90 % du seuil, 2 seuil dépassé (marge en cours), 3 plein
--                   (limite dure atteinte ou marge écoulée : écriture refusée)
--   alerted_level : plus haut niveau déjà notifié ; remis au niveau courant quand il baisse,
--                   pour qu'une nouvelle montée soit de nouveau notifiée
CREATE TABLE w3panel_site_disk_quota (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    used_kib INTEGER NOT NULL,
    soft_kib INTEGER NOT NULL,
    hard_kib INTEGER NOT NULL,
    grace_until DATETIME,
    level INTEGER NOT NULL DEFAULT 0,
    alerted_level INTEGER NOT NULL DEFAULT 0,
    updated_at DATETIME NOT NULL
);

-- Migration 0030 : résultat des opérations longues d'un site lancées en arrière-plan par le
-- panneau (G-261, LP-AUDIT-161). Ajout seulement. Aujourd'hui, la conversion aux droits
-- 640 / 750 (kind « permissions-convert ») : son résultat était gardé en mémoire, montré une
-- fois au premier qui ouvrait l'explorateur, quel que soit son rôle, et perdu au redémarrage.
-- Une ligne par site et par sorte d'opération : la dernière.
--   status       : running, succeeded, failed, interrupted (panneau redémarré pendant
--                  l'opération)
--   lines        : ce qui a été fait, une ligne par ligne (libellés en anglais, traduits à
--                  l'affichage)
--   error        : message d'erreur, vide si réussie
--   user_name    : administrateur qui l'a lancée
--   dismissed_at : date à laquelle un administrateur a vu le résultat (plus montré ensuite)
CREATE TABLE w3panel_site_operation (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    kind VARCHAR(32) NOT NULL,
    status VARCHAR(16) NOT NULL,
    lines TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT '',
    user_name VARCHAR(255) NOT NULL,
    created_at DATETIME NOT NULL,
    finished_at DATETIME NULL,
    dismissed_at DATETIME NULL,
    UNIQUE (site_id, kind)
);

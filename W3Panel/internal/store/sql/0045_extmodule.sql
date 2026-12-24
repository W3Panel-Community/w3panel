-- Migration 0045 : modules externes officiels installés (todo_modules-officiels.md, lot O3).
-- Ajout seulement. Root (w3panel-root extmodule) tient le code et les unités ; cette table tient
-- ce que l'administrateur a approuvé et l'état voulu.
--   id                : identifiant du module
--   version           : version installée
--   previous_version  : version gardée pour le retour arrière ('' : aucune)
--   permissions       : permissions approuvées (tableau JSON)
--   fetch_hosts, archive_hosts : hôtes approuvés (tableaux JSON)
--   enabled           : 1 : activé, 0 : désactivé (données gardées)
--   installed_at, updated_at : dates (UTC)
CREATE TABLE w3panel_extmodule (
    id VARCHAR(20) NOT NULL PRIMARY KEY,
    name VARCHAR(64) NOT NULL,
    version VARCHAR(32) NOT NULL,
    previous_version VARCHAR(32) NOT NULL DEFAULT '',
    permissions TEXT NOT NULL DEFAULT '[]',
    fetch_hosts TEXT NOT NULL DEFAULT '[]',
    archive_hosts TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    installed_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL
);

-- Migration 0016 : mises à jour des applications lancées depuis Paramètres > Applications
-- (lot M3 de docs/todo_mise-a-jour-applications.md). Table propre au Go.
--   id          : identifiant de l'opération donné par w3panel-root (« 20261121T100000Z-1a2b3c »)
--   user_name, user_role : administrateur qui l'a lancée (w3panel-root ne le connaît pas)
--   status      : running, puis l'état final relu chez root (succeeded, aborted, rolled_back,
--                 failed, rollback_failed) ; le passage à l'état final écrit l'événement d'audit
--                 et l'alerte une seule fois
-- Le détail (paquets, versions, journal) reste chez root : /var/lib/w3panel/apps.
CREATE TABLE w3panel_app_operation (
    id VARCHAR(32) PRIMARY KEY NOT NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    application VARCHAR(100) NOT NULL,
    reference VARCHAR(128) NOT NULL,
    user_name VARCHAR(255) NOT NULL,
    user_role VARCHAR(64) NOT NULL,
    status VARCHAR(32) NOT NULL,
    message TEXT NOT NULL DEFAULT '',
    finished_at DATETIME NULL
);
CREATE INDEX w3panel_app_operation_status ON w3panel_app_operation (status);

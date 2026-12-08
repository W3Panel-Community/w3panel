-- Migration 0031 : limites de ressources d'un site (G-268, LP-AUDIT-007, décision 4 de
-- l'utilisateur : un PHP-FPM par site, 1 Go, 100 % d'un cœur et 200 processus par défaut).
-- Ajout seulement. Une ligne seulement pour un site dont les limites ont été changées ; sans
-- ligne, les valeurs par défaut s'appliquent.
--   memory_mb   : mémoire au plus (MemoryMax du service PHP-FPM du site et de sa tranche
--                 utilisateur)
--   cpu_percent : processeur au plus, en pourcentage d'un cœur (CPUQuota)
--   tasks_max   : processus et fils au plus (TasksMax)
CREATE TABLE w3panel_site_limits (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    memory_mb INTEGER NOT NULL,
    cpu_percent INTEGER NOT NULL,
    tasks_max INTEGER NOT NULL,
    updated_at DATETIME NOT NULL
);

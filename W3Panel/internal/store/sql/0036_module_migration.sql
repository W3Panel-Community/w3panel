-- Migration 0036 : migrations des modules (todo_module-git.md, lot M0, G-332). Ajout seulement.
-- Chaque module numérote ses migrations à partir de 1 ; elles sont appliquées à son activation
-- (et par « db migrate » tant qu'il est activé), jamais tant qu'il ne l'a pas été.
--   module     : nom du module (git…)
--   version    : numéro de la migration dans le module
--   name       : nom de la migration
--   applied_at : date d'application (UTC)
CREATE TABLE w3panel_module_migration (
    module VARCHAR(32) NOT NULL,
    version INTEGER NOT NULL,
    name VARCHAR(128) NOT NULL,
    applied_at DATETIME NOT NULL,
    PRIMARY KEY (module, version)
);

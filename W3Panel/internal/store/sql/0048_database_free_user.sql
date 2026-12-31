-- Migration 0048 : utilisateurs SQL gardés après la suppression de leur base (G-465).
-- Ajout seulement. Un utilisateur SQL est soit dans database_user (il a une base), soit ici (il
-- n'en a pas : aucun droit sur le serveur, compte bloqué), jamais dans les deux.
--   database_server_id : serveur SQL qui porte le compte ; un serveur ne se retire pas tant
--                        qu'il en reste.
--   database_name      : nom de la base supprimée ; la base recréée sous ce nom par le même
--                        site, sur le même serveur, retrouve l'utilisateur.
--   password           : chiffré, comme dans database_user ; permissions : rw ou ro.
CREATE TABLE w3panel_database_free_user (
  id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
  site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
  database_server_id INTEGER NOT NULL REFERENCES database_server (id),
  database_name VARCHAR(255) NOT NULL,
  user_name VARCHAR(255) NOT NULL,
  password CLOB NOT NULL,
  permissions VARCHAR(64) NOT NULL,
  created_at DATETIME NOT NULL,
  updated_at DATETIME NOT NULL
);
CREATE UNIQUE INDEX w3panel_database_free_user_name ON w3panel_database_free_user (user_name);
CREATE INDEX w3panel_database_free_user_site ON w3panel_database_free_user (site_id);

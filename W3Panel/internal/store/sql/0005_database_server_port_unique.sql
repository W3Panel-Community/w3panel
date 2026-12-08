-- Migration 0005 : un serveur de bases est unique par (hôte, port, utilisateur), et non plus
-- par (hôte, utilisateur) : le compte du panneau « w3panel » existe sur MariaDB (3306) et
-- sur PostgreSQL (5432) de la même machine (décision G-052).
DROP INDEX IF EXISTS host_user_name_idx;
CREATE UNIQUE INDEX IF NOT EXISTS host_port_user_name_idx ON database_server (host, port, user_name);

-- Migration 0010 : Redis propre à un site (décision G-083, audit AM-12).
-- Table propre au Go. Une ligne par site dont le Redis est activé ; supprimée quand il est
-- désactivé, ou avec le site (clé étrangère). L'instance est l'unité systemd
-- w3panel-redis@<compte du site>, joignable seulement par le socket
-- /run/w3panel-redis/<compte>/redis.sock.
--   max_memory_mb : limite mémoire de l'instance (maxmemory, en Mo)
CREATE TABLE w3panel_site_redis (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    max_memory_mb INTEGER NOT NULL
);

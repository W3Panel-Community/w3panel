-- Migration 0008 : mesures par site (décision G-068). Tables propres au Go, ignorées par le
-- PHP. Une ligne par site et par minute pour le processeur et la mémoire (écrites par
-- w3paneld), une ligne par site et par jour pour le disque (w3panel metrics site-disk).
-- created_at en UTC au format de la base, comme les tables instance_*. Lignes supprimées avec
-- le site (clé étrangère) et nettoyées par monitoring:data:clean.
--   w3panel_site_cpu.value         : part du processeur de toute la machine, en % (réel)
--   w3panel_site_memory.value      : mémoire résidente (RSS) des processus, en octets
--   w3panel_site_disk_usage.value  : place occupée par le dossier du site, en octets
CREATE TABLE w3panel_site_cpu (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL,
    value REAL NOT NULL
);
CREATE INDEX w3panel_idx_site_cpu_site_created ON w3panel_site_cpu (site_id, created_at);
CREATE INDEX w3panel_idx_site_cpu_created ON w3panel_site_cpu (created_at);
CREATE TABLE w3panel_site_memory (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL,
    value INTEGER NOT NULL
);
CREATE INDEX w3panel_idx_site_memory_site_created ON w3panel_site_memory (site_id, created_at);
CREATE INDEX w3panel_idx_site_memory_created ON w3panel_site_memory (created_at);
CREATE TABLE w3panel_site_disk_usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL,
    value INTEGER NOT NULL
);
CREATE INDEX w3panel_idx_site_disk_usage_site_created ON w3panel_site_disk_usage (site_id, created_at);

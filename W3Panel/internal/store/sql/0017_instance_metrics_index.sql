-- Migration 0017 : index des mesures du serveur (audit de l'API du 22 nov. 2026, AX-29). Les
-- moyennes du tableau de bord et de GET /host/metrics (63 requêtes AVG … BETWEEN, puis les
-- dernières valeurs) parcouraient des tables sans index, jusqu'à 48 h de mesures à la minute.
-- Additive : tables inchangées, index propres au Go (préfixe w3panel_).
CREATE INDEX w3panel_idx_instance_cpu_created ON instance_cpu (created_at);
CREATE INDEX w3panel_idx_instance_memory_created ON instance_memory (created_at);
CREATE INDEX w3panel_idx_instance_disk_usage_disk_created ON instance_disk_usage (disk, created_at);
CREATE INDEX w3panel_idx_instance_load_average_period_created ON instance_load_average (period, created_at);

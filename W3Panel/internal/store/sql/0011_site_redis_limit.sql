-- Migration 0011 : limite mémoire Redis propre à un site, fixée par l'administrateur
-- (décision G-089). Table propre au Go. Une ligne par site dont la limite diffère du maximum
-- par défaut (réglage redis_default_max_memory_mb de config) ; elle existe que Redis soit
-- activé ou non sur le site, et part avec le site (clé étrangère). Sans ligne : maximum par
-- défaut. La limite appliquée à l'instance en marche reste dans w3panel_site_redis.
--   max_memory_mb : limite mémoire du site (maxmemory, en Mo)
CREATE TABLE w3panel_site_redis_limit (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    updated_at DATETIME NOT NULL,
    max_memory_mb INTEGER NOT NULL
);

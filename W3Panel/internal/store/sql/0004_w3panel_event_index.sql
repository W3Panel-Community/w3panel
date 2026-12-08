-- Migration 0004 : index sur la date des événements (audit AM-8). La page des événements
-- filtre et trie sur created_at, et la purge (w3panel db purge-events) la parcourt. Ajout
-- seulement : un index en plus est sans effet pour le PHP.
CREATE INDEX IF NOT EXISTS w3panel_idx_event_created_at ON event (created_at);

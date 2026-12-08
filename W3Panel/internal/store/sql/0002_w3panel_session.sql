-- Migration 0002 : sessions web du panneau Go (stockage serveur).
-- Table propre au Go, ignorée par le PHP. L'identifiant de session n'est stocké que haché
-- (SHA-256) : une copie de la base ne permet pas de reprendre une session.
CREATE TABLE w3panel_session (
    id_hash TEXT PRIMARY KEY NOT NULL,
    data TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL
);
CREATE INDEX idx_w3panel_session_last_seen ON w3panel_session (last_seen_at);

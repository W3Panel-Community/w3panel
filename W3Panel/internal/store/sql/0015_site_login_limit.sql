-- Migration 0015 : limite des tentatives de connexion d'un site (décision G-142).
-- Table propre au Go. Sans ligne, ou enabled à 0 : aucune limite.
--   path     : adresse exacte où le formulaire de connexion est envoyé (/wp-login.php, /admin/login)
--   attempts : envois (POST) permis par minute et par adresse IP ; au-delà, nginx répond 429
-- Tout part avec le site (clé étrangère).
CREATE TABLE w3panel_site_login_limit (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT 0,
    path VARCHAR(255) NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 5
);

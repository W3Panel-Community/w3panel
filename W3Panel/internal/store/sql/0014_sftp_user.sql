-- Migration 0014 : comptes SFTP des sites, enfermés dans /home par OpenSSH (décision G-130).
-- Table propre au Go. Part avec le site (clé étrangère).
--   user_name    : compte du système (unique, comme ssh_user et ftp_user)
--   ssh_keys     : clés publiques OpenSSH, une par ligne (copie de /etc/ssh/w3panel-keys/<compte>)
--   password_set : 1 si un mot de passe a été posé (connexion par mot de passe, si permise)
CREATE TABLE w3panel_sftp_user (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    user_name VARCHAR(32) NOT NULL,
    ssh_keys TEXT DEFAULT NULL,
    password_set INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX w3panel_sftp_user_name ON w3panel_sftp_user (user_name);
CREATE INDEX w3panel_sftp_user_site ON w3panel_sftp_user (site_id);

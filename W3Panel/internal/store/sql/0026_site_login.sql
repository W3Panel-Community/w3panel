-- Migration 0026 : connexion du compte d'un site (G-241, docs/todo_compte-unique-par-site.md).
-- Un site n'a qu'un compte Linux, le sien : il possède les fichiers, fait tourner PHP, et c'est
-- lui qui se connecte en SSH ou en SFTP. Table propre au Go, ajouts seulement.
--
-- Une ligne : la connexion du compte du site est ouverte, selon les accès du site
-- (w3panel_site_access : SSH ouvert, shell ; sinon SFTP ouvert, SFTP seul ; sinon fermée).
-- Pas de ligne : sshd refuse le compte. C'est le cas de tous les sites créés avant cette
-- migration : une mise à jour n'ouvre aucune connexion (d'anciennes clés peuvent dormir dans
-- site.ssh_keys depuis G-195 ; cette colonne n'est plus lue).
--   ssh_keys     : clés publiques OpenSSH du compte, une par ligne, écrites par le panneau dans
--                  /etc/ssh/w3panel-keys/<compte> (le compte ne peut pas s'en ajouter)
--   password_set : un mot de passe a été posé (permis par Paramètres > SSH / SFTP seulement)
CREATE TABLE w3panel_site_login (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    ssh_keys TEXT NOT NULL DEFAULT '',
    password_set INTEGER NOT NULL DEFAULT 0,
    updated_at DATETIME NOT NULL
);
-- Sites sans réglage d'accès propre : ils suivaient l'accès par défaut. Ils reçoivent leur
-- ligne, égale au défaut en vigueur, avant que le défaut d'usine des nouveaux sites ne change
-- (SSH et SFTP ouverts, FTP fermé) : rien ne change pour eux.
INSERT INTO w3panel_site_access (site_id, ssh, sftp, ftp)
SELECT s.id,
       COALESCE((SELECT value = '1' FROM config WHERE "key" = 'site_access_default_ssh'), 0),
       COALESCE((SELECT value = '1' FROM config WHERE "key" = 'site_access_default_sftp'), 0),
       COALESCE((SELECT value FROM config WHERE "key" = 'site_access_default_ftp' AND value IN ('ftps', 'ftp', 'off')), 'ftps')
FROM site s
WHERE NOT EXISTS (SELECT 1 FROM w3panel_site_access a WHERE a.site_id = s.id);

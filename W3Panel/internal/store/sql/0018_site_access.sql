-- Migration 0018 : accès par site aux comptes SSH, SFTP et FTP (Paramètres > SSH / SFTP / FTPS,
-- G-188). Table propre au Go. Une ligne par site ; un site sans ligne (créé après cette
-- migration) a les accès par défaut : SSH et SFTP fermés, FTP en FTPS.
--   ssh, sftp : 1 permis, 0 fermé (comptes existants bloqués par leur date d'expiration)
--   ftp       : ftps (chiffrement exigé), ftp (en clair permis), off (fermé)
CREATE TABLE w3panel_site_access (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    ssh INTEGER NOT NULL,
    sftp INTEGER NOT NULL,
    ftp VARCHAR(8) NOT NULL CHECK (ftp IN ('ftps', 'ftp', 'off'))
);
-- Sites existants : accès gardés (décision de l'utilisateur, choix A) : SSH et SFTP ouverts s'ils
-- ont de tels comptes, FTP en FTPS (exigé depuis G-187).
INSERT INTO w3panel_site_access (site_id, ssh, sftp, ftp)
SELECT s.id,
       EXISTS (SELECT 1 FROM ssh_user u WHERE u.site_id = s.id),
       EXISTS (SELECT 1 FROM w3panel_sftp_user u WHERE u.site_id = s.id),
       'ftps'
FROM site s;

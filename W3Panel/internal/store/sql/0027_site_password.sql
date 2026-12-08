-- Migration 0027 : mot de passe SSH/SFTP par site, mot de passe FTPS à part (G-244,
-- docs/todo_compte-unique-par-site.md §8). Ajouts seulement.
--
-- Le réglage global « Permettre la connexion par nom d'utilisateur et mot de passe »
-- (config.sftp_password_auth) n'est plus lu : chaque site a son propre choix. Décision de
-- l'utilisateur du 25 nov. 2026 : les sites existants reprennent la valeur du réglage global
-- (rien ne change pour eux) ; les nouveaux sites suivent le bloc « Accès par défaut des
-- nouveaux sites », qui reçoit la même valeur.
--
-- w3panel_site_login :
--   ftp_password_hash  : hachage bcrypt du mot de passe FTPS du site (nom de connexion
--                        <compte>.ftp), écrit dans le fichier d'utilisateurs de ProFTPD ; vide :
--                        pas de mot de passe FTPS. Les mots de passe posés par G-243 (mot de
--                        passe Linux) ne sont pas repris : à redonner (décision du 25 nov.).
--   ssh_password_hash  : hachage bcrypt du mot de passe SSH/SFTP, gardé seulement pour refuser
--                        un mot de passe FTPS identique (consigne de l'utilisateur) ; vide si
--                        inconnu (posé avant cette migration).
-- Sites sans réglage d'accès propre : ils reçoivent leur ligne, égale au défaut en vigueur,
-- avant l'ajout de la colonne (même raison qu'en migration 26).
INSERT INTO w3panel_site_access (site_id, ssh, sftp, ftp)
SELECT s.id,
       COALESCE((SELECT value = '1' FROM config WHERE "key" = 'site_access_default_ssh'), 1),
       COALESCE((SELECT value = '1' FROM config WHERE "key" = 'site_access_default_sftp'), 1),
       COALESCE((SELECT value FROM config WHERE "key" = 'site_access_default_ftp' AND value IN ('ftps', 'ftp', 'off')), 'off')
FROM site s
WHERE NOT EXISTS (SELECT 1 FROM w3panel_site_access a WHERE a.site_id = s.id);
ALTER TABLE w3panel_site_access ADD COLUMN password INTEGER NOT NULL DEFAULT 0;
UPDATE w3panel_site_access SET password = COALESCE((SELECT value = '1' FROM config WHERE "key" = 'sftp_password_auth'), 0);
INSERT INTO config ("key", value)
SELECT 'site_access_default_password', CASE WHEN COALESCE((SELECT value FROM config WHERE "key" = 'sftp_password_auth'), '0') = '1' THEN '1' ELSE '0' END
WHERE NOT EXISTS (SELECT 1 FROM config WHERE "key" = 'site_access_default_password');
ALTER TABLE w3panel_site_login ADD COLUMN ftp_password_hash TEXT NOT NULL DEFAULT '';
ALTER TABLE w3panel_site_login ADD COLUMN ssh_password_hash TEXT NOT NULL DEFAULT '';

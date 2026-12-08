-- Migration 0028 : SSH et SFTP ne font plus qu'un seul accès par site (G-245). Demande de
-- l'utilisateur du 25 nov. 2026 : « c'est soit SSH/SFTP activé ou pas, mais pas entre les deux ».
-- Un site qui avait l'un des deux (SFTP seul, SSH seul) a désormais les deux ; le défaut des
-- nouveaux sites de même. Les colonnes ssh et sftp restent (ajouts seulement, G-005) et valent
-- toujours la même chose.
UPDATE w3panel_site_access SET ssh = 1, sftp = 1 WHERE ssh = 1 OR sftp = 1;
UPDATE config SET value = '1'
WHERE "key" IN ('site_access_default_ssh', 'site_access_default_sftp')
  AND EXISTS (SELECT 1 FROM config WHERE "key" IN ('site_access_default_ssh', 'site_access_default_sftp') AND value = '1');

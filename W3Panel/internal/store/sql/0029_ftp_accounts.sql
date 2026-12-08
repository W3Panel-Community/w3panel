-- Migration 0029 : comptes FTPS en plus du compte principal (G-247,
-- docs/todo_ftps-multi-comptes.md, lot 2). Ajout seulement.
--
-- Demande de l'utilisateur du 25 nov. 2026 : plusieurs comptes FTPS pour un même site, chacun
-- enfermé dans un dossier enfant de la racine web du site. Le compte principal <compte>.ftp
-- reste dans w3panel_site_login.ftp_password_hash (G-244), sur tout le dossier du compte ;
-- cette table ne tient que les autres. Au plus 20 comptes par site, principal compris (contrôlé
-- par le panneau et par w3panel-root).
--   name          : nom après « <compte>. » (2 à 16 caractères, minuscules, chiffres, tirets ;
--                   « ftp » réservé au compte principal)
--   directory     : dossier, relatif au dossier du compte du site (htdocs/<dossier du site>/…)
--   password_hash : hachage bcrypt du mot de passe, différent des autres mots de passe du site
--   unavailable   : raison donnée par w3panel-root à la dernière écriture du fichier de
--                   ProFTPD quand le dossier est refusé (absent, lien, autre propriétaire) ;
--                   vide : compte écrit
CREATE TABLE w3panel_ftp_account (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    directory TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    unavailable TEXT NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    UNIQUE (site_id, name)
);
CREATE INDEX w3panel_ftp_account_site ON w3panel_ftp_account (site_id);

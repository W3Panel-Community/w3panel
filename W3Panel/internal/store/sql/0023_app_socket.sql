-- Migration 0023 : applications Node.js et Python derrière un socket Unix (AG-05, G-214).
-- Sur un port de 127.0.0.1, commun à tous les comptes, un site pouvait prendre le port de
-- l'application arrêtée d'un autre et recevoir tout son trafic HTTPS (cookies, mots de passe).
-- Le socket /home/<compte>/run/app.sock n'est joignable que par le compte du site et nginx.
-- app_socket : 1 = socket (défaut, sites existants compris : choix de l'utilisateur du
-- 23 nov. 2026 ; leurs vhosts sont réécrits par « wpanelctl site:app:socket:sync », lancée
-- par w3panel-setup), 0 = port (avec avertissement). Le port d'un site en socket est
-- gardé (0 pour un site créé en socket) : l'index unique du port ne vaut plus que pour les
-- sites en mode port.
ALTER TABLE nodejs_settings ADD COLUMN app_socket BOOLEAN NOT NULL DEFAULT 1;
ALTER TABLE python_settings ADD COLUMN app_socket BOOLEAN NOT NULL DEFAULT 1;
DROP INDEX IF EXISTS UNIQ_5EE5CF5243915DCC;
DROP INDEX IF EXISTS UNIQ_E02B3E9C43915DCC;
CREATE UNIQUE INDEX nodejs_settings_port_idx ON nodejs_settings (port) WHERE app_socket = 0;
CREATE UNIQUE INDEX python_settings_port_idx ON python_settings (port) WHERE app_socket = 0;

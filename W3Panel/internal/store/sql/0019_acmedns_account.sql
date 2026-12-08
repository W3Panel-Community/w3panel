-- Migration 0019 : comptes ACME-DNS des sites (DNS-01 automatique, G-191). Table propre au Go.
-- Un compte par enregistrement délégué : « _acme-challenge.<nom> » d'un nom du certificat
-- (« exemple.fr » et « *.exemple.fr » partagent « _acme-challenge.exemple.fr »). Le CNAME de
-- cet enregistrement vers fulldomain est créé une fois chez le fournisseur DNS du domaine.
--   record_name   : « _acme-challenge.<nom> »
--   username      : identifiant du compte sur le serveur ACME-DNS
--   password      : mot de passe du compte, chiffré par le secret de l'application
--   subdomain     : sous-domaine du compte dans la zone du serveur
--   fulldomain    : cible du CNAME (« <sous-domaine>.<zone> »)
--   cname_ok      : 1 si le CNAME a été vu au dernier contrôle
--   cname_checked_at : date du dernier contrôle
CREATE TABLE w3panel_acmedns_account (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL,
    record_name VARCHAR(255) NOT NULL,
    username VARCHAR(64) NOT NULL,
    password TEXT NOT NULL,
    subdomain VARCHAR(64) NOT NULL,
    fulldomain VARCHAR(255) NOT NULL,
    cname_ok INTEGER NOT NULL DEFAULT 0,
    cname_checked_at DATETIME DEFAULT NULL
);
CREATE UNIQUE INDEX w3panel_acmedns_account_record_idx ON w3panel_acmedns_account (site_id, record_name);

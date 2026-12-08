-- Migration 0020 : compte ACME-DNS du domaine personnalisé du panneau (DNS-01 automatique du
-- certificat du panneau, G-193). Table propre au Go, mêmes colonnes que
-- w3panel_acmedns_account sans site : le domaine du panneau n'est pas un site, et la règle
-- G-005 interdit de rendre site_id facultatif dans la table des sites. Un compte par
-- enregistrement « _acme-challenge.<domaine> » ; le CNAME vers fulldomain est créé une fois
-- chez le fournisseur DNS du domaine.
CREATE TABLE w3panel_acmedns_panel_account (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    created_at DATETIME NOT NULL,
    record_name VARCHAR(255) NOT NULL,
    username VARCHAR(64) NOT NULL,
    password TEXT NOT NULL,
    subdomain VARCHAR(64) NOT NULL,
    fulldomain VARCHAR(255) NOT NULL,
    cname_ok INTEGER NOT NULL DEFAULT 0,
    cname_checked_at DATETIME DEFAULT NULL
);
CREATE UNIQUE INDEX w3panel_acmedns_panel_account_record_idx ON w3panel_acmedns_panel_account (record_name);

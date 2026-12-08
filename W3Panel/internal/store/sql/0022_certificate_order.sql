-- Migration 0022 : commandes de certificats Let's Encrypt demandées pour chaque site (AG-07,
-- G-199). Une ligne par commande demandée par une personne (panneau, API, CLI : HTTP-01,
-- DNS-01 manuel, ACME-DNS, renouvellement immédiat), réussie ou non ; les renouvellements de la
-- tâche quotidienne n'y figurent pas. Sert à limiter les commandes d'un site (5 par 3 heures) :
-- sans limite, un compte qui bouclait sur « Request » ou « Issue » épuisait les quotas du compte
-- ACME commun, et plus aucun site ni le domaine du panneau n'obtenait de certificat. Lignes
-- de plus d'un jour retirées à chaque demande ; retirées avec le site.
CREATE TABLE w3panel_certificate_order (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL
);
CREATE INDEX w3panel_certificate_order_site_idx ON w3panel_certificate_order (site_id, created_at);

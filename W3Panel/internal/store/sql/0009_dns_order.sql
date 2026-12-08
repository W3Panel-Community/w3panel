-- Migration 0009 : commandes Let's Encrypt par DNS-01 manuel en attente (décision G-078).
-- Table propre au Go. Une ligne par site au plus : la commande ACME ouverte, dont
-- l'utilisateur doit publier lui-même les enregistrements TXT avant de lancer la validation.
-- Supprimée quand le certificat est émis, quand l'utilisateur l'abandonne, avec le site
-- (clé étrangère), ou remplacée par une nouvelle commande.
--   domains          : noms du certificat, séparés par des virgules (jokers « *.domaine » admis)
--   order_url        : adresse de la commande chez l'autorité ACME
--   challenges       : défis à publier, en JSON (nom, valeur TXT, adresses du défi et de
--                      l'autorisation) ; aucune donnée secrète : les valeurs TXT sont publiques
--   expires_at       : échéance de la commande annoncée par l'autorité (UTC)
--   status           : « pending » (TXT à publier) ou « invalid » (validation refusée)
--   renew_certificate_id : certificat renouvelé en place par cette commande, sinon NULL
--   last_error       : message du dernier refus de l'autorité
CREATE TABLE w3panel_dns_order (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL,
    domains TEXT NOT NULL,
    order_url TEXT NOT NULL,
    challenges TEXT NOT NULL,
    expires_at DATETIME DEFAULT NULL,
    status VARCHAR(16) NOT NULL,
    renew_certificate_id INTEGER DEFAULT NULL REFERENCES certificate (id) ON DELETE SET NULL,
    last_error TEXT DEFAULT NULL
);
CREATE UNIQUE INDEX w3panel_dns_order_site_idx ON w3panel_dns_order (site_id);

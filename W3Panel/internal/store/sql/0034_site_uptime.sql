-- Migration 0034 : état de la sonde de disponibilité de chaque site (G-306), relevé chaque minute
-- par le panneau (requête HTTPS vers nginx sur 127.0.0.1:443, nom du site en SNI). Ajout seulement.
--   up         : 1 si la dernière sonde a réussi (réponse sous 500), 0 sinon
--   failures   : échecs de suite (remis à 0 au premier succès)
--   last_code  : code HTTP de la dernière réponse (0 : aucune réponse)
--   last_error : raison du dernier échec sans réponse (connexion, TLS, délai), vide sinon
--   down_since : date du premier échec de la série en cours (NULL : site en ligne)
--   alerted    : 1 quand la panne a été notifiée (5 échecs de suite), jusqu'au retour
--   checked_at : date de la dernière sonde
CREATE TABLE w3panel_site_uptime (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    up INTEGER NOT NULL DEFAULT 1,
    failures INTEGER NOT NULL DEFAULT 0,
    last_code INTEGER NOT NULL DEFAULT 0,
    last_error TEXT NOT NULL DEFAULT '',
    down_since DATETIME,
    alerted INTEGER NOT NULL DEFAULT 0,
    checked_at DATETIME NOT NULL
);

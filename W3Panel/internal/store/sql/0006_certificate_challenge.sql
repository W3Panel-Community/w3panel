-- Migration 0006 : défi ACME utilisé à l'émission d'un certificat Let's Encrypt (décision
-- G-069, DNS-01 par Cloudflare, retiré par G-077 ; repris par G-078, DNS-01 manuel). NULL :
-- HTTP-01 (certificats existants, importés ou auto-signés) ; « dns-01 » : validation par
-- enregistrement TXT publié par l'utilisateur. Ajout seulement : colonne facultative.
ALTER TABLE certificate ADD COLUMN challenge_type VARCHAR(16) DEFAULT NULL;

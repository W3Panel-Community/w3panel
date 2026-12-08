-- Module Git, migration 4 (lot L3 de docs/todo_publication-git.md, §10). Ajout seulement.
--
-- w3panel_git_key.write_access : clé créée pour envoyer les commits du site (interrupteur
--   « This site can push its changes », D12) ; elle est supprimée quand l'interrupteur est
--   éteint ou que le dépôt est délié. 0 : clé de lecture (toutes les clés d'avant L3).
ALTER TABLE w3panel_git_key ADD COLUMN write_access INTEGER NOT NULL DEFAULT 0;

-- w3panel_site_git.owner : propriétaire du dépôt distant noté à la liaison (D10, D11) :
--   client (le site avait un client), host (hébergeur) ; vide pour un dépôt relié avant L3,
--   noté la première fois que l'envoi est permis.
-- w3panel_site_git.public : dépôt lisible sans identifiant, détecté à la liaison (D6).
ALTER TABLE w3panel_site_git ADD COLUMN owner VARCHAR(8) NOT NULL DEFAULT '';
ALTER TABLE w3panel_site_git ADD COLUMN public INTEGER NOT NULL DEFAULT 0;

-- w3panel_git_identity : identité Git du site (D3), auteur des commits faits depuis le
-- panneau et du rebase d'un Pull ; absente : « W3Panel <noreply@domaine du site> ». Gardée quand
-- le dépôt est délié ; effacée avec le site.
CREATE TABLE w3panel_git_identity (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(254) NOT NULL,
    updated_by VARCHAR(180) NOT NULL,
    updated_at DATETIME NOT NULL
);

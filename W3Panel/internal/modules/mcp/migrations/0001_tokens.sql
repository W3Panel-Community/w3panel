-- Module MCP, migration 1 (docs/todo_module-mcp.md, lot M1). Ajout seulement. Jetons rattachés
-- au site et à leur propriétaire (ON DELETE CASCADE) : supprimer un site ou un compte efface ses
-- jetons, même module désactivé ou absent du binaire.
--
-- w3panel_mcp_token : jeton d'accès d'un client MCP aux fichiers d'un site.
--   public_id     : identifiant public du jeton (partie lisible « lpmcp_<public_id>_… »)
--   secret_hash   : empreinte SHA-256 (hexadécimale) du secret ; le secret n'est jamais gardé
--   name          : nom choisi (1 à 64 caractères)
--   user_id       : propriétaire (compte du panneau qui l'a créé)
--   expires_at    : fin de validité (7, 30, 90 ou 365 jours après la création ; jamais vide)
--   last_used_at  : dernière requête acceptée (écrite au plus une fois par minute)
--   revoked_at, revoked_by : révocation (compte du panneau qui l'a faite)
CREATE TABLE w3panel_mcp_token (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES user (id) ON DELETE CASCADE,
    public_id VARCHAR(16) NOT NULL UNIQUE,
    secret_hash VARCHAR(64) NOT NULL,
    name VARCHAR(64) NOT NULL,
    created_at DATETIME NOT NULL,
    expires_at DATETIME NOT NULL,
    last_used_at DATETIME,
    revoked_at DATETIME,
    revoked_by VARCHAR(180) NOT NULL DEFAULT ''
);
CREATE INDEX w3panel_mcp_token_site ON w3panel_mcp_token (site_id);
CREATE INDEX w3panel_mcp_token_user ON w3panel_mcp_token (user_id);

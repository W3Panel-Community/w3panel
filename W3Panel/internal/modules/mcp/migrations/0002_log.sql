-- Module MCP, migration 2 (docs/todo_module-mcp.md, §5, lot M2). Ajout seulement.
--
-- w3panel_mcp_log : appels d'outils des clients MCP, gardés 90 jours (D7). Jamais le jeton,
-- jamais le contenu des fichiers. Rattaché au site (ON DELETE CASCADE) ; le jeton et le
-- propriétaire sont recopiés (identifiant public, nom du compte) : le journal survit à la
-- révocation ou à l'effacement du jeton.
--   token_public_id : identifiant public du jeton (« lpmcp_<token_public_id>_… »)
--   token_name      : nom du jeton à l'appel
--   user_name       : propriétaire du jeton
--   tool            : outil appelé
--   path            : chemin relatif au dossier autorisé (vide si l'outil n'en a pas)
--   result          : ok, ou code d'erreur de l'outil
--   ip              : adresse du client
CREATE TABLE w3panel_mcp_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    token_public_id VARCHAR(16) NOT NULL,
    token_name VARCHAR(64) NOT NULL,
    user_name VARCHAR(180) NOT NULL,
    tool VARCHAR(64) NOT NULL,
    path VARCHAR(4096) NOT NULL DEFAULT '',
    result VARCHAR(64) NOT NULL,
    ip VARCHAR(45) NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL
);
CREATE INDEX w3panel_mcp_log_site ON w3panel_mcp_log (site_id, created_at);

-- Module MCP, migration 3 (G-427). Ajout seulement.
--
-- w3panel_mcp_token.read_only : 1 pour un jeton en lecture seule (outils de lecture seuls :
-- fichiers, bases, journaux, vhost, informations du site) ; 0 pour un accès complet. Fixé à la
-- création, jamais changé ; les jetons d'avant la migration gardent l'accès complet.
ALTER TABLE w3panel_mcp_token ADD COLUMN read_only INTEGER NOT NULL DEFAULT 0;

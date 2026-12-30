-- Module MCP, migration 4 (G-463). Ajout seulement.
--
-- w3panel_mcp_token.access : accès du jeton, fixé à la création, jamais changé.
--   read  : lecture seule ;
--   write : lecture et écriture (fichiers du site, lignes des bases) ;
--   full  : accès complet (en plus : bases, tables, utilisateurs SQL et réglages du site).
-- Les jetons d'avant gardent leur accès : read_only 1 → read, 0 → full. read_only reste écrite,
-- à 1 pour tout jeton qui n'a pas l'accès complet : une version d'avant, qui ne connaît que cette
-- colonne, ne lui donne jamais plus que son accès.
ALTER TABLE w3panel_mcp_token ADD COLUMN access VARCHAR(8) NOT NULL DEFAULT 'read';
UPDATE w3panel_mcp_token SET access = 'full' WHERE read_only = 0;

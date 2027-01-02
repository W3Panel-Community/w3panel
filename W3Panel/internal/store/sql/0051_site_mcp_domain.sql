-- Migration 0051 : accès MCP d'un site par son propre domaine (G-504).
-- Ajout seulement. Une ligne par site qui a activé https://<domaine du site>/mcp ; sans ligne :
-- coupé, et le vhost du site n'a pas ce bloc. Elle part avec le site et n'est pas copiée vers un
-- Staging.
--   created_by : compte qui l'a activé
CREATE TABLE w3panel_site_mcp_domain (
    site_id INTEGER PRIMARY KEY NOT NULL REFERENCES site (id) ON DELETE CASCADE,
    created_by VARCHAR(180) NOT NULL DEFAULT '',
    created_at DATETIME NOT NULL
);

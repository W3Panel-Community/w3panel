package siteproxy

import (
	"context"
	"strings"

	"w3panel/internal/proxyconf"
)

// Document d'un reverse proxy lu et remplacé en entier, et son journal d'audit : ce que partagent
// le panneau, l'API, wpanelctl et MCP (todo_reverse-proxy-natif.md, lot R2, G-490).

// Événements d'audit partagés.
const (
	// EventDocument : document remplacé en entier (API, wpanelctl, MCP).
	EventDocument = "SITE_REVERSE_PROXY_DOCUMENT"
	// EventReset : retour au vhost simple, configuration effacée.
	EventReset = "SITE_REVERSE_PROXY_RESET"
	// EventCachePurge : cache vidé, ou adresse retirée du cache.
	EventCachePurge = "SITE_REVERSE_PROXY_CACHE_PURGE"
)

// Document : configuration d'un reverse proxy : celle qui est enregistrée, ou, pour un site simple,
// celle que donne son adresse, comme dans ses onglets. Rien n'est écrit. Un vhost manuel n'en a
// pas : refusé (CodeManualVhost), avec la raison.
func (s *Service) Document(ctx context.Context, siteID int64) (*proxyconf.Config, error) {
	p, err := s.Read(ctx, siteID)
	if err != nil {
		return nil, err
	}
	if p.Mode == proxyconf.ModeManual {
		return nil, refusal(proxyconf.CodeManualVhost, p.Reason)
	}
	return p.Config, nil
}

// DocumentAudit : données d'un document remplacé. Ni adresse ni valeur d'en-tête.
func DocumentAudit(domain string, c *proxyconf.Config) map[string]any {
	return map[string]any{"site": domain, "groups": len(c.Groups), "rules": len(c.Rules), "cache": c.Cache != nil && c.Cache.Enabled}
}

// PurgeAudit : données d'une purge (hosts et path rendus par Purge). Les arguments d'une adresse n'y
// vont pas.
func PurgeAudit(domain string, hosts []string, path string) map[string]any {
	audit := map[string]any{"site": domain, "all": len(hosts) == 0}
	if len(hosts) > 0 {
		audit["path"], _, _ = strings.Cut(path, "?")
		audit["hosts"] = len(hosts)
	}
	return audit
}

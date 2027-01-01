package advproxy

import (
	"context"
	"errors"
	"strings"

	"w3panel/internal/proxyconf"
)

// EventCachePurge : cache vidé par l'API ou par wpanelctl (même nom que celui du panneau).
const EventCachePurge = "SITE_REVERSE_PROXY_CACHE_PURGE"

// Messages (anglais).
const (
	MsgCachePurged        = "The cache of the site was emptied."
	MsgCacheAddressPurged = "The address was removed from the cache."
	MsgCachePurgeFailed   = "The cache could not be emptied."
)

// proxy : reverse proxy configuré. Un site simple ou à vhost manuel n'a pas de document à rendre.
func (m *Module) proxy(ctx context.Context, siteID int64) (*proxyconf.Proxy, error) {
	if m.host == nil {
		return nil, errNoHost
	}
	p, err := m.host.Read(ctx, siteID)
	if err != nil {
		return nil, err
	}
	if p.Mode != proxyconf.ModeConfigured {
		return nil, &proxyconf.Error{Code: proxyconf.CodeNotHeld, Message: proxyconf.MsgNotConfigured}
	}
	return p, nil
}

// save enregistre un document et le met en service, au nom de by. Le cadre a déjà contrôlé qui
// appelle : rôle de la clé pour l'API, root pour wpanelctl.
func (m *Module) save(ctx context.Context, by string, siteID int64, c *proxyconf.Config) error {
	if _, err := m.proxy(ctx, siteID); err != nil {
		return err
	}
	return m.host.Save(ctx, siteID, by, c)
}

// purge vide le cache du site (raw vide), ou en retire une adresse ; rend les noms et le chemin
// retirés (aucun pour le site entier). Une panne (commande de root) devient un message sans détail
// technique.
func (m *Module) purge(ctx context.Context, siteID int64, raw string) (hosts []string, path string, err error) {
	hosts, path, err = m.host.Purge(ctx, siteID, raw)
	var pe *proxyconf.Error
	if err != nil && !errors.As(err, &pe) {
		err = &proxyconf.Error{Message: MsgCachePurgeFailed}
	}
	return hosts, path, err
}

// purgeAudit : données d'une purge pour le journal d'audit. Les arguments d'une adresse n'y vont
// pas.
func purgeAudit(domain string, hosts []string, path string) map[string]any {
	audit := map[string]any{"site": domain, "all": len(hosts) == 0}
	if len(hosts) > 0 {
		audit["path"], _, _ = strings.Cut(path, "?")
		audit["hosts"] = len(hosts)
	}
	return audit
}

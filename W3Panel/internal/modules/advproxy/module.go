// Package advproxy : module Advanced Proxy de W3Panel (todo_advanced-proxy.md, lot P0, G-480).
// Il ne garde que les routes de l'API et les commandes d'un reverse proxy, jusqu'à ce que celles du
// cœur les remplacent (todo_reverse-proxy-natif.md, lots R2 et R3). Document, contrôle et rendu sont
// dans internal/proxyconf ; enregistrement, mise en service et cache dans internal/siteproxy
// (G-488) ; pages dans internal/panel (G-489).
package advproxy

import "w3panel/internal/module"

var _ module.ProxyModule = (*Module)(nil)

// Name : nom du module.
const Name = "advproxy"

// Module : module Advanced Proxy.
type Module struct {
	host module.ProxyHost
}

func init() { module.Register(&Module{}) }

func (m *Module) Name() string  { return Name }
func (m *Module) Title() string { return "Advanced Proxy" }
func (m *Module) Description() string {
	return "API routes and wpanelctl commands of the reverse proxies: routing, load balancing and cache."
}

// Requirements : aucun programme de plus que ceux de W3Panel (le nginx de la distribution).
func (m *Module) Requirements() []module.Requirement { return nil }

// Migrations : aucune table, la configuration est au cœur (w3panel_site_proxy, G-488).
func (m *Module) Migrations() []module.Migration { return nil }

// RegisterProxy reçoit les opérations du cœur.
func (m *Module) RegisterProxy(h module.ProxyHost) { m.host = h }

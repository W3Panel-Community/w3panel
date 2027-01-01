// Package advproxy : module Advanced Proxy de W3Panel (todo_advanced-proxy.md, lot P0, G-480).
// Il ajoute à un reverse proxy trois fonctions : Routing, Load Balancing et Cache.
//
// Le site garde le type « reverse-proxy ». Il est un proxy avancé quand il est coché pour le
// module. Depuis le lot R0 de todo_reverse-proxy-natif.md (G-488), ce module n'est plus qu'une
// façade : document, contrôle et rendu sont dans internal/proxyconf, enregistrement, mise en
// service et cache dans internal/siteproxy. Il garde les pages, les routes de l'API et les
// commandes, jusqu'à ce que celles du cœur les remplacent (lots R1 à R3).
package advproxy

import "w3panel/internal/module"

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
	return "Turn a reverse proxy into an advanced proxy: routing by domain and by path, load balancing between several backends, and cache."
}

// Requirements : aucun programme de plus que ceux de W3Panel (le nginx de la distribution).
func (m *Module) Requirements() []module.Requirement { return nil }

// Migrations : aucune table, la configuration est au cœur (w3panel_site_proxy, G-488).
func (m *Module) Migrations() []module.Migration { return nil }

// Onglets : adresses sous /site/<domaine>/advproxy.
const (
	tabRouting   = "advproxy-routing"
	tabBalancing = "advproxy-balancing"
	tabCache     = "advproxy-cache"
)

// proxyOnly : seul type de site du module.
var proxyOnly = []string{module.TypeReverseProxy}

// SiteTabs : trois onglets, sur les reverse proxys seulement.
func (m *Module) SiteTabs() []module.Tab {
	return []module.Tab{
		{Key: tabRouting, Label: "Routing", Icon: "branch", Page: Name + "/routing", Types: proxyOnly},
		{Key: tabBalancing, Label: "Load Balancing", Icon: "instance", Page: Name + "/balancing", Types: proxyOnly},
		{Key: tabCache, Label: "Cache", Icon: "gauge", Page: Name + "/cache", Types: proxyOnly},
	}
}

// NewSiteCard : carte de la page « Créer un site ».
func (m *Module) NewSiteCard() module.NewSiteCard {
	return module.NewSiteCard{Label: "Create an Advanced Proxy", Badge: "⇄+", Title: "New Advanced Proxy", URLLabel: "First Backend Url"}
}

// RegisterProxy reçoit les opérations du cœur.
func (m *Module) RegisterProxy(h module.ProxyHost) { m.host = h }

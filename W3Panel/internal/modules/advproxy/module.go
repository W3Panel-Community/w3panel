// Package advproxy : module Advanced Proxy de W3Panel (todo_advanced-proxy.md, lot P0, G-480).
// Il ajoute à un reverse proxy trois fonctions : Routing, Load Balancing et Cache.
//
// Le site garde le type « reverse-proxy ». Il est un proxy avancé quand il est coché pour le
// module : son vhost est alors écrit par le module, à partir d'un document JSON contrôlé, et ne
// se modifie plus à la main. Le module ne touche à nginx que par le cœur (module.ProxyHost) :
// contrôle par root, « nginx -t », rechargement et retour arrière sont ceux de tous les vhosts.
//
// Lot P0, le socle : conversion d'un reverse proxy simple dans les deux sens, carte de création,
// document, validation, rendu d'un groupe et de la règle par défaut, lecteur du journal d'accès,
// trois onglets qui montrent la configuration. Les réglages viennent avec les lots P1 à P3.
package advproxy

import (
	_ "embed"

	"w3panel/internal/module"
)

// Name : nom du module.
const Name = "advproxy"

//go:embed migrations/0001_advproxy.sql
var migration0001 string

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

func (m *Module) Migrations() []module.Migration {
	return []module.Migration{{Version: 1, Name: "advproxy", SQL: migration0001}}
}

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

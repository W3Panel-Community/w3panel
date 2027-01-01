package advproxy

import (
	"net/http"
	"strconv"

	"w3panel/internal/module"
)

// Onglets Routing, Load Balancing et Cache d'un proxy avancé. Lot P0 : ils montrent la
// configuration en service, sans formulaire ; les réglages viennent avec les lots P1 à P3 et
// passeront tous par Module.Save. Tous ceux qui ont accès au site lisent ; un Client ne fera que
// lire (décision D1).

const templateDir = "Module/Advproxy/"

var (
	_ module.ProxyModule    = (*Module)(nil)
	_ module.PanelModule    = (*Module)(nil)
	_ module.SiteTabsModule = (*Module)(nil)
	_ module.SiteDataModule = (*Module)(nil)
)

func tabURL(domain, tab string) string { return "/site/" + domain + "/" + Name + "/" + tab }

// RegisterPanel : les trois onglets ; /site/<domaine>/advproxy mène au premier.
func (m *Module) RegisterPanel(h module.PanelHost) {
	page := func(tab, template string) {
		h.HandleFunc("GET "+module.SitePagePrefix(Name)+"/"+tab, func(w http.ResponseWriter, r *http.Request) {
			s, ok := h.Site(w, r)
			if !ok {
				return
			}
			st, err := Load(r.Context(), h.DB(), s.ID)
			if err != nil || st == nil {
				// Site coché sans document lisible : rien à montrer, et rien à deviner.
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			u := h.User(r)
			h.RenderSite(w, r, templateDir+template, s, view(h, r, st.Config, u.Role == "ROLE_ADMIN" || u.Role == "ROLE_SITE_MANAGER"))
		})
	}
	page("routing", "routing.html.twig")
	page("balancing", "balancing.html.twig")
	page("cache", "cache.html.twig")
	h.HandleFunc("GET "+module.SitePagePrefix(Name), func(w http.ResponseWriter, r *http.Request) {
		if s, ok := h.Site(w, r); ok {
			http.Redirect(w, r, tabURL(s.Domain, "routing"), http.StatusFound)
		}
	})
}

// Libellés des valeurs des listes fermées (anglais, traduits par le catalogue).
var (
	presetLabels = map[string]string{PresetHTTP: "HTTP", PresetWebSocket: "WebSocket"}
	methodLabels = map[string]string{MethodRoundRobin: "Round robin"}
	roleLabels   = map[string]string{RoleActive: "Active"}
)

// view : données des trois gabarits. canEdit : administrateur ou gestionnaire de sites.
func view(h module.PanelHost, r *http.Request, c *Config, canEdit bool) map[string]any {
	tr := func(s string) string { return h.Translate(r, s) }
	groups := []any{}
	for _, g := range c.Groups {
		backends := []any{}
		for _, b := range g.Backends {
			backends = append(backends, map[string]any{"address": b.Address(), "byName": b.IsName(), "weight": strconv.Itoa(b.Weight), "role": tr(roleLabels[b.Role])})
		}
		groups = append(groups, map[string]any{"id": g.ID, "name": g.Name, "scheme": g.Scheme, "method": tr(methodLabels[g.Method]), "backends": backends})
	}
	rules := []any{}
	for _, ru := range c.Rules {
		name := ru.Group
		if g := c.Group(ru.Group); g != nil {
			name = g.Name
		}
		rules = append(rules, map[string]any{"domain": ru.Domain, "path": ru.Path, "group": name, "preset": tr(presetLabels[ru.Preset]),
			"timeout": strconv.Itoa(presetTimeout[ru.Preset]), "rewrite": ru.Rewrite.Mode, "rewriteTo": ru.Rewrite.To})
	}
	return map[string]any{"groups": groups, "rules": rules, "canEdit": canEdit}
}

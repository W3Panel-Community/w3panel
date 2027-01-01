package panel

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"w3panel/internal/module"
	"w3panel/internal/proxyconf"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/siteproxy"
	"w3panel/internal/web"
)

// Modules qui tiennent le vhost de reverse proxys (module.ProxyModule, todo_advanced-proxy.md,
// lot P0, G-480) : opérations prêtées, carte de « Créer un site », conversion d'un site depuis la
// page Modules. La case d'un site et son vhost changent ensemble : cocher confie le vhost au
// module, décocher le rend au cœur.

// EventModuleSiteFailed : un site n'a pas pu être confié à un module ou lui être repris.
const EventModuleSiteFailed = "MODULE_SITE_ACCESS_FAILED"

// proxyHost : opérations du cœur prêtées au module name.
func (p *Panel) proxyHost(name string) module.ProxyHost {
	return &siteproxy.Service{Ops: p.siteOperations(), Module: name}
}

// proxyErrorText : texte d'un refus pour l'utilisateur, traduit ; une autre erreur est rendue
// telle quelle.
func (p *Panel) proxyErrorText(r *http.Request, err error) string {
	var pe *proxyconf.Error
	if errors.As(err, &pe) {
		return pe.Text(p.translator(r))
	}
	return err.Error()
}

// enabledProxyModule : module activé de ce nom qui tient des vhosts (nil sinon).
func (p *Panel) enabledProxyModule(ctx context.Context, name string) module.ProxyModule {
	pm, ok := p.modules().Get(name).(module.ProxyModule)
	if !ok {
		return nil
	}
	if on, err := module.Enabled(ctx, p.DB, name); err != nil || !on {
		return nil
	}
	return pm
}

// proxyModuleCards : cartes de /site/new des modules activés qui tiennent des vhosts.
func (p *Panel) proxyModuleCards(r *http.Request) []any {
	out := []any{}
	tr := p.translator(r)
	for _, m := range p.modules().All() {
		if pm := p.enabledProxyModule(r.Context(), m.Name()); pm != nil {
			c := pm.NewSiteCard()
			out = append(out, map[string]any{"id": m.Name(), "label": tr(c.Label), "badge": c.Badge})
		}
	}
	return out
}

// registerProxyModulePages : page de création de chaque module qui tient des vhosts, à
// /site/new/<nom> (nom fixe : pas de conflit avec /site/{domainName}/…). Module désactivé : 404.
func (p *Panel) registerProxyModulePages(mux *http.ServeMux) {
	for _, m := range p.modules().All() {
		if _, ok := m.(module.ProxyModule); !ok {
			continue
		}
		name := m.Name()
		h := func(w http.ResponseWriter, r *http.Request) { p.newProxySite(w, r, name) }
		mux.HandleFunc("GET /site/new/"+name, h)
		mux.HandleFunc("POST /site/new/"+name, h)
	}
}

// newProxySite : formulaire de création d'un reverse proxy, au nom du module. Le site est créé par
// le cœur, comme un reverse proxy simple, puis confié au module. Si le module le refuse, le site
// reste un reverse proxy simple, et la page le dit.
func (p *Panel) newProxySite(w http.ResponseWriter, r *http.Request, name string) {
	pm := p.enabledProxyModule(r.Context(), name)
	if pm == nil {
		http.NotFound(w, r)
		return
	}
	card := pm.NewSiteCard()
	p.newSiteAs(w, r, "reverse-proxy", &newSiteVariant{action: "/site/new/" + name, title: card.Title, urlLabel: card.URLLabel,
		created: func(r *http.Request, siteID int64, data map[string]any) {
			data["module"] = name
			// Sans l'annulation de la requête : le site existe, la suite ne s'arrête pas en chemin.
			if err := pm.TakeSite(context.WithoutCancel(r.Context()), siteID, true); err != nil {
				web.LoggerFrom(r.Context()).Error("site confié au module", "module", name, "erreur", err)
				data["moduleError"] = err.Error()
				session.From(r.Context()).AddFlash("warning", p.translator(r)("The site was created as a simple reverse proxy: the module could not take it.")+" "+p.proxyErrorText(r, err))
			}
		}})
}

// proxyModuleSites : accordéon « Sites » d'un module qui tient des vhosts. Chaque site coché lui
// est confié, chaque site décoché lui est repris, un par un : un site refusé (vhost modifié à la
// main, refus de nginx) garde son état et n'empêche pas les autres. want : sites cochés.
func (p *Panel) proxyModuleSites(w http.ResponseWriter, r *http.Request, pm module.ProxyModule, want map[int64]bool, domains map[int64]string, back string) {
	ctx := context.WithoutCancel(r.Context()) // chaque vhost va au bout, même si le navigateur part
	sess := session.From(r.Context())
	tr := p.translator(r)
	name := pm.Name()
	defer func() { http.Redirect(w, r, back, http.StatusFound) }()
	held, err := module.SitesAllowed(ctx, p.DB, name)
	if err != nil {
		p.actionFailed(r, err)
		return
	}
	ids := make([]int64, 0, len(domains))
	for id := range domains {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b int64) int { return strings.Compare(domains[a], domains[b]) })
	extendForLongOperation(w)                // un « nginx -t » et un rechargement par site
	added, removed := []string{}, []string{} // listes vides, jamais null, au journal d'audit
	failed := map[string]string{}
	for _, id := range ids {
		var err error
		switch {
		case want[id] && !held[id]:
			if err = pm.TakeSite(ctx, id, false); err == nil {
				added = append(added, domains[id])
			}
		case !want[id] && held[id]:
			if err = pm.ReleaseSite(ctx, id); err == nil {
				removed = append(removed, domains[id])
			}
		}
		if err != nil {
			web.LoggerFrom(r.Context()).Error("site d'un module", "module", name, "site", domains[id], "erreur", err)
			failed[domains[id]] = err.Error()
			sess.AddFlash("danger", domains[id]+": "+p.proxyErrorText(r, err))
		}
	}
	if len(added) > 0 || len(removed) > 0 {
		p.audit(r, EventModuleSiteAccess, map[string]any{"module": name, "enabled": added, "disabled": removed})
	}
	if len(failed) > 0 {
		p.audit(r, EventModuleSiteFailed, map[string]any{"module": name, "sites": failed})
	}
	if len(failed) == 0 || len(added) > 0 || len(removed) > 0 {
		sess.AddFlash("success", tr("Access to the modules by site has been saved."))
	}
}

// vhostOwner : module qui tient le vhost du site (vide : aucun). Lecture impossible : journalisée,
// et le site est traité comme tenu, pour ne pas ouvrir l'éditeur sur un vhost généré.
func (p *Panel) vhostOwner(r *http.Request, s *site.Site) string {
	if s.Type != site.TypeReverseProxy {
		return ""
	}
	owner, err := module.VhostOwner(r.Context(), p.DB, s.ID)
	if err != nil {
		web.LoggerFrom(r.Context()).Error("module qui tient le vhost", "site", s.DomainName, "erreur", err)
		return "?"
	}
	return owner
}

// vhostOwnerLink : premier onglet du module qui tient le vhost du site, pour y renvoyer depuis
// Paramètres : adresse et libellé traduit ; vides si le module n'est pas utilisable (désactivé ou
// absent du binaire).
func (p *Panel) vhostOwnerLink(r *http.Request, s *site.Site, owner string) (href, label string) {
	tm, ok := p.modules().Get(owner).(module.SiteTabsModule)
	if !ok {
		return "", ""
	}
	if usable, err := module.SiteUsable(r.Context(), p.DB, owner, s.ID); err != nil || !usable {
		return "", ""
	}
	for _, t := range tm.SiteTabs() {
		if len(t.Types) == 0 || slices.Contains(t.Types, s.Type) {
			return "/site/" + url.PathEscape(s.DomainName) + "/" + strings.TrimPrefix(t.Page, "/"), p.translator(r)(t.Label)
		}
	}
	return "", ""
}

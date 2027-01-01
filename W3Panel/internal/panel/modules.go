package panel

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"time"

	"w3panel/internal/backup"
	"w3panel/internal/i18n"
	"w3panel/internal/module"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/sitestaging"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/web"
)

// Système de modules (docs/todo_module-git.md, lot M0, G-332) : pages et onglets des modules
// compilés, derrière le garde d'activation ; page Modules du menu principal (G-355 ; avant :
// Paramètres > Modules, dont les adresses sont redirigées).

const (
	modulesPage = "/admin/modules"
	// legacyModulesPage : ancienne adresse (onglet de Paramètres jusqu'à G-355), redirigée.
	legacyModulesPage = "/admin/settings/modules"
	modulesCSRF       = "admin_modules"
	// Événements du journal d'audit.
	EventModuleEnable  = "MODULE_ENABLE"
	EventModuleDisable = "MODULE_DISABLE"
	// EventModuleSiteAccess : modules permis site par site changés (G-350).
	EventModuleSiteAccess = "MODULE_SITE_ACCESS"
	// EventModuleNewSites : accès d'office des nouveaux sites changé (G-477).
	EventModuleNewSites = "MODULE_NEW_SITES"
)

// modules : registre des modules (Panel.Modules, sinon celui du binaire).
func (p *Panel) modules() *module.Registry {
	if p.Modules != nil {
		return p.Modules
	}
	return module.Default
}

// moduleManager : activation et état des modules.
func (p *Panel) moduleManager() *module.Manager {
	return &module.Manager{DB: p.DB, Registry: p.modules(), Now: p.Now, Executable: p.ModuleExecutable}
}

// registerModulePages : page Modules, puis pages des modules compilés.
func (p *Panel) registerModulePages(mux *http.ServeMux) {
	mux.HandleFunc("GET "+modulesPage, p.adminModules)
	mux.HandleFunc("POST "+modulesPage, p.adminModulesAction)
	p.registerExtModulePages(mux)
	p.registerProxyModulePages(mux)
	// Anciennes adresses (favoris) : page et réglages des modules, redirigés (G-355).
	mux.HandleFunc("GET "+legacyModulesPage, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, modulesPage, http.StatusMovedPermanently)
	})
	mux.HandleFunc("GET "+legacyModulesPage+"/{rest...}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, modulesPage+"/"+r.PathValue("rest"), http.StatusMovedPermanently)
	})
	for _, m := range p.modules().All() {
		if sm, ok := m.(module.StagingModule); ok { // avant ses pages, qui s'en servent
			sm.RegisterStaging(p.stagingHost())
		}
		if pm, ok := m.(module.ProxyModule); ok { // de même (G-480)
			pm.RegisterProxy(p.proxyHost(m.Name()))
		}
		if pm, ok := m.(module.PanelModule); ok {
			pm.RegisterPanel(&moduleHost{p: p, mux: mux, name: m.Name()})
		}
	}
}

// stagingHost : opérations de Staging prêtées au module « staging » (G-451).
func (p *Panel) stagingHost() module.StagingHost {
	if p.Staging != nil {
		return p.Staging
	}
	return &sitestaging.Service{DB: p.DB, Run: p.System, Sites: p.creator(), Ops: p.siteOperations(), Databases: p.Databases,
		Dumps: &backup.Dumps{DB: p.DB, Databases: p.Databases, Run: p.System}, Security: p.security(), Now: p.Now,
		Background: func(f func(ctx context.Context)) { p.goBackground(context.Background(), f) }}
}

// moduleHost : module.PanelHost d'un module.
type moduleHost struct {
	p    *Panel
	mux  *http.ServeMux
	name string
}

// HandleFunc déclare une page du module derrière le garde d'activation : module désactivé ou
// état illisible, 404 comme une adresse inconnue.
func (h *moduleHost) HandleFunc(pattern string, fn http.HandlerFunc) {
	if err := module.CheckPagePattern(h.name, pattern); err != nil {
		panic(err)
	}
	name := h.name
	h.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		on, err := module.Enabled(r.Context(), h.p.DB, name)
		if err != nil {
			web.LoggerFrom(r.Context()).Error("état du module", "module", name, "erreur", err)
		}
		if !on {
			http.NotFound(w, r)
			return
		}
		// Page d'un site : le module doit aussi être permis pour ce site (G-350), pour tout le
		// monde. Site inconnu : laissé au module (Site renvoie vers la liste, comme le cœur).
		if domain := r.PathValue("domainName"); domain != "" && module.PerSite(h.p.modules().Get(name)) {
			usable, found, err := module.SiteUsableByDomain(r.Context(), h.p.DB, name, domain)
			if err != nil {
				web.LoggerFrom(r.Context()).Error("module permis pour le site", "module", name, "site", domain, "erreur", err)
			}
			if found && !usable {
				http.NotFound(w, r)
				return
			}
		}
		fn(w, r)
	})
}

func siteRef(ctx context.Context, db *store.DB, s *site.Site) (module.SiteRef, error) {
	php, err := site.Repo{DB: db}.PHPVersionOf(ctx, s.ID)
	if err != nil {
		return module.SiteRef{}, err
	}
	client, err := site.Repo{DB: db}.HasClient(ctx, s.ID)
	return module.SiteRef{ID: s.ID, Domain: s.DomainName, Type: s.Type, User: s.User, RootDirectory: s.RootDirectory, PHPVersion: php, HasClient: client}, err
}

func (h *moduleHost) Site(w http.ResponseWriter, r *http.Request) (module.SiteRef, bool) {
	s, ok := h.p.loadSite(w, r)
	if !ok {
		return module.SiteRef{}, false
	}
	// Module permis pour ce site (G-350) : sinon 404, comme un module désactivé.
	if module.PerSite(h.p.modules().Get(h.name)) {
		if usable, err := module.SiteUsable(r.Context(), h.p.DB, h.name, s.ID); err != nil || !usable {
			if err != nil {
				web.LoggerFrom(r.Context()).Error("module permis pour le site", "module", h.name, "site", s.DomainName, "erreur", err)
			}
			http.NotFound(w, r)
			return module.SiteRef{}, false
		}
	}
	ref, err := siteRef(r.Context(), h.p.DB, s)
	if err != nil {
		h.p.renderInternalError(w, r, err)
		return module.SiteRef{}, false
	}
	return ref, true
}

// Recheck : droits relus pour une connexion longue (module.PanelHost, G-352). Session relue
// par son cookie (déconnexion, autre session détruite, expiration), compte relu (supprimé,
// désactivé, rôle changé), accès au site, activation et case du module.
func (h *moduleHost) Recheck(r *http.Request, ref module.SiteRef) bool {
	ctx := r.Context()
	acct := h.p.liveUser(r)
	if acct == nil {
		return false
	}
	if !h.p.siteStillAllowed(ctx, acct, ref.ID, ref.Domain, ref.User) {
		return false
	}
	if module.PerSite(h.p.modules().Get(h.name)) {
		ok, err := module.SiteUsable(ctx, h.p.DB, h.name, ref.ID)
		return err == nil && ok
	}
	on, err := module.Enabled(ctx, h.p.DB, h.name)
	return err == nil && on
}

func (h *moduleHost) User(r *http.Request) module.UserRef {
	u := CurrentUser(r.Context())
	if u == nil {
		return module.UserRef{}
	}
	return module.UserRef{ID: u.ID, Name: u.UserName, Role: u.Role}
}

// RenderSite : objet « site » des gabarits relu par son identifiant (onglets du site).
func (h *moduleHost) RenderSite(w http.ResponseWriter, r *http.Request, name string, ref module.SiteRef, data map[string]any) {
	h.renderSite(w, r, name, ref, data, "")
}

// RenderSiteWithStyleNonce : RenderSite, avec un nonce de style propre à la réponse (G-353).
func (h *moduleHost) RenderSiteWithStyleNonce(w http.ResponseWriter, r *http.Request, name string, ref module.SiteRef, data map[string]any) {
	nonce, err := newStyleNonce()
	if err != nil {
		h.p.renderInternalError(w, r, err)
		return
	}
	h.renderSite(w, r, name, ref, data, nonce)
}

func (h *moduleHost) renderSite(w http.ResponseWriter, r *http.Request, name string, ref module.SiteRef, data map[string]any, nonce string) {
	s, err := site.Repo{DB: h.p.DB}.ByID(r.Context(), ref.ID)
	if err != nil || s == nil {
		if err == nil {
			err = errors.New("site introuvable : " + ref.Domain)
		}
		h.p.renderInternalError(w, r, err)
		return
	}
	out := map[string]any{}
	for k, v := range data {
		out[k] = v
	}
	out["site"] = siteMap(s, nil)
	if nonce != "" {
		out["styleNonce"] = nonce
	}
	h.p.renderPage(w, r, name, out, http.StatusOK, nonce)
}

func (h *moduleHost) Render(w http.ResponseWriter, r *http.Request, name string, data map[string]any) {
	h.p.render(w, r, name, data)
}

func (h *moduleHost) ValidCSRF(r *http.Request, id, token string) bool {
	s := session.From(r.Context())
	return s != nil && s.ValidCSRF(id, token)
}

func (h *moduleHost) Flash(r *http.Request, kind, msg string) {
	if s := session.From(r.Context()); s != nil {
		s.AddFlash(kind, msg)
	}
}

func (h *moduleHost) Translate(r *http.Request, msg string) string { return h.p.translator(r)(msg) }

func (h *moduleHost) Audit(r *http.Request, name string, data map[string]any) {
	h.p.audit(r, name, data)
}

func (h *moduleHost) DB() *store.DB { return h.p.DB }

// errModuleNoSecret : secret de l'application illisible (chiffrement indisponible).
var errModuleNoSecret = errors.New("secret de l'application illisible : chiffrement indisponible")

func (h *moduleHost) Encrypt(plain string) (string, error) {
	if h.p.Databases == nil || h.p.Databases.Cipher == nil {
		return "", errModuleNoSecret
	}
	return h.p.Databases.Cipher.Encrypt(plain)
}

func (h *moduleHost) Decrypt(enc string) (string, error) {
	if h.p.Databases == nil || h.p.Databases.Cipher == nil {
		return "", errModuleNoSecret
	}
	return h.p.Databases.Cipher.Decrypt(enc)
}

// Root : « w3panel-root module <nom> <op> … » en root (sudo, programme de la liste fermée) ;
// la demande passe sur stdin, jamais en argument.
func (h *moduleHost) Root(ctx context.Context, op string, args []string, stdin []byte, timeout time.Duration) ([]byte, error) {
	if h.p.System == nil {
		return nil, errors.New("opérations root indisponibles")
	}
	res, err := h.p.System.Run(ctx, system.Cmd{Name: "module " + h.name + " " + op, Program: system.ProgRoot,
		Args: append([]string{"module", h.name, op}, args...), As: system.AsRoot, Stdin: stdin, Timeout: timeout})
	return res.Stdout, err
}

// RootCommand : commande root du module préparée, non lancée (module.PanelHost).
func (h *moduleHost) RootCommand(op string, args ...string) (*exec.Cmd, error) {
	c, ok := h.p.System.(system.Commander)
	if !ok {
		return nil, errors.New("opérations root indisponibles")
	}
	return c.Command(system.Cmd{Name: "module " + h.name + " " + op, Program: system.ProgRoot,
		Args: append([]string{"module", h.name, op}, args...), As: system.AsRoot, Timeout: time.Hour})
}

// moduleSiteTabs : onglets des modules activés pour un site (domaine, type), au format du
// tableau siteTabs de Layout/site.html.twig : [onglet, adresse, libellé traduit, icône, affiché].
// Lu seulement quand le gabarit d'un site le demande.
func (p *Panel) moduleSiteTabs(r *http.Request) func(domain, typ string) [][]any {
	return func(domain, typ string) [][]any {
		out := [][]any{}
		cat, _ := i18n.Default()
		locale := Locale(r.Context())
		for _, m := range p.modules().All() {
			tm, ok := m.(module.SiteTabsModule)
			if !ok {
				continue
			}
			// Module activé et permis pour ce site (G-350).
			on, _, err := module.SiteUsableByDomain(r.Context(), p.DB, m.Name(), domain)
			if err != nil || !on {
				continue
			}
			for _, t := range tm.SiteTabs() {
				if len(t.Types) > 0 && !slices.Contains(t.Types, typ) {
					continue
				}
				label := t.Label
				if cat != nil {
					label = cat.Trans(t.Label, "messages", locale, nil)
				}
				out = append(out, []any{t.Key, "/site/" + url.PathEscape(domain) + "/" + strings.TrimPrefix(t.Page, "/"), label, t.Icon, true})
			}
		}
		return out
	}
}

// adminModules : Paramètres > Modules (administrateurs) : modules compilés, programmes requis,
// état ; activer et désactiver.
func (p *Panel) adminModules(w http.ResponseWriter, r *http.Request) {
	list, err := p.moduleManager().List(r.Context())
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	// Titre et description du module traduits ici (textes du module, non littéraux du gabarit).
	cat, _ := i18n.Default()
	locale := Locale(r.Context())
	tr := func(msg string) string {
		if cat == nil {
			return msg
		}
		return cat.Trans(msg, "messages", locale, nil)
	}
	rows := []any{}
	for _, m := range list {
		reqs := []any{}
		for _, q := range m.Requirements {
			reqs = append(reqs, map[string]any{"program": q.Program, "package": q.Package, "missing": slices.Contains(m.Missing, q)})
		}
		var pkgs []string
		for _, q := range m.Missing {
			if q.Package != "" && !slices.Contains(pkgs, q.Package) {
				pkgs = append(pkgs, q.Package)
			}
		}
		rows = append(rows, map[string]any{"name": m.Name, "title": tr(m.Title), "description": tr(m.Description), "enabled": m.Enabled,
			"available": m.Available(), "requirements": reqs, "install": strings.Join(pkgs, " "), "settings": ""})
		if sm, ok := p.modules().Get(m.Name).(module.SettingsModule); ok && sm.HasSettings() && m.Enabled {
			rows[len(rows)-1].(map[string]any)["settings"] = module.AdminPagePrefix(m.Name)
		}
	}
	access, err := p.moduleSiteAccess(r)
	if err != nil {
		p.renderInternalError(w, r, err)
		return
	}
	for _, row := range rows {
		m := row.(map[string]any)
		name := m["name"].(string)
		m["access"] = access[name]
		// Module qui tient le vhost de reverse proxys (G-480) : cocher un site le convertit, et
		// aucun site ne l'est d'office (pas de réglage « nouveaux sites »).
		_, m["proxy"] = p.modules().Get(name).(module.ProxyModule)
		// Accès d'office des nouveaux sites (G-477) : mêmes modules que l'accordéon « Sites ».
		if access[name] == nil {
			continue
		}
		if m["newSites"], err = module.NewSites(r.Context(), p.DB, name); err != nil {
			p.renderInternalError(w, r, err)
			return
		}
		m["newSitesWarning"] = ""
		if nw, ok := p.modules().Get(name).(module.NewSitesWarner); ok {
			m["newSitesWarning"] = tr(nw.NewSitesWarning())
		}
	}
	// open : accordéon rouvert après un enregistrement (G-418).
	p.render(w, r, "Admin/Modules/index.html.twig", map[string]any{"modules": rows, "csrfId": modulesCSRF, "external": p.ExtModules != nil, "open": r.URL.Query().Get("open")})
}

// siteTabModules : modules activés qui ont un onglet de site (colonnes de la carte « Accès par
// site », G-350).
func (p *Panel) siteTabModules(ctx context.Context) ([]module.SiteTabsModule, error) {
	var out []module.SiteTabsModule
	for _, m := range p.modules().All() {
		tm, ok := m.(module.SiteTabsModule)
		if !ok {
			continue
		}
		on, err := module.Enabled(ctx, p.DB, m.Name())
		if err != nil {
			return nil, err
		}
		if on {
			out = append(out, tm)
		}
	}
	return out, nil
}

// tabTypes : types de sites où un module a un onglet (vide : tous).
func tabTypes(tm module.SiteTabsModule) []string {
	var out []string
	for _, t := range tm.SiteTabs() {
		if len(t.Types) == 0 {
			return nil
		}
		out = append(out, t.Types...)
	}
	return out
}

// moduleSite : site dans l'accordéon « Sites » d'un module.
type moduleSite struct {
	id               int64
	domain, typ, usr string
}

// moduleSites lit tous les sites, par domaine. Une lecture incomplète est une erreur : la liste
// sert à remplacer les accès d'un module, et un site manquant y perdrait le sien (ARC2-075).
func (p *Panel) moduleSites(ctx context.Context) ([]moduleSite, error) {
	rows, err := p.DB.QueryContext(ctx, `SELECT id, domain_name, type, user FROM site ORDER BY domain_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []moduleSite
	for rows.Next() {
		var s moduleSite
		if err := rows.Scan(&s.id, &s.domain, &s.typ, &s.usr); err != nil {
			return nil, err
		}
		all = append(all, s)
	}
	return all, rows.Err()
}

// moduleSiteAccess : accordéon « Sites » de la carte de chaque module activé à onglet de site
// (G-350, refait par G-418 : une liste par module au lieu d'une colonne par module). Par module :
// tous les sites, ceux où il est permis d'abord, puis par domaine ; case grisée pour un type de
// site sans onglet ; sites qui ont déjà des données du module signalés.
func (p *Panel) moduleSiteAccess(r *http.Request) (map[string]any, error) {
	ctx := r.Context()
	mods, err := p.siteTabModules(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	if len(mods) == 0 {
		return out, nil
	}
	all, err := p.moduleSites(ctx)
	if err != nil {
		return nil, err
	}
	for _, tm := range mods {
		allowed, err := module.SitesAllowed(ctx, p.DB, tm.Name())
		if err != nil {
			return nil, err
		}
		withData := map[int64]bool{}
		if dm, ok := tm.(module.SiteDataModule); ok {
			if withData, err = dm.SitesWithData(ctx, p.DB); err != nil {
				return nil, err
			}
		}
		types := tabTypes(tm)
		var on, off []any
		for _, s := range all {
			row := map[string]any{"id": s.id, "domain": s.domain, "type": s.typ, "user": s.usr, "checked": allowed[s.id],
				"applicable": len(types) == 0 || slices.Contains(types, s.typ), "hasData": withData[s.id]}
			if allowed[s.id] {
				on = append(on, row)
			} else {
				off = append(off, row)
			}
		}
		out[tm.Name()] = map[string]any{"count": len(on), "total": len(all), "sites": append(append([]any{}, on...), off...)}
	}
	return out, nil
}

// adminModulesSites : enregistre l'accordéon « Sites » d'un module (name) : ses sites cochés
// deviennent exactement ceux permis (cases grisées ignorées) ; les autres modules ne sont pas
// touchés (G-418). Module inconnu, désactivé ou sans onglet de site : rien.
func (p *Panel) adminModulesSites(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s := session.From(ctx)
	name := r.PostFormValue("name")
	back := modulesPage
	all, err := p.siteTabModules(ctx)
	if err != nil {
		p.actionFailed(r, err)
		http.Redirect(w, r, back, http.StatusFound)
		return
	}
	var mods []module.SiteTabsModule
	for _, tm := range all {
		if tm.Name() == name {
			mods = append(mods, tm)
		}
	}
	if len(mods) == 0 {
		http.Redirect(w, r, back, http.StatusFound)
		return
	}
	back = modulesPage + "?open=" + url.QueryEscape(name) + "#module-" + name
	sites, err := p.moduleSites(ctx)
	if err != nil {
		p.actionFailed(r, err)
		http.Redirect(w, r, back, http.StatusFound)
		return
	}
	types := map[int64]string{}
	domains := map[int64]string{}
	for _, site := range sites {
		types[site.id], domains[site.id] = site.typ, site.domain
	}
	want := map[string]map[int64]bool{}
	for _, tm := range mods {
		set := map[int64]bool{}
		applicable := tabTypes(tm)
		for _, v := range r.PostForm["site["+tm.Name()+"][]"] {
			id, err := strconv.ParseInt(v, 10, 64)
			typ, known := types[id]
			if err != nil || !known || (len(applicable) > 0 && !slices.Contains(applicable, typ)) {
				continue
			}
			set[id] = true
		}
		want[tm.Name()] = set
	}
	// Module qui tient des vhosts (G-480) : chaque case confie ou reprend un vhost, site par site.
	if pm, ok := mods[0].(module.ProxyModule); ok {
		proxies := map[int64]string{}
		for id, typ := range types {
			if typ == site.TypeReverseProxy {
				proxies[id] = domains[id]
			}
		}
		p.proxyModuleSites(w, r, pm, want[pm.Name()], proxies, back)
		return
	}
	added, removed, err := module.ReplaceSiteAccess(ctx, p.DB, want, p.Now())
	if err != nil {
		p.actionFailed(r, err)
		http.Redirect(w, r, back, http.StatusFound)
		return
	}
	names := func(ids []int64) []string {
		out := []string{}
		for _, id := range ids {
			out = append(out, domains[id])
		}
		slices.Sort(out)
		return out
	}
	for _, tm := range mods {
		if len(added[tm.Name()]) > 0 || len(removed[tm.Name()]) > 0 {
			p.audit(r, EventModuleSiteAccess, map[string]any{"module": tm.Name(), "enabled": names(added[tm.Name()]), "disabled": names(removed[tm.Name()])})
		}
	}
	s.AddFlash("success", p.translator(r)("Access to the modules by site has been saved."))
	http.Redirect(w, r, back, http.StatusFound)
}

// adminModulesNewSites : accès d'office des nouveaux sites à un module activé à onglet de site
// (G-477). Les sites existants ne changent pas.
func (p *Panel) adminModulesNewSites(w http.ResponseWriter, r *http.Request, name string) {
	defer func() { http.Redirect(w, r, modulesPage+"#module-"+name, http.StatusFound) }()
	enabled, err := module.Enabled(r.Context(), p.DB, name)
	if err != nil {
		p.actionFailed(r, err)
		return
	}
	if !enabled || !module.PerSite(p.modules().Get(name)) || module.IsProxyModule(name) {
		return
	}
	on := r.PostFormValue("new_sites") == "1"
	if err := module.SetNewSites(r.Context(), p.DB, name, on); err != nil {
		p.actionFailed(r, err)
		return
	}
	p.audit(r, EventModuleNewSites, map[string]any{"module": name, "enabled": on})
	msg := "The module will not be enabled on new sites."
	if on {
		msg = "The module will be enabled on new sites."
	}
	session.From(r.Context()).AddFlash("success", p.translator(r)(msg))
}

// adminModulesAction : name et action (enable, disable, sites, new-sites) ; le module garde ses données quand il
// est désactivé.
func (p *Panel) adminModulesAction(w http.ResponseWriter, r *http.Request) {
	s := session.From(r.Context())
	if !s.ValidCSRF(modulesCSRF, r.PostFormValue("_token")) {
		http.Error(w, "The CSRF token is invalid.", http.StatusForbidden)
		return
	}
	if r.PostFormValue("action") == "sites" {
		p.adminModulesSites(w, r)
		return
	}
	tr := p.translator(r)
	name := r.PostFormValue("name")
	if p.modules().Get(name) == nil {
		http.Redirect(w, r, modulesPage, http.StatusFound)
		return
	}
	mgr := p.moduleManager()
	switch r.PostFormValue("action") {
	case "new-sites":
		p.adminModulesNewSites(w, r, name)
		return
	case "enable":
		applied, err := mgr.Enable(r.Context(), name)
		var miss *module.MissingError
		switch {
		case errors.As(err, &miss):
			s.AddFlash("danger", strings.ReplaceAll(tr("The module cannot be enabled: required programs are missing. Install them with: apt install %packages%"), "%packages%", strings.Join(miss.Packages(), " ")))
		case err != nil:
			p.actionFailed(r, err)
		default:
			p.audit(r, EventModuleEnable, map[string]any{"module": name, "migrations": len(applied)})
			s.AddFlash("success", tr("The module has been enabled."))
		}
	case "disable":
		if err := mgr.Disable(r.Context(), name); errors.Is(err, module.ErrHoldsSites) {
			s.AddFlash("danger", tr("The module cannot be disabled while it generates the vhost of sites: uncheck its sites first."))
		} else if err != nil {
			p.actionFailed(r, err)
		} else {
			p.audit(r, EventModuleDisable, map[string]any{"module": name})
			s.AddFlash("success", tr("The module has been disabled. Its data is kept."))
		}
	}
	http.Redirect(w, r, modulesPage, http.StatusFound)
}

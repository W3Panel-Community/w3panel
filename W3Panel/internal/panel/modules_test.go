package panel

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/module"
)

// testModule : module d'essai du lot M0 (aucun vrai module n'est compilé) : une page de site, un
// onglet, une page d'administration.
type testModule struct {
	reqs    []module.Requirement
	pattern string // motif de la page de site (essai des préfixes)
}

func (m *testModule) Name() string                       { return "demo" }
func (m *testModule) Title() string                      { return "Demo" }
func (m *testModule) Description() string                { return "Module d'essai." }
func (m *testModule) Requirements() []module.Requirement { return m.reqs }
func (m *testModule) Migrations() []module.Migration {
	return []module.Migration{{Version: 1, Name: "demo", SQL: "CREATE TABLE w3panel_demo (site_id INTEGER NOT NULL REFERENCES site (id) ON DELETE CASCADE)"}}
}
func (m *testModule) SiteTabs() []module.Tab {
	return []module.Tab{{Key: "demo", Label: "Demo", Icon: "activity", Page: "demo"}, {Key: "demo-static", Label: "Static only", Icon: "activity", Page: "demo/static", Types: []string{"static"}}}
}
func (m *testModule) RegisterPanel(h module.PanelHost) {
	pattern := m.pattern
	if pattern == "" {
		pattern = "GET /site/{domainName}/demo"
	}
	h.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		s, ok := h.Site(w, r)
		if !ok {
			return
		}
		fmt.Fprintf(w, "demo site=%s compte=%s utilisateur=%s", s.Domain, s.User, h.User(r).Name)
	})
	h.HandleFunc("GET /admin/modules/demo", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "demo admin") })
}

func moduleEnv(t *testing.T, m *testModule, present bool) *env {
	t.Helper()
	reg := &module.Registry{}
	if err := reg.Add(m); err != nil {
		t.Fatal(err)
	}
	return setupWith(t, func(p *Panel) {
		p.Modules = reg
		p.ModuleExecutable = func(string) bool { return present }
	})
}

// Lot M0 (G-332) : module compilé mais désactivé (état par défaut) : pages en 404, aucun onglet ;
// activé depuis Paramètres > Modules : migrations, page, onglet (selon le type du site), audit ;
// désactivé : tout disparaît, données gardées ; accès aux sites contrôlé comme pour le cœur.
func TestModulesEnableDisable(t *testing.T) {
	e := moduleEnv(t, &testModule{reqs: []module.Requirement{{Program: "/usr/bin/demo", Package: "demo-tools"}}}, true)
	siteID := e.seedSite(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")

	if r, _ := e.get(t, "/site/www.example.test/demo"); r.StatusCode != http.StatusNotFound {
		t.Fatalf("module désactivé : page %d", r.StatusCode)
	}
	if r, _ := e.get(t, "/admin/modules/demo"); r.StatusCode != http.StatusNotFound {
		t.Fatalf("module désactivé : page d'administration %d", r.StatusCode)
	}
	if _, body := e.get(t, "/site/www.example.test/settings"); strings.Contains(body, "/site/www.example.test/demo") {
		t.Fatal("onglet d'un module désactivé")
	}
	resp, body := e.get(t, modulesPage)
	if resp.StatusCode != 200 || !strings.Contains(body, `data-module="demo" data-module-state="available"`) || !strings.Contains(body, `href="/admin/modules" aria-current="page"`) ||
		!strings.Contains(body, "/usr/bin/demo") || !strings.Contains(body, "data-module-enable") {
		t.Fatalf("page Modules : %d\n%s", resp.StatusCode, body)
	}
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)[1]

	// Jeton CSRF faux : refusé.
	if r, _ := e.postForm(t, modulesPage, url.Values{"_token": {"faux"}, "name": {"demo"}, "action": {"enable"}}); r.StatusCode != http.StatusForbidden {
		t.Fatalf("CSRF : %d", r.StatusCode)
	}
	if r, _ := e.postForm(t, modulesPage, url.Values{"_token": {tok}, "name": {"demo"}, "action": {"enable"}}); r.StatusCode != http.StatusFound {
		t.Fatalf("activation : %d", r.StatusCode)
	}
	if on, _ := module.Enabled(t.Context(), e.p.DB, "demo"); !on || eventCount(e, EventModuleEnable) != 1 {
		t.Fatal("non activé ou non journalisé")
	}
	if _, err := e.p.DB.Exec(`INSERT INTO w3panel_demo (site_id) VALUES (?)`, siteID); err != nil {
		t.Fatalf("migration du module : %v", err)
	}
	// G-350 : activé mais coché pour aucun site : ni page ni onglet, pour l'administrateur aussi.
	if r, _ := e.get(t, "/site/www.example.test/demo"); r.StatusCode != http.StatusNotFound {
		t.Fatalf("module non coché pour le site : page %d", r.StatusCode)
	}
	if _, body := e.get(t, "/site/www.example.test/settings"); strings.Contains(body, `href="/site/www.example.test/demo"`) {
		t.Fatal("onglet d'un module non coché pour le site")
	}
	// Accordéon « Sites » de la carte du module (G-418) : case du site décochée ; on la coche.
	_, body = e.get(t, modulesPage)
	if !strings.Contains(body, `id="module-demo"`) || !strings.Contains(body, `data-site-access="demo">`) || !strings.Contains(body, "Sites: 0 of 1") ||
		!regexp.MustCompile(`<input type="checkbox" name="site\[demo\]\[\]" value="`+strconv.FormatInt(siteID, 10)+`" data-column="demo" aria-label`).MatchString(body) {
		t.Fatalf("accordéon Sites :\n%s", body)
	}
	if r, _ := e.postForm(t, modulesPage, url.Values{"_token": {tok}, "action": {"sites"}, "name": {"demo"}, "site[demo][]": {strconv.FormatInt(siteID, 10)}}); r.StatusCode != http.StatusFound ||
		r.Header.Get("Location") != "/admin/modules?open=demo#module-demo" {
		t.Fatalf("accès par site : %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if ok, _ := module.SiteAllowed(t.Context(), e.p.DB, "demo", siteID); !ok || eventCount(e, EventModuleSiteAccess) != 1 {
		t.Fatal("site non coché ou non journalisé")
	}
	if r, body := e.get(t, "/site/www.example.test/demo"); r.StatusCode != 200 || body != "demo site=www.example.test compte=example utilisateur=admin" {
		t.Fatalf("page du module : %d %q", r.StatusCode, body)
	}
	if r, body := e.get(t, "/admin/modules/demo"); r.StatusCode != 200 || body != "demo admin" {
		t.Fatalf("page d'administration du module : %d %q", r.StatusCode, body)
	}
	_, body = e.get(t, "/site/www.example.test/settings")
	if !strings.Contains(body, `href="/site/www.example.test/demo"`) || strings.Contains(body, "/site/www.example.test/demo/static") {
		t.Fatalf("onglets du module (site PHP) :\n%s", body)
	}
	// Site inconnu : comme le cœur, retour à la liste.
	if r, _ := e.get(t, "/site/absent.test/demo"); r.StatusCode != http.StatusFound || r.Header.Get("Location") != "/" {
		t.Fatalf("site inconnu : %d %s", r.StatusCode, r.Header.Get("Location"))
	}

	// Case décochée : page et onglet disparaissent, données gardées ; recochée ensuite.
	e.postForm(t, modulesPage, url.Values{"_token": {tok}, "action": {"sites"}, "name": {"demo"}})
	if r, _ := e.get(t, "/site/www.example.test/demo"); r.StatusCode != http.StatusNotFound || eventCount(e, EventModuleSiteAccess) != 2 {
		t.Fatalf("case décochée : page %d", r.StatusCode)
	}
	e.postForm(t, modulesPage, url.Values{"_token": {tok}, "action": {"sites"}, "name": {"demo"}, "site[demo][]": {strconv.FormatInt(siteID, 10), "999", "x"}})
	if r, _ := e.get(t, "/site/www.example.test/demo"); r.StatusCode != 200 {
		t.Fatalf("case recochée : page %d", r.StatusCode)
	}
	if r, _ := e.postForm(t, modulesPage, url.Values{"_token": {tok}, "name": {"demo"}, "action": {"disable"}}); r.StatusCode != http.StatusFound {
		t.Fatalf("désactivation : %d", r.StatusCode)
	}
	if on, _ := module.Enabled(t.Context(), e.p.DB, "demo"); on || eventCount(e, EventModuleDisable) != 1 {
		t.Fatal("non désactivé ou non journalisé")
	}
	if r, _ := e.get(t, "/site/www.example.test/demo"); r.StatusCode != http.StatusNotFound {
		t.Fatalf("après désactivation : page %d", r.StatusCode)
	}
	if _, body := e.get(t, "/site/www.example.test/settings"); strings.Contains(body, "/site/www.example.test/demo") {
		t.Fatal("onglet après désactivation")
	}
	var n int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM w3panel_demo`).Scan(&n)
	if n != 1 {
		t.Fatal("données du module perdues à la désactivation")
	}
	// Module inconnu : rien.
	if r, _ := e.postForm(t, modulesPage, url.Values{"_token": {tok}, "name": {"absent"}, "action": {"enable"}}); r.StatusCode != http.StatusFound {
		t.Fatalf("module inconnu : %d", r.StatusCode)
	}
}

// otherModule : second module d'essai, à onglet pour les sites statiques seulement (G-418).
type otherModule struct{}

func (otherModule) Name() string                       { return "other" }
func (otherModule) Title() string                      { return "Other" }
func (otherModule) Description() string                { return "Second module d'essai." }
func (otherModule) Requirements() []module.Requirement { return nil }
func (otherModule) Migrations() []module.Migration     { return nil }
func (otherModule) SiteTabs() []module.Tab {
	return []module.Tab{{Key: "other", Label: "Other", Icon: "activity", Page: "other", Types: []string{"static"}}}
}
func (otherModule) RegisterPanel(h module.PanelHost) {}

// G-418 : un accordéon « Sites » par module à la place de la carte « Accès par site » (une
// colonne par module) : tous les sites, ceux du module d'abord ; enregistrement limité au module
// nommé, les autres intouchés ; site d'un type sans onglet grisé et ignoré ; accordéon rouvert
// après l'enregistrement ; module inconnu, absent ou désactivé : rien.
func TestModulesSiteAccessPerModule(t *testing.T) {
	reg := &module.Registry{}
	for _, m := range []module.Module{&testModule{}, otherModule{}} {
		if err := reg.Add(m); err != nil {
			t.Fatal(err)
		}
	}
	e := setupWith(t, func(p *Panel) {
		p.Modules = reg
		p.ModuleExecutable = func(string) bool { return true }
	})
	php := e.seedSite(t)
	e.addSite(t, "a.example.test")
	var a int64
	e.p.DB.QueryRow(`SELECT id FROM site WHERE domain_name = 'a.example.test'`).Scan(&a)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, modulesPage)
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)[1]
	// Modules désactivés : pas d'accordéon.
	if strings.Contains(body, "data-site-access=") {
		t.Fatal("accordéon d'un module désactivé")
	}
	for _, name := range []string{"demo", "other"} {
		if _, err := e.p.moduleManager().Enable(t.Context(), name); err != nil {
			t.Fatal(err)
		}
	}
	_, body = e.get(t, modulesPage)
	if strings.Contains(body, `id="site-access"`) || !strings.Contains(body, `data-site-access="demo">`) || !strings.Contains(body, `data-site-access="other">`) ||
		strings.Count(body, "Sites: 0 of 2") != 2 {
		t.Fatalf("accordéons :\n%s", body)
	}
	// Site PHP pour « other » (onglet des sites statiques seulement) : case grisée, sans nom.
	if strings.Contains(body, `name="site[other][]" value="`+strconv.FormatInt(php, 10)+`"`) || !strings.Contains(body, "data-site-access-na") {
		t.Fatalf("site d'un type sans onglet :\n%s", body)
	}
	post := func(v url.Values) *http.Response {
		v.Set("_token", tok)
		v.Set("action", "sites")
		r, _ := e.postForm(t, modulesPage, v)
		return r
	}
	allowed := func(name string, id int64) bool {
		ok, _ := module.SiteAllowed(t.Context(), e.p.DB, name, id)
		return ok
	}
	// demo : le second site coché ; other : rien.
	if r := post(url.Values{"name": {"demo"}, "site[demo][]": {strconv.FormatInt(a, 10)}}); r.Header.Get("Location") != "/admin/modules?open=demo#module-demo" {
		t.Fatalf("enregistrement : %s", r.Header.Get("Location"))
	}
	if !allowed("demo", a) || allowed("demo", php) || allowed("other", a) {
		t.Fatal("accès après enregistrement de demo")
	}
	// Accordéon rouvert, le site coché en premier.
	_, body = e.get(t, modulesPage+"?open=demo")
	if !strings.Contains(body, `data-site-access="demo" open>`) || strings.Contains(body, `data-site-access="other" open>`) || !strings.Contains(body, "Sites: 1 of 2") ||
		strings.Index(body, `value="`+strconv.FormatInt(a, 10)+`" data-column="demo"`) > strings.Index(body, `value="`+strconv.FormatInt(php, 10)+`" data-column="demo"`) {
		t.Fatalf("accordéon rouvert :\n%s", body)
	}
	// other enregistré (vide, et avec des cases de demo glissées) : demo intouché.
	post(url.Values{"name": {"other"}, "site[demo][]": {strconv.FormatInt(php, 10)}})
	if !allowed("demo", a) || allowed("demo", php) {
		t.Fatal("enregistrement de other : demo modifié")
	}
	// Site d'un type sans onglet envoyé quand même : ignoré.
	post(url.Values{"name": {"other"}, "site[other][]": {strconv.FormatInt(php, 10)}})
	if allowed("other", php) {
		t.Fatal("site d'un type sans onglet permis")
	}
	// Module absent ou inconnu : rien, retour à la page.
	for _, name := range []string{"", "absent"} {
		if r := post(url.Values{"name": {name}, "site[demo][]": {}}); r.Header.Get("Location") != modulesPage || !allowed("demo", a) {
			t.Fatalf("module %q : %s", name, r.Header.Get("Location"))
		}
	}
	// Liste des sites illisible : rien n'est remplacé, pas de succès annoncé (ARC2-075).
	e.get(t, modulesPage) // affiche et efface les messages des envois précédents
	rename := func(from, to string) {
		t.Helper()
		if _, err := e.p.DB.Exec(`ALTER TABLE site RENAME COLUMN ` + from + ` TO ` + to); err != nil {
			t.Fatal(err)
		}
	}
	rename("type", "type_absent")
	post(url.Values{"name": {"demo"}, "site[demo][]": {strconv.FormatInt(a, 10)}})
	rename("type_absent", "type")
	if !allowed("demo", a) {
		t.Fatal("liste des sites illisible : accès retiré")
	}
	if _, body = e.get(t, modulesPage); strings.Contains(body, "Access to the modules by site has been saved.") {
		t.Fatal("liste des sites illisible : enregistrement annoncé")
	}
	// Module désactivé : ni accordéon ni enregistrement.
	if err := e.p.moduleManager().Disable(t.Context(), "demo"); err != nil {
		t.Fatal(err)
	}
	post(url.Values{"name": {"demo"}})
	if _, body = e.get(t, modulesPage); strings.Contains(body, `data-site-access="demo"`) || !allowed("demo", a) {
		t.Fatal("module désactivé : accordéon ou accès modifié")
	}
}

// Programme requis absent : activation refusée, message avec le paquet à installer, bouton grisé.
func TestModulesMissingRequirement(t *testing.T) {
	e := moduleEnv(t, &testModule{reqs: []module.Requirement{{Program: "/usr/bin/demo", Package: "demo-tools"}}}, false)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, modulesPage)
	if !strings.Contains(body, `data-module-state="unavailable"`) || !strings.Contains(body, `data-module-missing="/usr/bin/demo"`) ||
		!strings.Contains(body, "apt install demo-tools") || !strings.Contains(body, "data-module-enable disabled") {
		t.Fatalf("module indisponible :\n%s", body)
	}
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)[1]
	e.postForm(t, modulesPage, url.Values{"_token": {tok}, "name": {"demo"}, "action": {"enable"}})
	if on, _ := module.Enabled(t.Context(), e.p.DB, "demo"); on {
		t.Fatal("activé sans ses programmes")
	}
	if _, body := e.get(t, modulesPage); !strings.Contains(body, "apt install demo-tools") || !strings.Contains(body, "required programs are missing") {
		t.Fatalf("message :\n%s", body)
	}
}

// Client : ses sites seulement (page du module comme page du cœur) ; Paramètres > Modules
// réservé aux administrateurs.
func TestModulesAccess(t *testing.T) {
	e := moduleEnv(t, &testModule{}, true)
	e.seedSite(t)
	e.addSite(t, "other.example.test")
	bob := e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "ABCDEFGHIJKLMNOP")
	var id int64
	e.p.DB.QueryRow(`SELECT id FROM site WHERE domain_name = 'www.example.test'`).Scan(&id)
	e.p.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, bob, id)
	if _, err := e.p.moduleManager().Enable(t.Context(), "demo"); err != nil {
		t.Fatal(err)
	}
	// G-350 : module coché pour les deux sites (l'accès du client reste celui du cœur).
	var other int64
	e.p.DB.QueryRow(`SELECT id FROM site WHERE domain_name = 'other.example.test'`).Scan(&other)
	for _, sid := range []int64{id, other} {
		module.SetSiteAllowed(t.Context(), e.p.DB, "demo", sid, true, time.Now())
	}
	e.login(t, "bob", "bob12345!")
	if r, body := e.get(t, "/site/www.example.test/demo"); r.StatusCode != 200 || !strings.Contains(body, "utilisateur=bob") {
		t.Fatalf("site du client : %d %q", r.StatusCode, body)
	}
	if r, _ := e.get(t, "/site/other.example.test/demo"); r.StatusCode != http.StatusFound || r.Header.Get("Location") != "/" {
		t.Fatalf("site d'un autre : %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	for _, path := range []string{modulesPage, "/admin/modules/demo"} {
		if r, _ := e.get(t, path); r.StatusCode != http.StatusFound {
			t.Fatalf("%s pour un client : %d", path, r.StatusCode)
		}
	}
}

// Un module ne peut pas déclarer une page hors de ses préfixes (celle d'un autre onglet du cœur) :
// panique à l'enregistrement.
func TestModulePagePrefixEnforced(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("page hors préfixe acceptée")
		}
	}()
	moduleEnv(t, &testModule{pattern: "GET /site/{domainName}/settings2"}, true)
}

// Aucun module compilé : page Modules vide, sites inchangés.
func TestModulesNone(t *testing.T) {
	e := setupWith(t, func(p *Panel) { p.Modules = &module.Registry{} })
	e.seedSite(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	if r, body := e.get(t, modulesPage); r.StatusCode != 200 || !strings.Contains(body, "data-modules-empty") {
		t.Fatalf("page vide : %d", r.StatusCode)
	}
	if r, _ := e.get(t, "/site/www.example.test/settings"); r.StatusCode != 200 {
		t.Fatalf("réglages du site : %d", r.StatusCode)
	}
}

// G-355 : page Modules dans le menu principal, juste sous Settings (administrateur seulement) ;
// plus d'onglet Modules dans Paramètres ; anciennes adresses redirigées (page et réglages d'un
// module).
func TestModulesMenuEntry(t *testing.T) {
	e := moduleEnv(t, &testModule{}, true)
	e.seedSite(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "QRSTUVWXYZABCDEF")
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/admin/settings")
	iSettings, iModules := strings.Index(body, `href="/admin/settings"`), strings.Index(body, `href="/admin/modules"`)
	if iSettings < 0 || iModules < iSettings || strings.Count(body, `href="/admin/modules"`) != 1 {
		t.Fatalf("entrée Modules absente du menu ou mal placée (%d, %d)", iSettings, iModules)
	}
	if strings.Contains(body, `class="tab" href="/admin/modules"`) || strings.Contains(body, "/admin/settings/modules") {
		t.Fatal("onglet Modules encore dans Paramètres")
	}
	for from, to := range map[string]string{"/admin/settings/modules": "/admin/modules", "/admin/settings/modules/demo": "/admin/modules/demo"} {
		if r, _ := e.get(t, from); r.StatusCode != http.StatusMovedPermanently || r.Header.Get("Location") != to {
			t.Fatalf("%s : %d %s", from, r.StatusCode, r.Header.Get("Location"))
		}
	}
	e.login(t, "bob", "bob12345!")
	if _, body := e.get(t, "/"); strings.Contains(body, `href="/admin/modules"`) {
		t.Fatal("entrée Modules montrée à un client")
	}
}

// warnModule : otherModule avec un avertissement à côté du réglage « nouveaux sites ».
type warnModule struct{ otherModule }

func (warnModule) NewSitesWarning() string { return "Avertissement du module." }

// G-477 : interrupteur « Enable on new sites » d'un module activé à onglet de site, enregistré
// seul ; les sites existants ne changent pas ; module désactivé ou inconnu : rien.
func TestModulesNewSites(t *testing.T) {
	reg := &module.Registry{}
	for _, m := range []module.Module{&testModule{}, warnModule{}} {
		if err := reg.Add(m); err != nil {
			t.Fatal(err)
		}
	}
	e := setupWith(t, func(p *Panel) {
		p.Modules = reg
		p.ModuleExecutable = func(string) bool { return true }
	})
	id := e.seedSite(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, modulesPage)
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)[1]
	post := func(name, token, on string) *http.Response {
		r, _ := e.postForm(t, modulesPage, url.Values{"_token": {token}, "action": {"new-sites"}, "name": {name}, "new_sites": {on}})
		return r
	}
	set := func(name string) bool {
		on, err := module.NewSites(t.Context(), e.p.DB, name)
		if err != nil {
			t.Fatal(err)
		}
		return on
	}
	// Module désactivé : ni interrupteur, ni enregistrement.
	if post("demo", tok, "1"); strings.Contains(body, "data-module-new-sites") || set("demo") {
		t.Fatal("réglage d'un module désactivé")
	}
	for _, name := range []string{"demo", "other"} {
		if _, err := e.p.moduleManager().Enable(t.Context(), name); err != nil {
			t.Fatal(err)
		}
	}
	_, body = e.get(t, modulesPage)
	if !strings.Contains(body, `data-module-new-sites="demo"`) || strings.Contains(body, `aria-describedby="new_sites_help_demo" checked`) || strings.Count(body, "Avertissement du module.") != 1 {
		t.Fatalf("interrupteur décoché :\n%s", body)
	}
	if r := post("demo", "faux", "1"); r.StatusCode != http.StatusForbidden || set("demo") {
		t.Fatalf("CSRF : %d", r.StatusCode)
	}
	if r := post("demo", tok, "1"); r.Header.Get("Location") != "/admin/modules#module-demo" || !set("demo") || set("other") || eventCount(e, EventModuleNewSites) != 1 {
		t.Fatalf("enregistrement : %s", r.Header.Get("Location"))
	}
	if ok, _ := module.SiteAllowed(t.Context(), e.p.DB, "demo", id); ok {
		t.Fatal("site existant modifié")
	}
	if _, body = e.get(t, modulesPage); !strings.Contains(body, `aria-describedby="new_sites_help_demo" checked`) || !strings.Contains(body, "The module will be enabled on new sites.") {
		t.Fatalf("interrupteur coché :\n%s", body)
	}
	if post("demo", tok, ""); set("demo") {
		t.Fatal("réglage non retiré")
	}
	if r := post("absent", tok, "1"); r.Header.Get("Location") != modulesPage {
		t.Fatalf("module inconnu : %s", r.Header.Get("Location"))
	}
}

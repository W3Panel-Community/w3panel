package routes

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/module"
	"w3panel/internal/siteproxy"
	"w3panel/internal/system"
)

// demoAPI : module d'essai du lot M0 (G-332) avec des routes d'API.
type demoAPI struct{ path string }

func (m *demoAPI) Name() string                       { return "demo" }
func (m *demoAPI) Title() string                      { return "Demo" }
func (m *demoAPI) Description() string                { return "Module d'essai." }
func (m *demoAPI) Requirements() []module.Requirement { return nil }
func (m *demoAPI) Migrations() []module.Migration     { return nil }
func (m *demoAPI) Scopes() []string                   { return []string{"demo:read", "demo:write"} }

// SiteTabs : module à onglet de site, donc permis site par site (G-350).
func (m *demoAPI) SiteTabs() []module.Tab {
	return []module.Tab{{Key: "demo", Label: "Demo", Icon: "list", Page: "demo"}}
}

type demoView struct {
	Domain string `json:"domain"`
	User   string `json:"user"`
}

func (m *demoAPI) APIRoutes() []module.APIRoute {
	path := m.path
	if path == "" {
		path = "/sites/{site}/demo"
	}
	return []module.APIRoute{
		{Method: http.MethodGet, Path: path, Summary: "Demo", Scope: "demo:read", Access: module.AccessUser, Response: demoView{},
			Handle: func(c *module.APIRequest) (any, error) {
				s, err := c.Site()
				if err != nil {
					return nil, err
				}
				return demoView{Domain: s.Domain, User: s.User}, nil
			}},
		{Method: http.MethodPost, Path: "/sites/{site}/demo/busy", Summary: "Busy", Scope: "demo:write", Access: module.AccessUser,
			Errors: map[string]int{"DEMO_BUSY": http.StatusConflict},
			Handle: func(c *module.APIRequest) (any, error) {
				if _, err := c.Site(); err != nil {
					return nil, err
				}
				c.Audit("DEMO_TRY", map[string]any{"x": 1})
				return nil, &module.Error{Status: http.StatusConflict, Code: "DEMO_BUSY", Message: "occupé"}
			}},
		{Method: http.MethodPost, Path: "/sites/{site}/demo/job/{n}", Summary: "Job", Scope: "demo:write", Access: module.AccessUser, Status: http.StatusAccepted,
			Errors: map[string]int{"DEMO_BUSY": http.StatusConflict},
			Handle: func(c *module.APIRequest) (any, error) {
				s, err := c.Site()
				if err != nil {
					return nil, err
				}
				enc, err := c.Encrypt("secret " + c.Param("n"))
				if err != nil {
					return nil, err
				}
				return c.Submit("work", s.Domain, func(ctx context.Context) (any, error) {
					if c.Param("n") == "fail" {
						return nil, &module.Error{Status: http.StatusConflict, Code: "DEMO_BUSY", Message: "occupé"}
					}
					out, err := c.Root(ctx, "run", []string{"x"}, []byte(`{"a":1}`), time.Second)
					plain, _ := c.Decrypt(enc)
					return map[string]string{"root": string(out), "plain": plain}, err
				})
			}},
		{Method: http.MethodPost, Path: "/modules/demo/undeclared", Summary: "Undeclared", Scope: "demo:write",
			Handle: func(*module.APIRequest) (any, error) {
				return nil, &module.Error{Status: http.StatusConflict, Code: "DEMO_OTHER", Message: "non déclaré"}
			}},
	}
}

func demoEnv(t *testing.T) *testEnv {
	t.Helper()
	reg := &module.Registry{}
	if err := reg.Add(&demoAPI{}); err != nil {
		t.Fatal(err)
	}
	e := newEnvWith(t, func(d *Deps) { d.Modules = reg })
	for _, s := range [][2]string{{"shop.example.test", "shop"}, {"blog.example.test", "blog"}} {
		if _, err := e.panel.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
			VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', ?, 'public', ?, 0, 'server { }', 0, 0)`, s[0], s[1]); err != nil {
			t.Fatal(err)
		}
	}
	e.panel.Exec(`INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
		VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'alice', 'A', 'B', 'alice@example.test', 'x', ?, 0, 'SECRETalice', 1)`, account.RoleUser)
	e.panel.Exec(`INSERT INTO user_sites (user_id, site_id) SELECT u.id, s.id FROM user u, site s WHERE u.user_name = 'alice' AND s.domain_name = 'shop.example.test'`)
	return e
}

// Lot M0 (G-332) : routes d'un module désactivé en 404 MODULE_DISABLED ; activé : portée,
// rôle et accès aux sites contrôlés comme pour toute route ; erreurs déclarées rendues, non
// déclarées en erreur interne ; documentées dans la spécification.
func TestModuleRoutes(t *testing.T) {
	e := demoEnv(t)
	if code, env := e.call("GET", "/api/v1/sites/shop.example.test/demo", e.admin, ""); code != 404 || errCode(env) != "MODULE_DISABLED" {
		t.Fatalf("module désactivé : %d %s", code, env["error"])
	}
	mgr := &module.Manager{DB: e.panel, Registry: e.deps.Modules}
	if _, err := mgr.Enable(context.Background(), "demo"); err != nil {
		t.Fatal(err)
	}
	// G-350 : activé mais non coché pour le site : 404 MODULE_DISABLED ; coché : la route répond.
	if code, env := e.call("GET", "/api/v1/sites/shop.example.test/demo", e.admin, ""); code != 404 || errCode(env) != "MODULE_DISABLED" {
		t.Fatalf("module non coché pour le site : %d %s", code, errCode(env))
	}
	allowDemo(t, e, "shop.example.test")
	var v demoView
	e.data("GET", "/api/v1/sites/shop.example.test/demo", e.admin, "", 200, &v)
	if v != (demoView{Domain: "shop.example.test", User: "shop"}) {
		t.Fatalf("réponse : %+v", v)
	}
	if code, env := e.call("GET", "/api/v1/sites/absent.test/demo", e.admin, ""); code != 404 || errCode(env) != "SITE_NOT_FOUND" {
		t.Fatalf("site inconnu : %d %s", code, env["error"])
	}
	// Portée d'une autre partie : refusée.
	if code, env := e.call("GET", "/api/v1/sites/shop.example.test/demo", e.token(apikey.ScopeSitesRead), ""); code != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
		t.Fatalf("portée : %d %s", code, env["error"])
	}
	// Clé d'un client : son site seulement ; route réservée aux administrateurs refusée.
	alice := e.userToken("alice")
	e.data("GET", "/api/v1/sites/shop.example.test/demo", alice, "", 200, &v)
	if code, env := e.call("GET", "/api/v1/sites/blog.example.test/demo", alice, ""); code != 404 || errCode(env) != "SITE_NOT_FOUND" {
		t.Fatalf("site d'un autre : %d %s", code, env["error"])
	}
	if code, env := e.call("POST", "/api/v1/modules/demo/undeclared", alice, ""); code != 403 || errCode(env) != "INSUFFICIENT_ROLE" {
		t.Fatalf("rôle : %d %s", code, env["error"])
	}
	if code, env := e.call("POST", "/api/v1/sites/shop.example.test/demo/busy", e.admin, ""); code != 409 || errCode(env) != "DEMO_BUSY" {
		t.Fatalf("erreur déclarée : %d %s", code, env["error"])
	}
	if n := len(e.panelEvents("DEMO_TRY")); n != 1 {
		t.Fatalf("audit du module : %d", n)
	}
	if code, env := e.call("POST", "/api/v1/modules/demo/undeclared", e.admin, ""); code != 500 || errCode(env) != "INTERNAL_ERROR" {
		t.Fatalf("erreur non déclarée : %d %s", code, env["error"])
	}
	spec, _ := json.Marshal(e.srv.OpenAPI())
	if !strings.Contains(string(spec), `"/api/v1/sites/{site}/demo/busy"`) || !strings.Contains(string(spec), "DEMO_BUSY") {
		t.Fatal("routes du module absentes de la spécification")
	}
	if err := mgr.Disable(context.Background(), "demo"); err != nil {
		t.Fatal(err)
	}
	if code, env := e.call("GET", "/api/v1/sites/shop.example.test/demo", e.admin, ""); code != 404 || errCode(env) != "MODULE_DISABLED" {
		t.Fatalf("après désactivation : %d %s", code, env["error"])
	}
}

// Route hors des préfixes du module (celle d'une ressource du cœur) : panique au démarrage.
func TestModuleRoutePrefixEnforced(t *testing.T) {
	reg := &module.Registry{}
	reg.Add(&demoAPI{path: "/sites/{site}"})
	defer func() {
		if recover() == nil {
			t.Fatal("route hors préfixe acceptée")
		}
	}()
	newEnvWith(t, func(d *Deps) { d.Modules = reg })
}

// Lot G5 du module Git (G-337) : un module lance une tâche (202), appelle root
// (« w3panel-root module <nom> <op> », demande sur stdin) et chiffre par app_secret ; son
// erreur métier devient l'erreur de la tâche.
func TestModuleJobRootSecret(t *testing.T) {
	e := demoEnv(t)
	if _, err := (&module.Manager{DB: e.panel, Registry: e.deps.Modules}).Enable(context.Background(), "demo"); err != nil {
		t.Fatal(err)
	}
	allowDemo(t, e, "shop.example.test")
	e.fake.Responses = map[string]system.FakeResponse{"module demo run": {Result: system.Result{Stdout: []byte("ok")}}}
	var j Job
	e.data("POST", "/api/v1/sites/shop.example.test/demo/job/1", e.admin, "", 202, &j)
	done := e.waitJob(j.ID)
	res := string(done.Result)
	if done.Status != jobs.Completed || res != `{"plain":"secret 1","root":"ok"}` || done.Kind != "demo.work" || done.Target != "shop.example.test" {
		t.Fatalf("tâche : %+v %s", done, res)
	}
	var call system.Cmd
	for _, c := range e.fake.Snapshot() {
		if c.Name == "module demo run" {
			call = c
		}
	}
	if call.Program != system.ProgRoot || call.As != system.AsRoot || strings.Join(call.Args, " ") != "module demo run x" || string(call.Stdin) != `{"a":1}` {
		t.Fatalf("appel root : %+v", call)
	}
	e.data("POST", "/api/v1/sites/shop.example.test/demo/job/fail", e.admin, "", 202, &j)
	if done = e.waitJob(j.ID); done.Status != jobs.Failed || done.Error == nil || done.Error.Code != "DEMO_BUSY" {
		t.Fatalf("erreur de la tâche : %+v", done)
	}
}

// allowDemo : module demo permis pour le site (G-350).
func allowDemo(t *testing.T, e *testEnv, domain string) {
	t.Helper()
	var id int64
	if err := e.panel.QueryRow(`SELECT id FROM site WHERE domain_name = ?`, domain).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if err := module.SetSiteAllowed(context.Background(), e.panel, "demo", id, true, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// proxyAPI : module qui tient des vhosts (nom de la liste fermée du contrat), vu par l'API.
type proxyAPI struct {
	demoAPI
	host module.ProxyHost
}

func (m *proxyAPI) Name() string                                { return "advproxy" }
func (m *proxyAPI) Scopes() []string                            { return []string{"advproxy:read"} }
func (m *proxyAPI) SiteTabs() []module.Tab                      { return nil }
func (m *proxyAPI) APIRoutes() []module.APIRoute                { return nil }
func (m *proxyAPI) NewSiteCard() module.NewSiteCard             { return module.NewSiteCard{} }
func (m *proxyAPI) RegisterProxy(h module.ProxyHost)            { m.host = h }
func (m *proxyAPI) TakeSite(context.Context, int64, bool) error { return nil }
func (m *proxyAPI) ReleaseSite(context.Context, int64) error    { return nil }

// G-484 (lot P4 du proxy avancé) : le programme de l'API prête à un module qui tient des vhosts
// les opérations du cœur, au nom du module, comme le panneau le fait pour ses pages ; sans elles
// ses routes ne pourraient écrire aucun vhost. La table des routes lue sans services (page de
// documentation du panneau) ne prête rien : elle ne doit pas remplacer ce que le panneau a prêté.
func TestProxyModuleGetsCoreOperations(t *testing.T) {
	mod := &proxyAPI{}
	reg := &module.Registry{}
	if err := reg.Add(mod); err != nil {
		t.Fatal(err)
	}
	Register(&api.Server{}, &Deps{Modules: reg})
	if mod.host != nil {
		t.Fatal("opérations prêtées sans services")
	}
	e := newEnvWith(t, func(d *Deps) { d.Modules = reg })
	sp, ok := mod.host.(*siteproxy.Service)
	if !ok || sp.Ops == nil || sp.Ops != e.deps.Services.Ops || sp.Module != "advproxy" {
		t.Fatalf("opérations prêtées : %#v", mod.host)
	}
}

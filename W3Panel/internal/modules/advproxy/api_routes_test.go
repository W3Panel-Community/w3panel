package advproxy_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/api/routes"
	"w3panel/internal/config"
	"w3panel/internal/module"
	"w3panel/internal/modules/advproxy"
	"w3panel/internal/proxyconf"
	"w3panel/internal/services"
	"w3panel/internal/siteops"
	"w3panel/internal/siteproxy"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// apiEnv : le programme de l'API monté comme le fait internal/app (routes du cœur et des modules
// du registre donné, services sur des dossiers temporaires, commandes du système simulées). Même
// montage que le banc de internal/api/routes, repris ici : y lier ce module changerait la liste
// des modules que ses autres tests fixent.
type apiEnv struct {
	t     *testing.T
	h     http.Handler
	srv   *api.Server
	panel *store.DB
	keys  *apikey.Store
	admin string
	fake  *system.Fake
	ops   *siteops.Ops
	// tokens : clés déjà créées, par portées.
	tokens map[string]string
}

var apiAllowedIPs = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}

func newAPIEnv(t *testing.T, reg *module.Registry) *apiEnv {
	t.Helper()
	ctx := context.Background()
	open := func(name string) *store.DB {
		db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), name), Create: true, BusyTimeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		return db
	}
	panel, apiDB := open("db.sq3"), open("api.sq3")
	if _, err := store.Migrate(ctx, panel, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := apikey.Migrate(ctx, apiDB); err != nil {
		t.Fatal(err)
	}
	if err := jobs.Migrate(ctx, apiDB); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	res := t.TempDir()
	for p, c := range map[string]string{"nginx/vhost_template/redirect": "server { {{redirect_server_name}} }\n", "etc/logrotate/template": "/home/{{user}}/logs/*.log {}"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(res, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(res, p), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg.App.ResourcesDir = res
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	fake := &system.Fake{}
	sv := services.Build(&cfg, panel, fake, []byte("api-test-secret"), log)
	sv.Ops.VhostDir, sv.Ops.PHPRoot = t.TempDir(), t.TempDir()
	jm := &jobs.Manager{DB: apiDB, Log: log}
	runCtx, cancel := context.WithCancel(ctx)
	if err := jm.Start(runCtx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); jm.Wait() })
	keys := &apikey.Store{DB: apiDB}
	admin, _, err := keys.Create(ctx, "admin", []string{apikey.ScopeAdmin}, apiAllowedIPs)
	if err != nil {
		t.Fatal(err)
	}
	s := &api.Server{Keys: keys, AuditDB: apiDB, Version: "0.1.0", RateLimit: 1000, TLS: true}
	routes.Register(s, &routes.Deps{PanelDB: panel, APIDB: apiDB, Services: sv, Jobs: jm, Cfg: &cfg, Version: "0.1.0", Log: log, Now: time.Now, Modules: reg})
	return &apiEnv{t: t, h: s.Handler(), srv: s, panel: panel, keys: keys, admin: admin, fake: fake, ops: sv.Ops, tokens: map[string]string{}}
}

// token : clé d'administrateur limitée aux portées données.
func (e *apiEnv) token(scopes ...string) string {
	e.t.Helper()
	name := strings.NewReplacer(":", "-").Replace(strings.Join(scopes, "."))
	if tok, ok := e.tokens[name]; ok {
		return tok
	}
	tok, _, err := e.keys.Create(context.Background(), name, scopes, apiAllowedIPs)
	if err != nil {
		e.t.Fatal(err)
	}
	e.tokens[name] = tok
	return tok
}

// userToken : clé d'un utilisateur du panneau, toutes portées ; ses droits sont ceux de son rôle.
func (e *apiEnv) userToken(user string) string {
	e.t.Helper()
	tok, _, err := e.keys.CreateForUser(context.Background(), "cle-"+user, "", user, []string{apikey.ScopeAdmin}, apiAllowedIPs, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

// call rend le code HTTP et l'enveloppe décodée.
func (e *apiEnv) call(method, path, token, body string) (int, map[string]json.RawMessage) {
	e.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, "https://api.test"+path, rd)
	r.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	env := map[string]json.RawMessage{}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		e.t.Fatalf("%s %s : réponse non JSON %q", method, path, w.Body.String())
	}
	return w.Code, env
}

func (e *apiEnv) data(method, path, token, body string, wantStatus int, v any) {
	e.t.Helper()
	status, env := e.call(method, path, token, body)
	if status != wantStatus {
		e.t.Fatalf("%s %s : %d (attendu %d) %s", method, path, status, wantStatus, env["error"])
	}
	if v != nil {
		if err := json.Unmarshal(env["data"], v); err != nil {
			e.t.Fatalf("%s %s : %v (%s)", method, path, err, env["data"])
		}
	}
}

func errCode(env map[string]json.RawMessage) string {
	var b struct{ Code string }
	_ = json.Unmarshal(env["error"], &b)
	return b.Code
}

// panelEvents : données des événements de ce nom dans le journal d'audit du panneau.
func (e *apiEnv) panelEvents(name string) []string {
	e.t.Helper()
	rows, err := e.panel.Query(`SELECT COALESCE(event_data, '') FROM event WHERE event_name = ?`, name)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

// G-484 (lot P4 du proxy avancé, décision D7) : les routes du module derrière le vrai cadre de
// l'API. Le programme de l'API prête au module les opérations du cœur (sans elles, aucune écriture
// de vhost) ; clé, portée, rôle et site confié sont contrôlés avant le module ; un Client lit, un
// gestionnaire de sites écrit (décision D1). Le détail des documents et des refus est éprouvé dans
// le paquet du module.
func TestAdvancedProxyAPI(t *testing.T) {
	ctx := context.Background()
	mod := &advproxy.Module{}
	reg := &module.Registry{}
	if err := reg.Add(mod); err != nil {
		t.Fatal(err)
	}
	e := newAPIEnv(t, reg)
	for _, s := range [][3]string{{"proxy.example.test", "exprox01", "http://192.0.2.10:8080"}, {"plain.example.test", "explai01", "http://192.0.2.20:3000"}} {
		if _, err := e.panel.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache, reverse_proxy_url, names_by_account)
			VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'reverse-proxy', ?, ?, ?, 0, 'server { {{server_name}} }', 0, 0, ?, 1)`, s[0], s[0], s[1], s[2]); err != nil {
			t.Fatal(err)
		}
	}
	for name, role := range map[string]string{"alice": account.RoleUser, "bob": account.RoleSiteManager} {
		if _, err := e.panel.Exec(`INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
			VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, 'A', 'B', ?, 'x', ?, 0, ?, 1)`, name, name+"@example.test", role, "SECRET"+name); err != nil {
			t.Fatal(err)
		}
	}
	e.panel.Exec(`INSERT INTO user_sites (user_id, site_id) SELECT u.id, s.id FROM user u, site s WHERE u.user_name = 'alice'`)
	const doc, purge = "/api/v1/sites/proxy.example.test/advproxy", "/api/v1/sites/proxy.example.test/advproxy/cache/purge"

	// Module désactivé : 404, comme tout module. Activé : rien n'est configuré sur le site, 409.
	if code, env := e.call("GET", doc, e.admin, ""); code != 404 || errCode(env) != "MODULE_DISABLED" {
		t.Fatalf("module désactivé : %d %s", code, errCode(env))
	}
	if _, err := (&module.Manager{DB: e.panel, Registry: reg}).Enable(ctx, advproxy.Name); err != nil {
		t.Fatal(err)
	}
	if code, env := e.call("GET", doc, e.admin, ""); code != 409 || errCode(env) != "ADVPROXY_NOT_HELD" {
		t.Fatalf("site non configuré : %d %s", code, errCode(env))
	}
	var id int64
	if err := e.panel.QueryRow(`SELECT id FROM site WHERE domain_name = 'proxy.example.test'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if err := (&siteproxy.Service{Ops: e.ops}).Generate(ctx, id, "", true); err != nil {
		t.Fatal(err)
	}

	// Lecture : administrateur, gestionnaire, et Client qui a le site.
	alice, bob := e.userToken("alice"), e.userToken("bob")
	var c proxyconf.Config
	for who, tok := range map[string]string{"admin": e.admin, "bob": bob, "alice": alice, "portée de lecture": e.token(advproxy.ScopeRead)} {
		c = proxyconf.Config{}
		e.data("GET", doc, tok, "", 200, &c)
		if c.Version != 1 || len(c.Groups) != 1 || c.Groups[0].Backends[0].Host != "192.0.2.10" || len(c.Rules) != 1 {
			t.Fatalf("GET par %s : %+v", who, c)
		}
	}
	if code, env := e.call("GET", "/api/v1/sites/plain.example.test/advproxy", alice, ""); code != 409 || errCode(env) != "ADVPROXY_NOT_HELD" {
		t.Errorf("reverse proxy simple : %d %s", code, errCode(env))
	}
	if code, env := e.call("GET", doc, e.token(apikey.ScopeSitesRead), ""); code != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
		t.Errorf("portée d'une autre partie : %d %s", code, errCode(env))
	}

	// Écriture : ni un Client, ni une clé en lecture.
	c.Groups[0].Backends = append(c.Groups[0].Backends, proxyconf.Backend{Host: "192.0.2.11", Port: 8080, Weight: 2, Role: proxyconf.RoleActive})
	c.Rules[0].Preset = proxyconf.PresetHTTP
	raw, _ := json.Marshal(c)
	body := string(raw)
	e.fake.Reset()
	for who, tc := range map[string][2]string{"alice": {alice, "INSUFFICIENT_ROLE"}, "portée de lecture": {e.token(advproxy.ScopeRead), "INSUFFICIENT_SCOPE"}} {
		for _, r := range [][3]string{{"PUT", doc, body}, {"POST", purge, "{}"}} {
			if code, env := e.call(r[0], r[1], tc[0], r[2]); code != 403 || errCode(env) != tc[1] {
				t.Errorf("%s %s par %s : %d %s", r[0], r[1], who, code, errCode(env))
			}
		}
	}
	if n := len(e.fake.Names()); n != 0 {
		t.Errorf("écriture refusée : %d commandes lancées", n)
	}

	// Gestionnaire de sites : le document est appliqué (nginx -t, rechargement) et enregistré.
	var saved proxyconf.Config
	e.data("PUT", doc, bob, body, 200, &saved)
	var tpl string
	e.panel.QueryRow(`SELECT vhost_template FROM site WHERE id = ?`, id).Scan(&tpl)
	if len(saved.Groups[0].Backends) != 2 || !strings.Contains(tpl, "server 192.0.2.11:8080 weight=2") {
		t.Errorf("PUT : %+v\n%s", saved, tpl)
	}
	if names := strings.Join(e.fake.Names(), " | "); !strings.Contains(names, "nginx -t") || !strings.Contains(names, "systemctl reload nginx") {
		t.Errorf("PUT : commandes %s", names)
	}
	// Refus du module, et lecture stricte du corps.
	bad := c
	bad.Groups = []proxyconf.Group{c.Groups[0]}
	bad.Groups[0].Method = "fastest"
	raw, _ = json.Marshal(bad)
	if code, env := e.call("PUT", doc, bob, string(raw)); code != 422 || errCode(env) != "ADVPROXY_INVALID" || !strings.Contains(string(env["error"]), "This balancing method is not available.") {
		t.Errorf("document refusé : %d %s", code, env["error"])
	}
	if code, env := e.call("PUT", doc, bob, `{"version":1,"groups":[],"rules":[],"nginx":"include /etc/passwd;"}`); code != 400 || errCode(env) != "INVALID_JSON" {
		t.Errorf("champ inconnu : %d %s", code, errCode(env))
	}

	// Purge : refusée cache coupé ; cache activé par PUT, puis le site et une adresse.
	if code, env := e.call("POST", purge, bob, ""); code != 409 || errCode(env) != "ADVPROXY_CACHE_DISABLED" {
		t.Errorf("purge, cache coupé : %d %s", code, errCode(env))
	}
	saved.Cache = &proxyconf.Cache{Enabled: true, Rules: []proxyconf.CacheRule{{Path: "/", Duration: 300}}, Exclude: []string{}, Cookies: []string{}, Stale: true}
	raw, _ = json.Marshal(saved)
	e.data("PUT", doc, bob, string(raw), 200, nil)
	e.fake.Reset()
	var purged advproxy.APIPurged
	e.data("POST", purge, bob, "", 200, &purged)
	if !purged.All {
		t.Errorf("purge du site : %+v", purged)
	}
	e.data("POST", purge, e.admin, `{"address":"/page?x=1"}`, 200, &purged)
	if purged.All || len(purged.Hosts) == 0 || purged.Path != "/page?x=1" {
		t.Errorf("purge d'une adresse : %+v", purged)
	}
	if code, env := e.call("POST", purge, bob, `{"address":"https://plain.example.test/"}`); code != 422 || errCode(env) != "ADVPROXY_INVALID" {
		t.Errorf("purge d'un autre site : %d %s", code, errCode(env))
	}
	purges := 0
	for _, c := range e.fake.Snapshot() {
		if len(c.Args) >= 2 && c.Args[0] == "cache" && c.Args[1] == "purge" {
			purges++
		}
	}
	if purges != 1+len(purged.Hosts) {
		t.Errorf("%d purges lancées", purges)
	}

	// Journal d'audit au nom de la clé, et spécification.
	if docs, ps := e.panelEvents(advproxy.EventDocument), e.panelEvents(advproxy.EventCachePurge); len(docs) != 2 || len(ps) != 2 || strings.Contains(strings.Join(ps, ""), "x=1") {
		t.Errorf("journal d'audit : %v %v", docs, ps)
	}
	spec, _ := json.Marshal(e.srv.OpenAPI())
	for _, want := range []string{`"/api/v1/sites/{site}/advproxy"`, `"/api/v1/sites/{site}/advproxy/cache/purge"`, "ADVPROXY_VHOST_REFUSED", "ADVPROXY_CACHE_DISABLED", `"round_robin","least_conn","ip_hash"`, "advproxy:write"} {
		if !strings.Contains(string(spec), want) {
			t.Errorf("spécification : %s absent", want)
		}
	}
	// La spécification nomme un schéma du seul nom du type Go, et le premier type de ce nom
	// l'emporte : un type du cœur qui prendrait un de ces noms courants ferait décrire le document
	// du module par un autre objet, sans rien dire.
	var doc3 struct {
		Components struct {
			Schemas map[string]struct {
				Properties map[string]json.RawMessage
			}
		}
	}
	if err := json.Unmarshal(spec, &doc3); err != nil {
		t.Fatal(err)
	}
	for name, field := range map[string]string{"Config": "groups", "Group": "backends", "Backend": "max_conns", "Rule": "preset", "Rewrite": "mode",
		"Header": "action", "Cache": "stale", "CacheRule": "duration", "APIPurge": "address", "APIPurged": "hosts"} {
		if _, ok := doc3.Components.Schemas[name].Properties[field]; !ok {
			t.Errorf("spécification : le schéma %s n'est pas celui du module (champ %s absent)", name, field)
		}
	}
}

package routes

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/proxyconf"
	"w3panel/internal/siteproxy"
	"w3panel/internal/system"
	"w3panel/internal/vhost"
	"w3panel/resources"
)

const (
	proxyDoc   = "/api/v1/sites/proxy.example.test/reverse-proxy"
	proxyPurge = proxyDoc + "/cache/purge"
)

// proxyEnv : reverse proxy simple « proxy.example.test » (compte exprox01), tel que la création
// l'écrit ; alice (Utilisateur) y a accès, marc est gestionnaire de sites.
func proxyEnv(t *testing.T) (*testEnv, int64) {
	t.Helper()
	e := accessEnv(t)
	if _, err := e.panel.Exec(`INSERT INTO vhost_template (created_at, updated_at, name, template, php_version, type) VALUES ('2027-01-01 00:00:00', '2027-01-01 00:00:00', 'ReverseProxy', ?, '', 1)`, resources.ReverseProxyVhost); err != nil {
		t.Fatal(err)
	}
	res, err := e.panel.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache, reverse_proxy_url, names_by_account)
		VALUES ('2027-01-01 00:00:00', '2027-01-01 00:00:00', 'reverse-proxy', 'proxy.example.test', 'proxy.example.test', 'exprox01', 0, '', 0, 0, 'http://192.0.2.10:8080', 1)`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	ctx := context.Background()
	st, err := e.deps.loadSite(ctx, "proxy.example.test")
	if err != nil {
		t.Fatal(err)
	}
	vs, err := e.deps.Services.Ops.VhostSite(ctx, st)
	if err != nil {
		t.Fatal(err)
	}
	e.setVhost(id, vhost.RenderNames(resources.ReverseProxyVhost, vs))
	e.panel.Exec(`INSERT INTO user_sites (user_id, site_id) SELECT id, ? FROM user WHERE user_name = 'alice'`, id)
	return e, id
}

func (e *testEnv) setVhost(id int64, tpl string) {
	e.t.Helper()
	if _, err := e.panel.Exec(`UPDATE site SET vhost_template = ? WHERE id = ?`, tpl, id); err != nil {
		e.t.Fatal(err)
	}
}

// proxyState : ce qu'un changement de configuration touche en base.
func (e *testEnv) proxyState(id int64) (s struct{ template, url, document, by string }) {
	e.t.Helper()
	if err := e.panel.QueryRow(`SELECT s.vhost_template, s.reverse_proxy_url, COALESCE(p.document, ''), COALESCE(p.updated_by, '') FROM site s LEFT JOIN w3panel_site_proxy p ON p.site_id = s.id WHERE s.id = ?`, id).
		Scan(&s.template, &s.url, &s.document, &s.by); err != nil {
		e.t.Fatal(err)
	}
	return s
}

func jsonText(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// Validation du lot R2 (G-490) : lire puis écrire le même document ne change rien à ce que le site
// sert. Un site jamais réglé rend le document que donne son adresse, sans rien écrire ; le premier
// PUT le fait configurer (décision D1). Ensuite, le document lu et renvoyé garde le même texte et le
// même vhost.
func TestReverseProxyReadThenWrite(t *testing.T) {
	e, id := proxyEnv(t)
	before := e.proxyState(id)
	var read proxyconf.Config
	e.data("GET", proxyDoc, e.admin, "", 200, &read)
	if read.Version != 1 || len(read.Groups) != 1 || read.Groups[0].Backends[0].Host != "192.0.2.10" || len(read.Rules) != 1 {
		t.Fatalf("site simple : %+v", read)
	}
	if got := e.proxyState(id); got != before || before.document != "" {
		t.Fatalf("une lecture a changé le site : %+v", got)
	}
	e.data("PUT", proxyDoc, e.admin, jsonText(t, read), 200, nil)
	first := e.proxyState(id)
	if first.document == "" || first.url != before.url || !strings.Contains(first.template, "192.0.2.10:8080") || !strings.HasPrefix(first.by, "api:") {
		t.Fatalf("premier document : %+v", first)
	}

	var again proxyconf.Config
	e.data("GET", proxyDoc, e.admin, "", 200, &again)
	if jsonText(t, again) != jsonText(t, read) || jsonText(t, again) != first.document {
		t.Fatalf("document relu : %s\nenregistré : %s", jsonText(t, again), first.document)
	}
	e.fake.Reset()
	e.data("PUT", proxyDoc, e.admin, jsonText(t, again), 200, nil)
	if got := e.proxyState(id); got != first {
		t.Errorf("PUT du document lu : le site a changé\n%+v\n%+v", first, got)
	}
	if names := strings.Join(e.fake.Names(), " | "); !strings.Contains(names, "nginx -t") || !strings.Contains(names, "systemctl reload nginx") {
		t.Errorf("commandes : %s", names)
	}

	// Document modifié : rendu rangé, comme il est enregistré, et servi.
	again.Groups[0].Backends = append(again.Groups[0].Backends, proxyconf.Backend{Host: "192.0.2.11", Port: 8080, Weight: 3, Role: proxyconf.RoleActive})
	again.Rules = append([]proxyconf.Rule{{Path: "/api", Group: proxyconf.DefaultGroup, Preset: proxyconf.PresetHTTP, Rewrite: proxyconf.Rewrite{Mode: proxyconf.RewriteStrip}}}, again.Rules...)
	var saved proxyconf.Config
	e.data("PUT", proxyDoc, e.admin, jsonText(t, again), 200, &saved)
	got := e.proxyState(id)
	if jsonText(t, saved) != got.document || len(saved.Rules) != 2 || !strings.Contains(got.template, "server 192.0.2.11:8080 weight=3") || !strings.Contains(got.template, "^/api(/|$)") {
		t.Errorf("document modifié : %s\n%s", got.document, got.template)
	}
	if evs := e.panelEvents(siteproxy.EventDocument); len(evs) != 3 || !strings.Contains(evs[2], `"rules":2`) || !strings.Contains(evs[2], `"site":"proxy.example.test"`) {
		t.Errorf("journal d'audit : %v", evs)
	}
}

// Un Client lit la configuration de son site, rien de plus ; écrire et vider le cache demandent un
// gestionnaire de sites et la portée reverse-proxy:write.
func TestReverseProxyRights(t *testing.T) {
	e, id := proxyEnv(t)
	alice, marc := e.userToken("alice"), e.userToken("marc")
	var c proxyconf.Config
	for who, tok := range map[string]string{"admin": e.admin, "marc": marc, "alice": alice, "portée de lecture": e.token(apikey.ScopeReverseProxyRead)} {
		c = proxyconf.Config{}
		e.data("GET", proxyDoc, tok, "", 200, &c)
		if len(c.Groups) != 1 {
			t.Errorf("GET par %s : %+v", who, c)
		}
	}
	for _, sc := range []string{apikey.ScopeSitesRead, apikey.ScopeSitesWrite, apikey.ScopeVhostsWrite} {
		if code, env := e.call("GET", proxyDoc, e.token(sc), ""); code != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
			t.Errorf("GET sous %s : %d %s", sc, code, errCode(env))
		}
	}
	// Site d'un autre : introuvable pour alice.
	e.panel.Exec(`DELETE FROM user_sites WHERE site_id = ?`, id)
	if code, env := e.call("GET", proxyDoc, alice, ""); code != 404 || errCode(env) != "SITE_NOT_FOUND" {
		t.Errorf("site d'un autre : %d %s", code, errCode(env))
	}
	before := e.proxyState(id)
	e.fake.Reset()
	for who, tc := range map[string][2]string{"alice": {alice, "INSUFFICIENT_ROLE"}, "portée de lecture": {e.token(apikey.ScopeReverseProxyRead), "INSUFFICIENT_SCOPE"}} {
		for _, r := range [][3]string{{"PUT", proxyDoc, jsonText(t, c)}, {"POST", proxyPurge, "{}"}} {
			if code, env := e.call(r[0], r[1], tc[0], r[2]); code != 403 || errCode(env) != tc[1] {
				t.Errorf("%s %s par %s : %d %s", r[0], r[1], who, code, errCode(env))
			}
		}
	}
	if n := len(e.fake.Names()); n != 0 || e.proxyState(id) != before {
		t.Errorf("écriture refusée : %d commandes lancées", n)
	}
	e.data("PUT", proxyDoc, marc, jsonText(t, c), 200, nil)
	if by := e.proxyState(id).by; !strings.HasSuffix(by, "@marc") {
		t.Errorf("auteur : %q", by)
	}
}

// Un document refusé ne change rien et porte son code ; un vhost modifié à la main n'est ni lu ni
// remplacé (décision D2) ; un site d'un autre type est refusé.
func TestReverseProxyRefusals(t *testing.T) {
	e, id := proxyEnv(t)
	var base proxyconf.Config
	e.data("GET", proxyDoc, e.admin, "", 200, &base)
	e.data("PUT", proxyDoc, e.admin, jsonText(t, base), 200, nil)
	before := e.proxyState(id)
	mutate := func(f func(c *proxyconf.Config)) string {
		c := base.Clone()
		f(c)
		return jsonText(t, c)
	}
	for name, tc := range map[string]struct {
		body, code, want string
		status           int
	}{
		"poids nul":      {mutate(func(c *proxyconf.Config) { c.Groups[0].Backends[0].Weight = 0 }), "REVERSE_PROXY_INVALID", "The weight of a backend is between 1 and 100.", 422},
		"groupe inconnu": {mutate(func(c *proxyconf.Config) { c.Rules[0].Group = "g9" }), "REVERSE_PROXY_INVALID", "The rule names a group that does not exist.", 422},
		"lien local":     {mutate(func(c *proxyconf.Config) { c.Groups[0].Backends[0].Host = "169.254.169.254" }), "REVERSE_PROXY_INVALID", "", 422},
		"domaine d'un autre": {mutate(func(c *proxyconf.Config) {
			c.Rules = append(c.Rules, proxyconf.Rule{Domain: "shop.example.test", Path: "/", Group: proxyconf.DefaultGroup, Preset: proxyconf.PresetHTTP, Rewrite: proxyconf.Rewrite{Mode: proxyconf.RewriteKeep}})
		}), "REVERSE_PROXY_INVALID", "This domain is not served by the site.", 422},
		"format":        {mutate(func(c *proxyconf.Config) { c.Version = 2 }), "REVERSE_PROXY_INVALID", "This configuration format is not supported.", 422},
		"champ inconnu": {`{"version":1,"groups":[],"rules":[],"nginx":"include /etc/passwd;"}`, "INVALID_JSON", "", 400},
	} {
		e.fake.Reset()
		if code, env := e.call("PUT", proxyDoc, e.admin, tc.body); code != tc.status || errCode(env) != tc.code || !strings.Contains(string(env["error"]), tc.want) {
			t.Errorf("%s : %d %s", name, code, env["error"])
		}
		if n := len(e.fake.Names()); n != 0 || e.proxyState(id) != before {
			t.Errorf("%s : %d commandes, %+v", name, n, e.proxyState(id))
		}
	}

	// nginx refuse : son message est rendu, l'ancien vhost reste.
	other := mutate(func(c *proxyconf.Config) { c.Groups[0].Backends[0].Port = 9090 })
	e.fake.Responses = map[string]system.FakeResponse{"nginx -t": {Err: &system.Error{Name: "nginx -t", Code: 1, Stderr: "nginx: [emerg] unknown directive"}}}
	if code, env := e.call("PUT", proxyDoc, e.admin, other); code != 422 || errCode(env) != "INVALID_VHOST" || !strings.Contains(string(env["error"]), "unknown directive") {
		t.Errorf("refus de nginx : %d %s", code, env["error"])
	}
	e.fake.Responses = nil
	if e.proxyState(id) != before || len(e.panelEvents(siteproxy.EventDocument)) != 1 {
		t.Errorf("refus de nginx : %+v", e.proxyState(id))
	}

	// Vhost manuel : 409, jamais remplacé.
	if err := (&siteproxy.Service{Ops: e.deps.Services.Ops}).Reset(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	e.setVhost(id, "server { {{server_name}} # main }")
	manual := e.proxyState(id)
	for _, r := range [][2]string{{"GET", ""}, {"PUT", jsonText(t, base)}} {
		if code, env := e.call(r[0], proxyDoc, e.admin, r[1]); code != 409 || errCode(env) != "REVERSE_PROXY_MANUAL_VHOST" {
			t.Errorf("%s, vhost manuel : %d %s", r[0], code, env["error"])
		}
	}
	if e.proxyState(id) != manual {
		t.Error("vhost manuel remplacé")
	}

	for _, r := range [][3]string{{"GET", "", ""}, {"PUT", "", jsonText(t, base)}, {"POST", "/cache/purge", ""}} {
		if code, env := e.call(r[0], "/api/v1/sites/shop.example.test/reverse-proxy"+r[1], e.admin, r[2]); code != 422 || errCode(env) != "NOT_A_REVERSE_PROXY" {
			t.Errorf("%s%s, autre type de site : %d %s", r[0], r[1], code, env["error"])
		}
	}
}

// Purge : refusée cache coupé ; le site entier, avec ou sans corps ; un chemin ; l'adresse d'un autre
// site est refusée. Les arguments d'une adresse ne vont pas au journal d'audit.
func TestReverseProxyCachePurge(t *testing.T) {
	e, id := proxyEnv(t)
	if code, env := e.call("POST", proxyPurge, e.admin, ""); code != 409 || errCode(env) != "REVERSE_PROXY_CACHE_DISABLED" {
		t.Fatalf("cache coupé : %d %s", code, errCode(env))
	}
	var c proxyconf.Config
	e.data("GET", proxyDoc, e.admin, "", 200, &c)
	c.Rules[0].Preset = proxyconf.PresetHTTP
	c.Cache = &proxyconf.Cache{Enabled: true, Rules: []proxyconf.CacheRule{{Path: "/", Duration: 300}}, Exclude: []string{}, Cookies: []string{}, Stale: true}
	e.data("PUT", proxyDoc, e.admin, jsonText(t, c), 200, nil)
	before := e.proxyState(id)
	purges := func() (out []string) {
		for _, c := range e.fake.Snapshot() {
			if len(c.Args) >= 2 && c.Args[0] == "cache" && c.Args[1] == "purge" {
				out = append(out, strings.Join(c.Args[2:], " "))
			}
		}
		return out
	}
	e.fake.Reset()
	for _, body := range []string{"", "{}"} {
		var all ReverseProxyPurged
		if e.data("POST", proxyPurge, e.admin, body, 200, &all); !all.All || len(all.Hosts) != 0 {
			t.Errorf("site entier : %+v", all)
		}
	}
	var one ReverseProxyPurged
	e.data("POST", proxyPurge, e.admin, `{"address":"/catalog?page=2&token=s3cret"}`, 200, &one)
	if one.All || strings.Join(one.Hosts, " ") != "proxy.example.test" || one.Path != "/catalog?page=2&token=s3cret" {
		t.Errorf("adresse : %+v", one)
	}
	if got := purges(); len(got) != 3 || got[0] != "exprox01" || got[2] != "exprox01 proxy.example.test /catalog?page=2&token=s3cret" {
		t.Errorf("purges : %q", got)
	}
	if code, env := e.call("POST", proxyPurge, e.admin, `{"address":"https://shop.example.test/"}`); code != 422 || errCode(env) != "REVERSE_PROXY_INVALID" {
		t.Errorf("autre site : %d %s", code, errCode(env))
	}
	if evs := e.panelEvents(siteproxy.EventCachePurge); len(evs) != 3 || strings.Contains(strings.Join(evs, ""), "s3cret") || !strings.Contains(evs[2], `"path":"/catalog"`) {
		t.Errorf("journal d'audit : %v", evs)
	}
	if e.proxyState(id) != before {
		t.Error("la purge a changé la configuration")
	}
}

// La spécification nomme un schéma du seul nom du type Go, et le premier type de ce nom l'emporte :
// un autre type qui prendrait un de ces noms courants ferait décrire le document par un autre objet,
// sans rien dire.
func TestReverseProxySpecification(t *testing.T) {
	e := newEnv(t)
	raw := jsonText(t, e.srv.OpenAPI())
	var spec struct {
		Components struct {
			Schemas map[string]struct{ Properties map[string]json.RawMessage }
		}
	}
	if err := json.Unmarshal([]byte(raw), &spec); err != nil {
		t.Fatal(err)
	}
	for name, field := range map[string]string{"Config": "groups", "Group": "backends", "Backend": "max_conns", "Rule": "preset", "Rewrite": "mode",
		"Header": "action", "Cache": "stale", "CacheRule": "duration", "ReverseProxyPurge": "address", "ReverseProxyPurged": "hosts"} {
		if _, ok := spec.Components.Schemas[name].Properties[field]; !ok {
			t.Errorf("spécification : le schéma %s n'est pas celui d'un reverse proxy (champ %s absent)", name, field)
		}
	}
	if strings.Contains(strings.ToLower(raw), "advproxy") {
		t.Error("ancien nom « advproxy » dans la spécification")
	}
	// Chaque refus de la configuration a un code de la table.
	for refusal, code := range proxyCodes {
		var ae *api.Error
		if !errors.As(proxyAPIError(&proxyconf.Error{Code: refusal, Message: "x"}), &ae) || ae.Code != code || ae.Status < 400 || ae.Status >= http.StatusInternalServerError {
			t.Errorf("refus %s : %+v", refusal, ae)
		}
	}
}

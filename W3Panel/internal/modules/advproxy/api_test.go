package advproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"w3panel/internal/cli"
	"w3panel/internal/module"
	"w3panel/internal/proxyconf"
	"w3panel/internal/siteproxy"
)

// G-484 (lot P4, décision D7) : l'API et les commandes wpanelctl du module, sur le banc du module
// (vraies opérations du cœur, commandes du système simulées). Le passage par le vrai cadre de
// l'API (clé, portée, rôle, site coché) est éprouvé dans internal/api/routes.

// apiCall : appel direct d'une route du module, requête construite comme le fait le cadre de
// l'API (site déjà autorisé, corps JSON strict). Rend la réponse, l'erreur et les événements
// d'audit écrits.
func (b *bench) apiCall(method, path string, id int64, domain, body string) (any, []map[string]any, error) {
	b.t.Helper()
	const base = "/sites/{site}/advproxy"
	for _, rt := range b.mod.APIRoutes() {
		if rt.Method != method || rt.Path != base+path {
			continue
		}
		r := httptest.NewRequest(method, "/api/v1/sites/"+domain+"/advproxy"+path, strings.NewReader(body))
		var events []map[string]any
		c := &module.APIRequest{R: r, Actor: "api:essai@admin", DB: b.db,
			Site: func() (module.SiteRef, error) {
				return module.SiteRef{ID: id, Domain: domain, Type: module.TypeReverseProxy}, nil
			},
			Decode: func(v any) error {
				d := json.NewDecoder(strings.NewReader(body))
				d.DisallowUnknownFields()
				return d.Decode(v)
			},
			Audit: func(name string, data map[string]any) {
				data["event"] = name
				events = append(events, data)
			},
		}
		v, err := rt.Handle(c)
		return v, events, err
	}
	b.t.Fatalf("route %s %s absente", method, path)
	return nil, nil, nil
}

// apiCode : code et statut d'une erreur rendue à l'API (vides pour une autre erreur).
func apiCode(err error) (string, int) {
	var me *module.Error
	if errors.As(err, &me) {
		return me.Code, me.Status
	}
	return "", 0
}

func jsonOf(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// Les routes, les portées, les codes d'erreur et les commandes restent dans ce que le contrat des
// modules permet (une sortie est une panique au démarrage de l'API ou de wpanelctl). Un Client
// lit ; écrire et vider le cache demandent un gestionnaire de sites (décision D1).
func TestAPIAndCommandsDeclarations(t *testing.T) {
	m := &Module{}
	for _, sc := range m.Scopes() {
		if err := module.CheckScope(Name, sc); err != nil {
			t.Error(err)
		}
	}
	want := map[string][2]string{
		"GET /sites/{site}/advproxy":              {ScopeRead, module.AccessUser},
		"PUT /sites/{site}/advproxy":              {ScopeWrite, module.AccessManager},
		"POST /sites/{site}/advproxy/cache/purge": {ScopeWrite, module.AccessManager},
	}
	routes := m.APIRoutes()
	if len(routes) != len(want) {
		t.Fatalf("%d routes", len(routes))
	}
	for _, rt := range routes {
		if err := module.CheckAPIPath(Name, rt.Path); err != nil {
			t.Error(err)
		}
		if w, ok := want[rt.Method+" "+rt.Path]; !ok || rt.Scope != w[0] || rt.Access != w[1] {
			t.Errorf("%s %s : portée %q, rôle %q", rt.Method, rt.Path, rt.Scope, rt.Access)
		}
		for code := range rt.Errors {
			if err := module.CheckErrorCode(Name, code); err != nil {
				t.Error(err)
			}
		}
	}
	// Chaque refus du module ou du cœur rendu à l'API a un code déclaré.
	for refusal, code := range proxyCodes {
		if _, ok := apiErrors[code]; !ok {
			t.Errorf("refus %s : code %s non déclaré", refusal, code)
		}
	}
	names := []string{}
	for _, c := range m.Commands() {
		if err := module.CheckCommandName(Name, c.Name); err != nil {
			t.Error(err)
		}
		// Réservées à root : aucun autre profil.
		if len(c.Profiles) != 0 {
			t.Errorf("%s : profils %v", c.Name, c.Profiles)
		}
		names = append(names, c.Name)
	}
	if got := strings.Join(names, " "); got != "site:advproxy:show site:advproxy:apply site:advproxy:cache:purge" {
		t.Errorf("commandes : %s", got)
	}
}

// Critère du lot P4 : lire et écrire le document par l'API. GET rend le document enregistré ; le
// renvoyer par PUT ne change ni le vhost ni le document ; un document modifié est appliqué par le
// chemin des pages (vhost, nginx -t, rechargement) et rendu tel qu'il est enregistré.
func TestAPIReadsAndWritesTheDocument(t *testing.T) {
	b, id, _ := cacheBench(t)
	before := b.state(id)

	v, _, err := b.apiCall("GET", "", id, cacheSite, "")
	if err != nil {
		t.Fatal(err)
	}
	read := jsonOf(t, v)
	if read != before.document {
		t.Fatalf("GET : %s\nenregistré : %s", read, before.document)
	}

	// Le même document renvoyé : mêmes textes, et le vhost repasse par nginx -t.
	b.run.Reset()
	v, events, err := b.apiCall("PUT", "", id, cacheSite, read)
	if err != nil {
		t.Fatal(err)
	}
	same := b.state(id)
	if jsonOf(t, v) != read || same.document != before.document || same.file != before.file || same.template != before.template {
		t.Errorf("PUT du document lu : le site a changé\n%+v\n%+v", before, same)
	}
	if got := b.commands(); got != vhostCmds {
		t.Errorf("PUT : commandes %q", got)
	}
	if len(events) != 1 || events[0]["event"] != EventDocument || events[0]["site"] != cacheSite || events[0]["groups"] != 1 || events[0]["rules"] != 1 || events[0]["cache"] != false {
		t.Errorf("journal d'audit : %v", events)
	}

	// Document modifié : second backend, règle /api, cache activé. Les règles envoyées dans le
	// désordre sont rendues rangées, comme elles sont enregistrées.
	next := mustLoad(t, b, id).Config.Clone()
	next.Groups[0].Backends = append(next.Groups[0].Backends, proxyconf.Backend{Host: "192.0.2.11", Port: 8080, Weight: 3, Role: proxyconf.RoleActive})
	next.Rules = append([]proxyconf.Rule{{Path: "/api", Group: proxyconf.DefaultGroup, Preset: proxyconf.PresetHTTP, Rewrite: proxyconf.Rewrite{Mode: proxyconf.RewriteStrip}}}, next.Rules...)
	next.Cache = &proxyconf.Cache{Enabled: true, Rules: []proxyconf.CacheRule{{Path: "/static", Duration: 300}}, Exclude: []string{}, Cookies: []string{"PHPSESSID"}, Stale: true}
	b.run.Reset()
	v, events, err = b.apiCall("PUT", "", id, cacheSite, jsonOf(t, next))
	if err != nil {
		t.Fatal(err)
	}
	st := b.state(id)
	got, ok := v.(*proxyconf.Config)
	if !ok || jsonOf(t, got) != st.document || got.Rules[len(got.Rules)-1].Path != "/api" && got.Rules[0].Path != "/api" {
		t.Fatalf("réponse du PUT : %s\nenregistré : %s", jsonOf(t, v), st.document)
	}
	for _, want := range []string{"upstream rproxy_", "server 192.0.2.11:8080 weight=3", "^/api(/|$)", "proxy_cache " + "w3site_exwww01;", "proxy_cache_valid 200 301 308 5m;"} {
		if !strings.Contains(st.file, want) {
			t.Errorf("vhost : %q absent", want)
		}
	}
	// La zone est déclarée avant le vhost qui la cite, comme par le formulaire.
	if got := b.commands(); got != zoneCmds+" | "+vhostCmds {
		t.Errorf("PUT avec le cache : commandes %q", got)
	}
	if found, _ := b.zone(id); !found {
		t.Error("zone de cache absente de la base")
	}
	if len(events) != 1 || events[0]["groups"] != 1 || events[0]["rules"] != 2 || events[0]["cache"] != true {
		t.Errorf("journal d'audit : %v", events)
	}
	var by string
	if err := b.db.QueryRow(`SELECT updated_by FROM w3panel_site_proxy WHERE site_id = ?`, id).Scan(&by); err != nil || by != "api:essai@admin" {
		t.Errorf("auteur du document : %q %v", by, err)
	}
	// Relu par GET : le document enregistré.
	if v, _, err = b.apiCall("GET", "", id, cacheSite, ""); err != nil || jsonOf(t, v) != st.document {
		t.Errorf("GET après PUT : %v", err)
	}
}

// Un document refusé ne change rien, et le refus porte son code : contrôle du module, domaine qui
// n'est pas du site, refus de nginx (avec son message). Une panne n'est pas un refus : elle reste
// une erreur interne, sans détail rendu au client.
func TestAPIRefusalsChangeNothing(t *testing.T) {
	b, id, _ := cacheBench(t)
	before := b.state(id)
	base := mustLoad(t, b, id).Config

	mutate := func(f func(c *proxyconf.Config)) string {
		c := base.Clone()
		f(c)
		return jsonOf(t, c)
	}
	for name, tc := range map[string]struct {
		body, code, inMessage string
	}{
		"poids nul":             {mutate(func(c *proxyconf.Config) { c.Groups[0].Backends[0].Weight = 0 }), codeInvalid, "The weight of a backend is between 1 and 100."},
		"groupe inconnu":        {mutate(func(c *proxyconf.Config) { c.Rules[0].Group = "g9" }), codeInvalid, "The rule names a group that does not exist."},
		"sans règle par défaut": {mutate(func(c *proxyconf.Config) { c.Rules[0].Path = "/app" }), codeInvalid, ""},
		"domaine d'un autre": {mutate(func(c *proxyconf.Config) {
			c.Rules = append(c.Rules, proxyconf.Rule{Domain: "other.example.test", Path: "/", Group: proxyconf.DefaultGroup, Preset: proxyconf.PresetHTTP, Rewrite: proxyconf.Rewrite{Mode: proxyconf.RewriteKeep}})
		}), codeInvalid, "This domain is not served by the site."},
		"lien local": {mutate(func(c *proxyconf.Config) { c.Groups[0].Backends[0].Host = "169.254.169.254" }), codeInvalid, ""},
		"durée de cache": {mutate(func(c *proxyconf.Config) {
			c.Cache = &proxyconf.Cache{Enabled: true, Rules: []proxyconf.CacheRule{{Path: "/", Duration: 42}}}
		}), codeInvalid, "This cache duration is not available."},
		"format": {mutate(func(c *proxyconf.Config) { c.Version = 2 }), codeInvalid, "This configuration format is not supported."},
	} {
		b.run.Reset()
		v, events, err := b.apiCall("PUT", "", id, cacheSite, tc.body)
		code, status := apiCode(err)
		if v != nil || code != tc.code || status != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), tc.inMessage) {
			t.Errorf("%s : %v (%s %d)", name, err, code, status)
		}
		if len(events) != 0 || b.commands() != "" {
			t.Errorf("%s : audit %v, commandes %q", name, events, b.commands())
		}
		b.unchanged(name, id, before)
	}

	// Champ inconnu : refusé par la lecture stricte du cadre, avant le module.
	if _, _, err := b.apiCall("PUT", "", id, cacheSite, `{"version":1,"groups":[],"rules":[],"free_text":"proxy_pass http://127.0.0.1;"}`); err == nil {
		t.Error("champ inconnu accepté")
	}
	b.unchanged("champ inconnu", id, before)

	// nginx refuse : son message est rendu, l'ancien vhost est remis.
	b.run.refuse = nginxRefuses
	_, events, err := b.apiCall("PUT", "", id, cacheSite, mutate(func(c *proxyconf.Config) { c.Groups[0].Backends[0].Port = 9090 }))
	if code, status := apiCode(err); code != codeVhostRefused || status != http.StatusUnprocessableEntity || !strings.Contains(err.Error(), nginxComplaint) || len(events) != 0 {
		t.Errorf("refus de nginx : %v (%s %d), audit %v", err, code, status, events)
	}
	b.run.refuse = nil
	b.unchanged("refus de nginx", id, before)

	// Panne au rechargement : erreur interne (aucun code du module), et tout est remis.
	b.run.refuse = reloadFails()
	_, _, err = b.apiCall("PUT", "", id, cacheSite, mutate(func(c *proxyconf.Config) { c.Groups[0].Backends[0].Port = 9090 }))
	if code, _ := apiCode(err); err == nil || code != "" {
		t.Errorf("panne au rechargement : %v (%s)", err, code)
	}
	b.run.refuse = nil
	b.unchanged("panne au rechargement", id, before)

	// Site sans document (base abîmée) : refus net, pas de document inventé.
	b.exec(`DELETE FROM w3panel_site_proxy WHERE site_id = ?`, id)
	if _, _, err := b.apiCall("GET", "", id, cacheSite, ""); func() string { c, _ := apiCode(err); return c }() != codeNotHeld {
		t.Errorf("site sans document : %v", err)
	}
}

// Purge par l'API : refusée cache coupé ; le site entier ; un chemin pour chaque nom servi ; une
// adresse complète pour son seul nom, qui doit être du site. Le vhost et les zones ne sont pas
// réécrits, et les arguments d'une adresse ne vont pas au journal d'audit.
func TestAPICachePurge(t *testing.T) {
	b, id, admin := cacheBench(t)

	b.run.Reset()
	v, events, err := b.apiCall("POST", "/cache/purge", id, cacheSite, `{}`)
	if code, status := apiCode(err); v != (*APIPurged)(nil) && v != nil || code != codeCacheDisabled || status != http.StatusConflict || len(events) != 0 || len(b.purges()) != 0 {
		t.Fatalf("purge, cache coupé : %v %v (%s %d)", v, err, code, status)
	}

	b.enableCache(admin)
	code, body := b.send(admin, cacheSite, "cache", "/rule", cacheRule("", "/", 3600))
	b.saved("règle", code, body, cacheSite, "cache")
	before := b.state(id)
	key := b.site(id).FileKey()

	b.run.Reset()
	v, events, err = b.apiCall("POST", "/cache/purge", id, cacheSite, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	if p := v.(*APIPurged); !p.All || len(p.Hosts) != 0 || p.Path != "" {
		t.Errorf("purge du site : %+v", p)
	}
	if got := b.purges(); len(got) != 1 || got[0] != key {
		t.Errorf("purge du site : commandes %q", got)
	}
	if len(events) != 1 || events[0]["event"] != EventCachePurge || events[0]["all"] != true {
		t.Errorf("journal d'audit : %v", events)
	}

	b.run.Reset()
	v, events, err = b.apiCall("POST", "/cache/purge", id, cacheSite, `{"address":"/catalog/list?page=2&token=s3cret"}`)
	if err != nil {
		t.Fatal(err)
	}
	p := v.(*APIPurged)
	if p.All || strings.Join(p.Hosts, " ") != "www.example.test app.example.test" || p.Path != "/catalog/list?page=2&token=s3cret" {
		t.Errorf("purge d'un chemin : %+v", p)
	}
	if got := b.purges(); len(got) != 2 || got[0] != key+" www.example.test /catalog/list?page=2&token=s3cret" || got[1] != key+" app.example.test /catalog/list?page=2&token=s3cret" {
		t.Errorf("purge d'un chemin : commandes %q", got)
	}
	if len(events) != 1 || events[0]["path"] != "/catalog/list" || events[0]["hosts"] != 2 || strings.Contains(jsonOf(t, events), "s3cret") {
		t.Errorf("journal d'audit : %v", events)
	}

	b.run.Reset()
	v, _, err = b.apiCall("POST", "/cache/purge", id, cacheSite, `{"address":"https://app.example.test/page"}`)
	if err != nil || strings.Join(v.(*APIPurged).Hosts, " ") != "app.example.test" || len(b.purges()) != 1 {
		t.Errorf("purge d'une adresse : %v %v %q", v, err, b.purges())
	}

	for name, body := range map[string]string{"nom d'un autre site": `{"address":"https://other.example.test/page"}`, "ni chemin ni adresse": `{"address":"page"}`,
		"autre protocole": `{"address":"ftp://www.example.test/page"}`} {
		b.run.Reset()
		_, events, err := b.apiCall("POST", "/cache/purge", id, cacheSite, body)
		if code, status := apiCode(err); code != codeInvalid || status != http.StatusUnprocessableEntity || len(events) != 0 || len(b.purges()) != 0 {
			t.Errorf("%s : %v (%s %d), commandes %q", name, err, code, status, b.purges())
		}
	}
	b.unchanged("purges", id, before)
}

// Critère du lot P4 : lire et écrire le document par wpanelctl. « show » rend un document que
// « apply » relit tel quel ; un document refusé, ou refusé par nginx, ne change rien et se dit ;
// les commandes ne valent que pour un site confié au module.
func TestCommandsReadAndWriteTheDocument(t *testing.T) {
	b, id, admin := cacheBench(t)
	ctx := context.Background()
	simple := b.addProxy("plain.example.test", "explain01", "http://192.0.2.30:3000")
	plain := b.state(simple)
	caller := "root"
	run := func(stdin string, args ...string) (int, string) {
		var out bytes.Buffer
		e := &cli.Env{Out: &out, Err: &out, In: strings.NewReader(stdin), DB: b.db, Caller: caller, Now: time.Now, AppName: "W3Panel CLI",
			Registry: cli.Registry(), Modules: b.reg, Ops: b.ops}
		return cli.Run(ctx, e, args), out.String()
	}
	domain := "--domainName=" + cacheSite
	before := b.state(id)

	// Réservées à root : le compte d'un site et le compte du panneau ne les ont pas.
	for _, who := range []string{"exwww01", "wpanel"} {
		caller = who
		for _, name := range []string{"site:advproxy:show", "site:advproxy:apply", "site:advproxy:cache:purge"} {
			if code, out := run("", name, domain); code == 0 || !strings.Contains(out, "is not defined") {
				t.Errorf("%s lancée par %s : %d %q", name, who, code, out)
			}
		}
	}
	caller = "root"

	code, shown := run("", "site:advproxy:show", domain)
	if code != 0 {
		t.Fatalf("show : %d %q", code, shown)
	}
	c, err := proxyconf.Parse([]byte(shown))
	if err != nil || jsonOf(t, c) != before.document || !strings.Contains(shown, "\n  \"groups\": [") {
		t.Fatalf("show : document illisible ou différent (%v)\n%s", err, shown)
	}

	// Le document montré, appliqué tel quel : rien ne change.
	b.run.Reset()
	if code, out := run(shown, "site:advproxy:apply", domain); code != 0 || !strings.Contains(out, "The configuration of the advanced proxy has been applied.") {
		t.Fatalf("apply : %d %q", code, out)
	}
	if st := b.state(id); st.document != before.document || st.file != before.file {
		t.Error("apply du document montré : le site a changé")
	}
	if got := b.commands(); got != vhostCmds {
		t.Errorf("apply : commandes %q", got)
	}

	// Document modifié à la main.
	c.Groups[0].Backends = append(c.Groups[0].Backends, proxyconf.Backend{Host: "192.0.2.12", Port: 8081, Weight: 1, Role: proxyconf.RoleBackup})
	edited, _ := c.Indented()
	if code, out := run(string(edited), "site:advproxy:apply", domain); code != 0 {
		t.Fatalf("apply du document modifié : %d %q", code, out)
	}
	st := b.state(id)
	if !strings.Contains(st.file, "server 192.0.2.12:8081 max_fails=3 fail_timeout=30s backup;") || st.document == before.document {
		t.Errorf("document modifié non appliqué :\n%s", st.file)
	}
	var by string
	if err := b.db.QueryRow(`SELECT updated_by FROM w3panel_site_proxy WHERE site_id = ?`, id).Scan(&by); err != nil || by != "wpanelctl:root" {
		t.Errorf("auteur du document : %q %v", by, err)
	}
	if ev := b.events(); strings.Count(ev, EventDocument+" ") != 2 || !strings.Contains(ev, `"site":"`+cacheSite+`"`) {
		t.Errorf("journal d'audit : %s", ev)
	}

	// Refus : dits, code 1, rien ne change.
	held := b.state(id)
	bad := c.Clone()
	bad.Groups[0].Method = "fastest"
	badDoc, _ := bad.Encode()
	for name, tc := range map[string]struct{ stdin, want string }{
		"pas du JSON":      {"server { }", "The configuration is not valid JSON of the expected form."},
		"entrée vide":      {"", "The configuration is not valid JSON of the expected form."},
		"champ inconnu":    {`{"version":1,"groups":[],"rules":[],"include":"/etc/passwd"}`, "The configuration is not valid JSON of the expected form."},
		"méthode inconnue": {string(badDoc), "This balancing method is not available."},
		"trop grand":       {`{"version":1,"groups":[],"rules":[],"cache":null}` + strings.Repeat(" ", proxyconf.MaxDocument), "The configuration is too large."},
	} {
		b.run.Reset()
		if code, out := run(tc.stdin, "site:advproxy:apply", domain); code != 1 || !strings.Contains(out, tc.want) || b.commands() != "" {
			t.Errorf("%s : %d %q, commandes %q", name, code, out, b.commands())
		}
		b.unchanged(name, id, held)
	}
	b.run.refuse = nginxRefuses
	other := c.Clone()
	other.Groups[0].Backends[0].Port = 9191
	otherDoc, _ := other.Encode()
	if code, out := run(string(otherDoc), "site:advproxy:apply", domain); code != 1 || !strings.Contains(out, "nginx refused the configuration. Nothing was changed.") || !strings.Contains(out, nginxComplaint) {
		t.Errorf("refus de nginx : %d %q", code, out)
	}
	b.run.refuse = nil
	b.unchanged("refus de nginx", id, held)

	// Purge : refusée cache coupé, puis le site entier et une adresse.
	if code, out := run("", "site:advproxy:cache:purge", domain); code != 1 || !strings.Contains(out, siteproxy.MsgNoCache) {
		t.Errorf("purge, cache coupé : %d %q", code, out)
	}
	b.enableCache(admin)
	key := b.site(id).FileKey()
	b.run.Reset()
	if code, out := run("", "site:advproxy:cache:purge", domain); code != 0 || !strings.Contains(out, MsgCachePurged) {
		t.Errorf("purge du site : %d %q", code, out)
	}
	if code, out := run("", "site:advproxy:cache:purge", domain, "--address=/page?x=1"); code != 0 || !strings.Contains(out, MsgCacheAddressPurged) {
		t.Errorf("purge d'une adresse : %d %q", code, out)
	}
	if got := b.purges(); len(got) != 3 || got[0] != key || got[1] != key+" www.example.test /page?x=1" || got[2] != key+" app.example.test /page?x=1" {
		t.Errorf("purges : %q", got)
	}
	if code, out := run("", "site:advproxy:cache:purge", domain, "--address=https://other.example.test/"); code != 1 || !strings.Contains(out, proxyconf.MsgPurgeHost) {
		t.Errorf("purge d'un autre nom : %d %q", code, out)
	}

	// Site qui n'est pas confié au module, site inconnu, module désactivé : rien n'est lu ni écrit.
	for _, args := range [][]string{{"site:advproxy:show"}, {"site:advproxy:apply"}, {"site:advproxy:cache:purge"}} {
		b.run.Reset()
		if code, out := run(shown, append(args, "--domainName=plain.example.test")...); code != 1 || !strings.Contains(out, `Module "advproxy" is not enabled for the site plain.example.test`) || b.commands() != "" {
			t.Errorf("%s, site non confié : %d %q", args[0], code, out)
		}
		if code, out := run(shown, append(args, "--domainName=absent.example.test")...); code != 1 || !strings.Contains(out, "does not exist") {
			t.Errorf("%s, site inconnu : %d %q", args[0], code, out)
		}
		if code, out := run(shown, args...); code == 0 {
			t.Errorf("%s sans --domainName : %d %q", args[0], code, out)
		}
	}
	b.unchanged("site non confié", simple, plain)
}

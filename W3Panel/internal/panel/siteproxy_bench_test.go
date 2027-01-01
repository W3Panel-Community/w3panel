package panel

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/auth"
	"w3panel/internal/databases"
	"w3panel/internal/module"
	"w3panel/internal/proxyconf"
	"w3panel/internal/secret"
	"w3panel/internal/session"
	"w3panel/internal/site"
	"w3panel/internal/siteops"
	"w3panel/internal/siteproxy"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/vhost"
	panelview "w3panel/internal/view"
	"w3panel/internal/web"
	"w3panel/resources"
)

// Banc des onglets d'un reverse proxy (G-480 à G-485, G-489) : le vrai panneau, avec les vraies
// opérations du cœur (internal/siteproxy, siteops.ApplyVhost). Seules les commandes du système sont
// simulées.

// runner : exécuteur du banc. Les commandes sont enregistrées (system.Fake) ; les écritures et les
// retraits que w3panel-root ferait dans le dossier des vhosts sont vraiment faits, pour que le
// retour arrière du cœur, qui relit le fichier en place, soit éprouvé. refuse : échec d'une
// commande.
type runner struct {
	system.Fake
	dir    string
	refuse func(system.Cmd) error
}

func (r *runner) Run(ctx context.Context, c system.Cmd) (system.Result, error) {
	res, err := r.Fake.Run(ctx, c)
	if err == nil && r.refuse != nil {
		err = r.refuse(c)
	}
	if err != nil {
		return res, err
	}
	if c.Program == system.ProgRoot && len(c.Args) == 3 && c.Args[0] == "file" && filepath.Dir(c.Args[2]) == r.dir {
		switch c.Args[1] {
		case "write":
			err = os.WriteFile(c.Args[2], c.Stdin, 0o644)
		case "remove":
			if err = os.Remove(c.Args[2]); errors.Is(err, fs.ErrNotExist) {
				err = nil
			}
		}
	}
	return res, err
}

const nginxComplaint = `nginx: [emerg] unknown directive "proxy_nope" in /etc/nginx/sites-enabled/exapp01.conf:44`

// nginxRefuses : « nginx -t » refuse la configuration.
func nginxRefuses(c system.Cmd) error {
	if c.Name == system.NginxTest().Name {
		return &system.Error{Name: c.Name, Code: 1, Stderr: nginxComplaint}
	}
	return nil
}

type proxyBench struct {
	t   *testing.T
	srv *httptest.Server
	db  *store.DB
	run *runner
	ops *siteops.Ops
	svc *siteproxy.Service
}

var (
	fixedDNS = func() []string { return []string{"192.0.2.53"} }
)

// proxySetup : panneau sans module ; trois utilisateurs (admin, manager,
// client), le modèle livré d'un reverse proxy dans la table des modèles, comme sur un serveur.
func proxySetup(t *testing.T) *proxyBench {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	v, err := panelview.New("1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	run := &runner{dir: dir}
	// Ressources du paquet lues par la création d'un site : le bloc de redirection livré.
	res := t.TempDir()
	for p, c := range map[string]string{"nginx/vhost_template/redirect": resources.RedirectVhost, "etc/logrotate/template": "/home/{{user}}/logs/*.log {}"} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(res, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(res, p), []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(`INSERT INTO vhost_template (created_at, updated_at, name, template, php_version, type) VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'ReverseProxy', ?, '', 1)`,
		resources.ReverseProxyVhost); err != nil {
		t.Fatal(err)
	}
	cipher, err := secret.New([]byte("app-secret"))
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := &Panel{DB: db, Sessions: session.NewStore(db), Accounts: &account.Service{DB: db, Limiter: auth.NewLimiter(), Now: time.Now},
		View: v, Log: log, TokenDir: t.TempDir(), Now: time.Now, System: run, Modules: &module.Registry{}, VhostDir: dir, Resolvers: fixedDNS, PHPDir: t.TempDir(), ResourcesDir: res,
		SiteKeyBits: 1024, Databases: &databases.Service{DB: db, Cipher: cipher, Now: time.Now}}
	srv := httptest.NewServer(web.New(web.Options{Log: log, Register: p.Register, Wrap: p.Handler}))
	t.Cleanup(srv.Close)
	ops := &siteops.Ops{DB: db, Run: run, VhostDir: dir, Now: time.Now, Cipher: cipher, Resolvers: fixedDNS}
	b := &proxyBench{t: t, srv: srv, db: db, run: run, ops: ops, svc: &siteproxy.Service{Ops: ops}}
	h, _ := auth.HashPassword("admin123!")
	for _, u := range []struct{ name, role string }{{"admin", account.RoleAdmin}, {"manager", account.RoleSiteManager}, {"client", account.RoleUser}} {
		if _, err := db.Exec(`INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
			VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, 'A', 'B', ?, ?, ?, 0, ?, 1)`, u.name, u.name+"@example.test", h, u.role, "SECRET"+u.name); err != nil {
			t.Fatal(err)
		}
	}
	return b
}

func (b *proxyBench) exec(q string, args ...any) {
	b.t.Helper()
	if _, err := b.db.Exec(q, args...); err != nil {
		b.t.Fatal(err)
	}
}

func (b *proxyBench) site(id int64) *site.Site {
	b.t.Helper()
	st, err := site.Repo{DB: b.db}.ByID(context.Background(), id)
	if err != nil || st == nil {
		b.t.Fatalf("site %d : %v", id, err)
	}
	return st
}

func (b *proxyBench) vhostSite(id int64) *vhost.Site {
	b.t.Helper()
	vs, err := b.ops.VhostSite(context.Background(), b.site(id))
	if err != nil {
		b.t.Fatal(err)
	}
	return vs
}

// addProxy : reverse proxy simple, tel que la création l'écrit : bloc de redirection www (domaine
// nu ou « www »), modèle livré, noms rendus ; son vhost est en service.
func (b *proxyBench) addProxy(domain, user, target string) int64 {
	b.t.Helper()
	res, err := b.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache, reverse_proxy_url, names_by_account)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'reverse-proxy', ?, ?, ?, 0, '', 0, 0, ?, 1)`, domain, domain, user, target)
	if err != nil {
		b.t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	vs := b.vhostSite(id)
	tpl := resources.ReverseProxyVhost
	if vs.Subdomain == "" || vs.Subdomain == "www" {
		tpl = resources.RedirectVhost + tpl
	}
	b.setTemplate(id, vhost.RenderNames(tpl, vs))
	return id
}

// setTemplate enregistre un modèle de vhost et le met en service, comme l'éditeur de vhost.
func (b *proxyBench) setTemplate(id int64, tpl string) {
	b.t.Helper()
	b.exec(`UPDATE site SET vhost_template = ? WHERE id = ?`, tpl, id)
	st := b.site(id)
	vs, err := b.ops.VhostSite(context.Background(), st)
	if err == nil {
		err = b.ops.ApplyVhost(context.Background(), st, vs)
	}
	if err != nil {
		b.t.Fatal(err)
	}
}

// grant donne le site au client.
func (b *proxyBench) grant(id int64) {
	b.t.Helper()
	b.exec(`INSERT INTO user_sites (user_id, site_id) SELECT id, ? FROM user WHERE user_name = 'client'`, id)
}

// state : tout ce qu'un changement de vhost touche, pour un site.
type state struct {
	template, url, file string
	configured          bool
	document, previous  string
}

func (b *proxyBench) state(id int64) state {
	b.t.Helper()
	st := b.site(id)
	s := state{template: st.VhostTemplate, url: st.ReverseProxyURL}
	raw, err := os.ReadFile(b.ops.VhostFile(st.FileKey()))
	if err != nil {
		b.t.Fatal(err)
	}
	s.file = string(raw)
	if err := b.db.QueryRow(`SELECT document, previous FROM w3panel_site_proxy WHERE site_id = ?`, id).Scan(&s.document, &s.previous); err != nil && !strings.Contains(err.Error(), "no rows") {
		b.t.Fatal(err)
	}
	s.configured = s.document != ""
	return s
}

// unchanged : le site est exactement dans l'état before.
func (b *proxyBench) unchanged(step string, id int64, before state) {
	b.t.Helper()
	if got := b.state(id); got != before {
		b.t.Errorf("%s : le site a changé\n--- avant\n%+v\n--- après\n%+v", step, before, got)
	}
}

// commands : noms des commandes de root lancées depuis le dernier Reset (écritures, retraits,
// « nginx -t », rechargements). Les lectures que font les pages du panneau sous un autre compte
// (état d'un service, dossiers d'un site) n'en sont pas.
func (b *proxyBench) commands() string {
	var out []string
	for _, c := range b.run.Snapshot() {
		if c.Program == system.ProgRoot && c.Name != "systemctl is-active" {
			out = append(out, c.Name)
		}
	}
	return strings.Join(out, " | ")
}

func (b *proxyBench) login(name string) *http.Client {
	b.t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	_, body := b.get(c, "/login")
	tok := regexp.MustCompile(`name="_csrf_token"\s+value="([^"]+)"`).FindStringSubmatch(body)
	if tok == nil {
		b.t.Fatal("jeton CSRF absent")
	}
	resp, err := c.PostForm(b.srv.URL+"/login", url.Values{"userName": {name}, "password": {"admin123!"}, "_csrf_token": {tok[1]}})
	if err != nil {
		b.t.Fatal(err)
	}
	resp.Body.Close()
	return c
}

func (b *proxyBench) get(c *http.Client, path string) (int, string) {
	b.t.Helper()
	resp, err := c.Get(b.srv.URL + path)
	if err != nil {
		b.t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(raw)
}

// redirect : code et destination d'une page qui renvoie ailleurs.
func (b *proxyBench) redirect(c *http.Client, path string) (int, string) {
	b.t.Helper()
	resp, err := c.Get(b.srv.URL + path)
	if err != nil {
		b.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Location")
}

func (b *proxyBench) post(c *http.Client, path string, form url.Values) (int, string) {
	b.t.Helper()
	resp, err := c.PostForm(b.srv.URL+path, form)
	if err != nil {
		b.t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(raw) + resp.Header.Get("Location")
}

// tokenOf : jeton d'un formulaire de la page (champ name).
func (b *proxyBench) tokenOf(c *http.Client, path, field string) string {
	b.t.Helper()
	code, body := b.get(c, path)
	m := regexp.MustCompile(`name="` + regexp.QuoteMeta(field) + `" value="([^"]+)"`).FindStringSubmatch(body)
	if code != 200 || m == nil {
		b.t.Fatalf("%s : %d, champ %s absent", path, code, field)
	}
	return m[1]
}

func (b *proxyBench) events() string {
	b.t.Helper()
	rows, err := b.db.Query(`SELECT event_name || ' ' || COALESCE(event_data, '') FROM event ORDER BY id`)
	if err != nil {
		b.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			b.t.Fatal(err)
		}
		out = append(out, s)
	}
	return strings.Join(out, "\n")
}

// codeOf : code d'un refus (vide pour une autre erreur).
func codeOf(err error) string {
	var pe *proxyconf.Error
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

// mustLoad : reverse proxy configuré, lu par le cœur.
func mustLoad(t *testing.T, b *proxyBench, id int64) *proxyconf.Proxy {
	t.Helper()
	p, err := b.svc.Read(context.Background(), id)
	if err != nil || p.Mode != proxyconf.ModeConfigured {
		t.Fatalf("document du site %d : %+v %v", id, p, err)
	}
	return p
}

// taken : reverse proxy déjà configuré, d'après son adresse.
func (b *proxyBench) taken(domain, user, target string) int64 {
	b.t.Helper()
	id := b.addProxy(domain, user, target)
	if err := b.svc.Generate(context.Background(), id, "", false); err != nil {
		b.t.Fatal(err)
	}
	return id
}

// alias : domaine associé du site, servi directement ou redirigé vers le principal.
func (b *proxyBench) alias(id int64, name string, redirect bool) {
	b.t.Helper()
	b.exec(`INSERT INTO w3panel_site_domain (site_id, name, redirect, created_at) VALUES (?, ?, ?, '2027-01-01 00:00:00')`, id, name, redirect)
}

// send envoie un formulaire d'un onglet, avec le jeton de la page ; rend le code et la page (ou
// la destination du renvoi).
func (b *proxyBench) send(c *http.Client, domain, tab, action string, form url.Values) (int, string) {
	b.t.Helper()
	page := "/site/" + domain + "/reverse-proxy/" + tab
	// Un onglet dont les formulaires sont fermés n'a pas de jeton (G-494) ; celui des trois onglets est
	// le même.
	form.Set("_token", b.tokenOf(c, "/site/"+domain+"/reverse-proxy/cache", "_token"))
	return b.post(c, page+action, form)
}

// saved : le formulaire a été accepté (renvoi vers l'onglet).
func (b *proxyBench) saved(step string, code int, body, domain, tab string) {
	b.t.Helper()
	if want := "/site/" + domain + "/reverse-proxy/" + tab; code != http.StatusFound || body != want {
		b.t.Fatalf("%s : %d %s", step, code, body)
	}
}

func group(name, scheme, host string, port int) url.Values {
	return url.Values{"id": {""}, "name": {name}, "scheme": {scheme}, "method": {proxyconf.MethodRoundRobin}, "host": {host}, "port": {strconv.Itoa(port)}}
}

// backend : formulaire d'un backend du groupe ; key vide : ajout.
func backend(group, key, host string, port int) url.Values {
	return url.Values{"group": {group}, "key": {key}, "host": {host}, "port": {strconv.Itoa(port)}, "weight": {"1"}, "role": {proxyconf.RoleActive}, "max_conns": {""}}
}

func rule(domain, path, group, preset string) url.Values {
	return url.Values{"key": {""}, "domain": {domain}, "path": {path}, "group": {group}, "preset": {preset}, "rewrite": {proxyconf.RewriteKeep}}
}

func with(form url.Values, pairs ...string) url.Values {
	for i := 0; i+1 < len(pairs); i += 2 {
		form.Set(pairs[i], pairs[i+1])
	}
	return form
}

// vhostServes : directives d'un vhost rendu, sans commentaire, ligne vide ni retrait ; format du journal
// d'accès et port par défaut d'une cible ramenés à une seule écriture. Deux vhosts de même texte
// servent la même chose.
func vhostServes(text string) string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.Replace(line, "access.log "+vhost.ProxyLogFormat+";", "access.log w3panel;", 1)
		out = append(out, regexp.MustCompile(`^(proxy_pass (?:http://[^/;]*?):80|proxy_pass (?:https://[^/;]*?):443)([/$;])`).ReplaceAllStringFunc(line, func(m string) string {
			return strings.Replace(strings.Replace(m, ":443", "", 1), ":80", "", 1)
		}))
	}
	return strings.Join(out, "\n")
}

package advproxy

import (
	"bytes"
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
	"w3panel/internal/cli"
	"w3panel/internal/databases"
	"w3panel/internal/module"
	"w3panel/internal/panel"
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

// Banc du module (lot P0, G-480 ; les formulaires du lot P1 sont dans routing_test.go) : le module
// dans le vrai panneau, avec les vraies opérations du cœur
// (internal/siteproxy, siteops.ApplyVhost). Seules les commandes du système sont simulées.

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

// reloadFails : nginx accepte la configuration mais ne se recharge pas, la première fois.
func reloadFails() func(system.Cmd) error {
	done := false
	return func(c system.Cmd) error {
		if reload, _ := system.ServiceReload("nginx"); c.Name == reload.Name && !done {
			done = true
			return &system.Error{Name: c.Name, Code: 1, Stderr: "Job for nginx.service failed."}
		}
		return nil
	}
}

type bench struct {
	t   *testing.T
	srv *httptest.Server
	db  *store.DB
	mod *Module
	reg *module.Registry
	run *runner
	ops *siteops.Ops
}

var (
	adminRef  = module.UserRef{ID: 1, Name: "admin", Role: "ROLE_ADMIN"}
	clientRef = module.UserRef{ID: 3, Name: "client", Role: "ROLE_USER"}
	fixedDNS  = func() []string { return []string{"192.0.2.53"} }
)

// setup : panneau avec le seul module Advanced Proxy, activé ; trois utilisateurs (admin, manager,
// client), le modèle livré d'un reverse proxy dans la table des modèles, comme sur un serveur.
func setup(t *testing.T) *bench {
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
	mod := &Module{}
	reg := &module.Registry{}
	if err := reg.Add(mod); err != nil {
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
	p := &panel.Panel{DB: db, Sessions: session.NewStore(db), Accounts: &account.Service{DB: db, Limiter: auth.NewLimiter(), Now: time.Now},
		View: v, Log: log, TokenDir: t.TempDir(), Now: time.Now, System: run, Modules: reg, VhostDir: dir, PHPDir: t.TempDir(), ResourcesDir: res,
		SiteKeyBits: 1024, Databases: &databases.Service{DB: db, Cipher: cipher, Now: time.Now}}
	srv := httptest.NewServer(web.New(web.Options{Log: log, Register: p.Register, Wrap: p.Handler}))
	t.Cleanup(srv.Close)
	b := &bench{t: t, srv: srv, db: db, mod: mod, reg: reg, run: run,
		ops: &siteops.Ops{DB: db, Run: run, VhostDir: dir, Now: time.Now, Cipher: cipher, Resolvers: fixedDNS}}
	h, _ := auth.HashPassword("admin123!")
	for _, u := range []struct{ name, role string }{{"admin", account.RoleAdmin}, {"manager", account.RoleSiteManager}, {"client", account.RoleUser}} {
		if _, err := db.Exec(`INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
			VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, 'A', 'B', ?, ?, ?, 0, ?, 1)`, u.name, u.name+"@example.test", h, u.role, "SECRET"+u.name); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := b.manager().Enable(ctx, Name); err != nil {
		t.Fatal(err)
	}
	return b
}

func (b *bench) manager() *module.Manager { return &module.Manager{DB: b.db, Registry: b.reg} }

// fixedHost : le module reçoit des opérations du cœur aux serveurs DNS fixés (celles du panneau
// lisent /etc/resolv.conf de la machine), pour les backends désignés par un nom.
func (b *bench) fixedHost(dns func() []string) {
	ops := *b.ops
	ops.Resolvers = dns
	b.mod.RegisterProxy(&siteproxy.Service{Ops: &ops, Module: Name})
}

func (b *bench) exec(q string, args ...any) {
	b.t.Helper()
	if _, err := b.db.Exec(q, args...); err != nil {
		b.t.Fatal(err)
	}
}

func (b *bench) site(id int64) *site.Site {
	b.t.Helper()
	st, err := site.Repo{DB: b.db}.ByID(context.Background(), id)
	if err != nil || st == nil {
		b.t.Fatalf("site %d : %v", id, err)
	}
	return st
}

func (b *bench) vhostSite(id int64) *vhost.Site {
	b.t.Helper()
	vs, err := b.ops.VhostSite(context.Background(), b.site(id))
	if err != nil {
		b.t.Fatal(err)
	}
	return vs
}

// addProxy : reverse proxy simple, tel que la création l'écrit : bloc de redirection www (domaine
// nu ou « www »), modèle livré, noms rendus ; son vhost est en service.
func (b *bench) addProxy(domain, user, target string) int64 {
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
func (b *bench) setTemplate(id int64, tpl string) {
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
func (b *bench) grant(id int64) {
	b.t.Helper()
	b.exec(`INSERT INTO user_sites (user_id, site_id) SELECT id, ? FROM user WHERE user_name = 'client'`, id)
}

// state : tout ce qu'un changement de vhost touche, pour un site.
type state struct {
	template, url, file string
	held                bool
	document, previous  string
}

func (b *bench) state(id int64) state {
	b.t.Helper()
	st := b.site(id)
	s := state{template: st.VhostTemplate, url: st.ReverseProxyURL}
	raw, err := os.ReadFile(b.ops.VhostFile(st.FileKey()))
	if err != nil {
		b.t.Fatal(err)
	}
	s.file = string(raw)
	if s.held, err = module.SiteAllowed(context.Background(), b.db, Name, id); err != nil {
		b.t.Fatal(err)
	}
	if err := b.db.QueryRow(`SELECT document, previous FROM w3panel_site_proxy WHERE site_id = ?`, id).Scan(&s.document, &s.previous); err != nil && !strings.Contains(err.Error(), "no rows") {
		b.t.Fatal(err)
	}
	return s
}

// unchanged : le site est exactement dans l'état before.
func (b *bench) unchanged(step string, id int64, before state) {
	b.t.Helper()
	if got := b.state(id); got != before {
		b.t.Errorf("%s : le site a changé\n--- avant\n%+v\n--- après\n%+v", step, before, got)
	}
}

// commands : noms des commandes de root lancées depuis le dernier Reset (écritures, retraits,
// « nginx -t », rechargements). Les lectures que font les pages du panneau sous un autre compte
// (état d'un service, dossiers d'un site) n'en sont pas.
func (b *bench) commands() string {
	var out []string
	for _, c := range b.run.Snapshot() {
		if c.Program == system.ProgRoot && c.Name != "systemctl is-active" {
			out = append(out, c.Name)
		}
	}
	return strings.Join(out, " | ")
}

func (b *bench) login(name string) *http.Client {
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

func (b *bench) get(c *http.Client, path string) (int, string) {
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
func (b *bench) redirect(c *http.Client, path string) (int, string) {
	b.t.Helper()
	resp, err := c.Get(b.srv.URL + path)
	if err != nil {
		b.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Location")
}

func (b *bench) post(c *http.Client, path string, form url.Values) (int, string) {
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
func (b *bench) tokenOf(c *http.Client, path, field string) string {
	b.t.Helper()
	code, body := b.get(c, path)
	m := regexp.MustCompile(`name="` + regexp.QuoteMeta(field) + `" value="([^"]+)"`).FindStringSubmatch(body)
	if code != 200 || m == nil {
		b.t.Fatalf("%s : %d, champ %s absent", path, code, field)
	}
	return m[1]
}

// modulesAction : une action de la page Modules ; rend la page affichée ensuite, avec ses messages.
func (b *bench) modulesAction(c *http.Client, action string, sites ...int64) string {
	b.t.Helper()
	form := url.Values{"_token": {b.tokenOf(c, "/admin/modules", "_token")}, "name": {Name}, "action": {action}}
	for _, id := range sites {
		form.Add("site["+Name+"][]", strconv.FormatInt(id, 10))
	}
	if code, _ := b.post(c, "/admin/modules", form); code != http.StatusFound {
		b.t.Fatalf("page Modules, %s : %d", action, code)
	}
	_, body := b.get(c, "/admin/modules")
	return body
}

// check coche exactement ces sites pour le module, depuis la page Modules.
func (b *bench) check(c *http.Client, sites ...int64) string {
	b.t.Helper()
	return b.modulesAction(c, "sites", sites...)
}

func (b *bench) events() string {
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

// codeOf : code d'un refus du module ou du cœur (vide pour une autre erreur).
func codeOf(err error) string {
	var pe *proxyconf.Error
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

// other : autre document valide, vers un autre backend.
func other(t *testing.T) *proxyconf.Config {
	t.Helper()
	c, err := proxyconf.FromSimpleURL("http://192.0.2.99:9000")
	if err != nil {
		t.Fatal(err)
	}
	c.Rules[0].Preset = proxyconf.PresetHTTP
	return c
}

// Critères du lot P0 : un reverse proxy converti rend un vhost équivalent à l'ancien, et un site
// non coché n'est jamais touché. Depuis la page Modules, comme un administrateur.
func TestTakeFromModulesPage(t *testing.T) {
	b := setup(t)
	www := b.addProxy("www.example.test", "exwww01", "http://192.0.2.10:8080/app/")
	app := b.addProxy("app.example.test", "exapp01", "https://192.0.2.20")
	b.exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'static.example.test', 'static.example.test', 'exstat01', 0, 'server { }', 0, 0)`)
	var static int64
	if err := b.db.QueryRow(`SELECT id FROM site WHERE type = 'static'`).Scan(&static); err != nil {
		t.Fatal(err)
	}
	before, untouched := b.state(www), b.state(app)
	if strings.Contains(before.file, "{{") || !strings.Contains(before.file, "proxy_pass http://192.0.2.10:8080/app/;") || !strings.Contains(before.file, "return 301 https://www.example.test$request_uri;") {
		t.Fatalf("vhost de départ inattendu\n%s", before.file)
	}
	admin := b.login("admin")

	// La page : les reverse proxys seulement, et pas d'accès d'office des nouveaux sites.
	_, page := b.get(admin, "/admin/modules")
	for _, want := range []string{`aria-label="Advanced Proxy : www.example.test"`, `aria-label="Advanced Proxy : app.example.test"`, "data-site-access-proxy"} {
		if !strings.Contains(page, want) {
			t.Errorf("page Modules : %q absent", want)
		}
	}
	// Un site d'un autre type est montré, case grisée ; aucun accès d'office des nouveaux sites.
	if !strings.Contains(page, `<input type="checkbox" disabled aria-label="Advanced Proxy : static.example.test">`) || strings.Contains(page, `value="`+strconv.FormatInt(static, 10)+`" data-column="`+Name+`"`) ||
		strings.Contains(page, `data-module-new-sites="`+Name+`"`) {
		t.Error("page Modules : site d'un autre type, ou accès d'office des nouveaux sites, proposé au module")
	}

	b.run.Reset()
	page = b.check(admin, www, static) // le site statique envoyé quand même est ignoré
	if !strings.Contains(page, "Access to the modules by site has been saved.") || strings.Contains(page, "alert-danger") {
		t.Error("message de la page Modules")
	}
	after := b.state(www)
	if !after.held || after.document == "" || after.previous != "" {
		t.Fatalf("site non confié au module : %+v", after)
	}
	// Une seule écriture, contrôlée et rechargée, pour ce site.
	if got := b.commands(); got != "écriture de exwww01.conf | nginx -t | systemctl reload nginx" {
		t.Errorf("commandes : %s", got)
	}
	if strings.Contains(after.file, "{{") || after.file != vhost.Render(after.template, b.vhostSite(www))+"\n" {
		t.Errorf("vhost en service différent du modèle enregistré\n%s", after.file)
	}
	if served(before.file) != served(after.file) {
		t.Errorf("le vhost converti ne sert pas la même chose\n--- avant\n%s\n--- après\n%s", served(before.file), served(after.file))
	}
	if !strings.Contains(after.file, "access.log "+vhost.ProxyLogFormat+";") {
		t.Error("journal d'accès sans le format des proxys avancés")
	}
	// Modèle : bloc de redirection www gardé, puis la ligne du module, puis son rendu.
	redirect := vhost.RenderNames(resources.RedirectVhost, b.vhostSite(www))
	tpl, err := proxyconf.Render(mustLoad(t, b, www).Config, www)
	if err != nil {
		t.Fatal(err)
	}
	if after.template != redirect+proxyconf.Marker+tpl {
		t.Errorf("modèle enregistré inattendu\n%s", after.template)
	}
	if after.url != before.url {
		t.Errorf("adresse du reverse proxy simple : %q", after.url)
	}
	c := mustLoad(t, b, www).Config
	if len(c.Groups) != 1 || c.Groups[0].Backends[0].Address() != "192.0.2.10:8080" || c.Groups[0].Scheme != proxyconf.SchemeHTTP ||
		c.DefaultRule().Preset != proxyconf.PresetWebSocket || c.DefaultRule().Rewrite != (proxyconf.Rewrite{Mode: proxyconf.RewriteReplace, To: "/app/"}) {
		t.Errorf("document tiré de l'adresse : %s", after.document)
	}
	// Le site non coché et le site d'un autre type : rien.
	b.unchanged("site non coché", app, untouched)
	if ok, _ := module.SiteAllowed(context.Background(), b.db, Name, static); ok {
		t.Error("site statique confié au module")
	}
	if ev := b.events(); !strings.Contains(ev, `MODULE_SITE_ACCESS {"disabled":[],"enabled":["www.example.test"],"module":"advproxy"}`) {
		t.Errorf("journal d'audit : %s", ev)
	}

	// Même envoi une seconde fois : rien à faire, aucune commande.
	b.run.Reset()
	b.check(admin, www)
	if got := b.commands(); got != "" {
		t.Errorf("site déjà tenu : %s", got)
	}
	b.unchanged("site déjà tenu", www, after)

	// Un changement sur un site non coché est refusé avant toute commande.
	if err := b.mod.Save(context.Background(), adminRef, app, other(t)); codeOf(err) != proxyconf.CodeNotHeld {
		t.Errorf("Save sur un site non coché : %v", err)
	}
	if got := b.commands(); got != "" {
		t.Errorf("site non coché : %s", got)
	}
	b.unchanged("Save sur un site non coché", app, untouched)
}

// mustLoad : reverse proxy configuré, lu par le cœur.
func mustLoad(t *testing.T, b *bench, id int64) *proxyconf.Proxy {
	t.Helper()
	p, err := (&siteproxy.Service{Ops: b.ops, Module: Name}).Read(context.Background(), id)
	if err != nil || p.Mode != proxyconf.ModeConfigured {
		t.Fatalf("document du site %d : %+v %v", id, p, err)
	}
	return p
}

// Critère du lot P0 : le retour arrière remet l'état d'avant quand « nginx -t » refuse. Pareil
// quand nginx ne se recharge pas et quand la base refuse l'enregistrement : fichier, modèle,
// adresse, case du site et document restent ceux d'avant.
func TestRefusalRestoresEverything(t *testing.T) {
	b := setup(t)
	ctx := context.Background()
	id := b.addProxy("app.example.test", "exapp01", "http://192.0.2.20:3000")
	simple := b.state(id)
	admin := b.login("admin")

	// Conversion refusée par nginx, depuis la page Modules.
	b.run.refuse = nginxRefuses
	b.run.Reset()
	page := b.check(admin, id)
	for _, want := range []string{"app.example.test: nginx refused the configuration. Nothing was changed.", "unknown directive"} {
		if !strings.Contains(page, want) {
			t.Errorf("page Modules : %q absent", want)
		}
	}
	if strings.Contains(page, "Access to the modules by site has been saved.") {
		t.Error("succès annoncé alors que rien n'a changé")
	}
	// Le vhost d'avant est réécrit, sans rechargement : nginx tourne encore avec lui.
	if got := b.commands(); got != "écriture de exapp01.conf | nginx -t | écriture de exapp01.conf" {
		t.Errorf("commandes : %s", got)
	}
	b.unchanged("conversion refusée par nginx", id, simple)
	if ev := b.events(); !strings.Contains(ev, "MODULE_SITE_ACCESS_FAILED") || strings.Contains(ev, "MODULE_SITE_ACCESS {") {
		t.Errorf("journal d'audit : %s", ev)
	}

	// nginx ne se recharge pas : ancien vhost remis et rechargé.
	b.run.refuse = reloadFails()
	b.run.Reset()
	if err := b.mod.TakeSite(ctx, id, false); err == nil {
		t.Fatal("rechargement en échec accepté")
	}
	if got := b.commands(); got != "écriture de exapp01.conf | nginx -t | systemctl reload nginx | écriture de exapp01.conf | systemctl reload nginx" {
		t.Errorf("commandes : %s", got)
	}
	b.unchanged("rechargement en échec", id, simple)

	// Site tenu : un nouveau document refusé par nginx ne laisse rien.
	b.run.refuse = nil
	if err := b.mod.TakeSite(ctx, id, false); err != nil {
		t.Fatal(err)
	}
	held := b.state(id)
	if !held.held || held.file == simple.file {
		t.Fatalf("site non tenu : %+v", held)
	}
	b.run.refuse = nginxRefuses
	err := b.mod.Save(ctx, adminRef, id, other(t))
	var pe *proxyconf.Error
	if !errors.As(err, &pe) || pe.Code != proxyconf.CodeVhostFailed || pe.Message != siteproxy.MsgVhostFailed || pe.Detail != nginxComplaint {
		t.Fatalf("Save refusé par nginx : %#v", err)
	}
	b.unchanged("document refusé par nginx", id, held)

	// La base refuse l'enregistrement après que nginx a accepté : le vhost d'avant est remis.
	b.run.refuse = nil
	b.exec(`CREATE TRIGGER refuse BEFORE UPDATE ON w3panel_site_proxy BEGIN SELECT RAISE(ABORT, 'base'); END`)
	b.run.Reset()
	if err := b.mod.Save(ctx, adminRef, id, other(t)); err == nil {
		t.Fatal("enregistrement impossible accepté")
	}
	if got := b.commands(); got != "écriture de exapp01.conf | nginx -t | systemctl reload nginx | écriture de exapp01.conf | nginx -t | systemctl reload nginx" {
		t.Errorf("commandes : %s", got)
	}
	b.exec(`DROP TRIGGER refuse`)
	b.unchanged("enregistrement impossible", id, held)

	// Et quand tout va bien, le document et le vhost changent ensemble.
	if err := b.mod.Save(ctx, adminRef, id, other(t)); err != nil {
		t.Fatal(err)
	}
	saved := b.state(id)
	if saved.previous != held.document || saved.document == held.document || saved.url != "http://192.0.2.99:9000" ||
		!strings.Contains(saved.file, "proxy_pass http://192.0.2.99:9000;") || !strings.Contains(saved.file, "proxy_read_timeout 60s;") {
		t.Errorf("document enregistré : %+v", saved)
	}
	if st := mustLoad(t, b, id); st.UpdatedBy != "admin" {
		t.Errorf("auteur du document : %q", st.UpdatedBy)
	}
}

// Critère du lot P0 : un Client ne peut rien modifier (décision D1). Il lit les trois onglets ;
// ni le module, ni l'éditeur de vhost, ni l'adresse des Paramètres ne lui laissent changer le site.
// Administrateur et gestionnaire de sites ne voient pas la mention de lecture seule.
func TestClientOnlyReads(t *testing.T) {
	b := setup(t)
	ctx := context.Background()
	id := b.addProxy("app.example.test", "exapp01", "http://192.0.2.20:3000")
	free := b.addProxy("free.example.test", "exfree01", "http://192.0.2.21:3000")
	b.grant(id)
	b.grant(free)
	if err := b.mod.TakeSite(ctx, id, false); err != nil {
		t.Fatal(err)
	}
	held := b.state(id)
	client := b.login("client")
	b.run.Reset()

	const base = "/site/app.example.test/"
	for _, who := range []string{"client", "manager", "admin"} {
		c := client
		if who != "client" {
			c = b.login(who)
		}
		for _, tab := range []string{"routing", "balancing", "cache"} {
			code, body := b.get(c, base+Name+"/"+tab)
			if code != 200 || !strings.Contains(body, `data-advproxy="`+tab+`"`) {
				t.Fatalf("%s, onglet %s : %d", who, tab, code)
			}
			if got := strings.Contains(body, "data-advproxy-read-only"); got != (who == "client") {
				t.Errorf("%s, onglet %s : mention de lecture seule %v", who, tab, got)
			}
			// Formulaires (lots P1 à P3) : dans les trois onglets, jamais pour un Client.
			if got, want := regexp.MustCompile(`<form[^>]*action="[^"]*/`+Name).MatchString(body), who != "client"; got != want {
				t.Errorf("%s, onglet %s : formulaire présent = %v", who, tab, got)
			}
		}
		// Le premier onglet est celui de /site/<domaine>/advproxy, et les trois sont dans le menu du site.
		if code, loc := b.post(c, base+Name+"/routing", url.Values{"x": {"1"}}); code < 400 {
			t.Errorf("%s : écriture acceptée par un onglet (%d %s)", who, code, loc)
		}
		_, body := b.get(c, base+Name+"/routing")
		for _, tab := range []string{"routing", "balancing", "cache"} {
			if !strings.Contains(body, `href="`+base+Name+"/"+tab+`"`) {
				t.Errorf("%s : onglet %s absent du menu du site", who, tab)
			}
		}
	}
	if code, loc := b.redirect(client, base+Name); code != http.StatusFound || loc != base+Name+"/routing" {
		t.Errorf("/site/<domaine>/advproxy : %d %s", code, loc)
	}
	// Ce qui est en service : la règle par défaut, son préréglage, le backend du groupe, le cache coupé.
	if _, body := b.get(client, base+Name+"/routing"); !strings.Contains(body, `data-advproxy-rule="|/"`) || !strings.Contains(body, "WebSocket") || !strings.Contains(body, "3600") {
		t.Error("l'onglet Routing ne montre pas la règle en service")
	}
	if _, body := b.get(client, base+Name+"/balancing"); !strings.Contains(body, "data-advproxy-group") || !strings.Contains(body, "192.0.2.20:3000") {
		t.Error("l'onglet Load Balancing ne montre pas le backend en service")
	}
	if _, body := b.get(client, base+Name+"/cache"); !strings.Contains(body, `data-advproxy-cache="off"`) {
		t.Error("l'onglet Cache n'annonce pas le cache coupé")
	}

	// Le module refuse un Client, quoi qu'il envoie.
	if err := b.mod.Save(ctx, clientRef, id, other(t)); codeOf(err) != proxyconf.CodeReadOnly {
		t.Errorf("Save par un Client : %v", err)
	}
	if err := b.mod.Save(ctx, module.UserRef{Name: "x", Role: ""}, id, other(t)); codeOf(err) != proxyconf.CodeReadOnly {
		t.Errorf("Save sans rôle : %v", err)
	}

	// Éditeur de vhost : lecture seule, et l'enregistrement est refusé.
	code, body := b.get(client, base+"vhost")
	if code != 200 || !strings.Contains(body, "data-vhost-managed") || strings.Contains(body, `name="vhost-template"`) {
		t.Errorf("onglet Vhost du Client : %d", code)
	}
	if code, _ := b.post(client, base+"vhost", url.Values{"token": {"x"}, "vhost-template": {"server { }"}}); code == http.StatusOK {
		t.Errorf("enregistrement du vhost par un Client : %d", code)
	}

	// Paramètres : plus de champ d'adresse ; la carte renvoie au module. L'adresse envoyée quand
	// même, avec le jeton pris sur un reverse proxy simple, ne change rien.
	code, body = b.get(client, base+"settings")
	if code != 200 || !strings.Contains(body, "data-reverse-proxy-module") || !strings.Contains(body, `href="`+base+Name+`/routing"`) || strings.Contains(body, "site_reverse_proxy_settings") {
		t.Errorf("Paramètres du Client : %d", code)
	}
	tok := b.tokenOf(client, "/site/free.example.test/settings", "site_reverse_proxy_settings[_token]")
	b.post(client, base+"settings", url.Values{"site_reverse_proxy_settings[reverseProxyUrl]": {"http://192.0.2.77:1234"}, "site_reverse_proxy_settings[_token]": {tok}})

	b.unchanged("Client", id, held)
	if got := b.commands(); got != "" {
		t.Errorf("commandes lancées pour un Client : %s", got)
	}
}

// Un vhost tenu ne se modifie plus à la main, pour personne : éditeur en lecture seule,
// enregistrement refusé, adresse des Paramètres retirée. Le reverse proxy simple d'à côté garde
// son éditeur et son champ.
func TestHeldVhostIsReadOnlyForAdmins(t *testing.T) {
	b := setup(t)
	id := b.addProxy("app.example.test", "exapp01", "http://192.0.2.20:3000")
	b.addProxy("free.example.test", "exfree01", "http://192.0.2.21:3000")
	if err := b.mod.TakeSite(context.Background(), id, false); err != nil {
		t.Fatal(err)
	}
	held := b.state(id)
	admin := b.login("admin")
	b.run.Reset()

	code, body := b.get(admin, "/site/free.example.test/vhost")
	if code != 200 || !strings.Contains(body, `name="vhost-template"`) || strings.Contains(body, "data-vhost-managed") {
		t.Fatalf("éditeur d'un reverse proxy simple : %d", code)
	}
	if _, settings := b.get(admin, "/site/free.example.test/settings"); !strings.Contains(settings, "site_reverse_proxy_settings") || strings.Contains(settings, "data-reverse-proxy-module") {
		t.Error("Paramètres d'un reverse proxy simple")
	}
	// Le menu d'un reverse proxy simple n'a pas les onglets du module, et ses pages ne répondent pas.
	if strings.Contains(body, "/site/free.example.test/"+Name) {
		t.Error("onglets du module sur un site non coché")
	}
	if code, _ := b.get(admin, "/site/free.example.test/"+Name+"/routing"); code != http.StatusNotFound {
		t.Errorf("onglet du module sur un site non coché : %d", code)
	}
	tok := b.tokenOf(admin, "/site/free.example.test/vhost", "token")

	code, body = b.get(admin, "/site/app.example.test/vhost")
	if code != 200 || !strings.Contains(body, "data-vhost-managed") || strings.Contains(body, `name="vhost-template"`) || strings.Contains(body, "save-vhost-template") ||
		!strings.Contains(body, "Generated by W3Panel from the reverse proxy settings.") {
		t.Errorf("éditeur d'un vhost tenu : %d", code)
	}
	if code, loc := b.post(admin, "/site/app.example.test/vhost", url.Values{"token": {tok}, "vhost-template": {"server { listen 80; }"}}); code != http.StatusFound || !strings.HasSuffix(loc, "/site/app.example.test/vhost") {
		t.Errorf("enregistrement d'un vhost tenu : %d %s", code, loc)
	}
	if _, body = b.get(admin, "/site/app.example.test/vhost"); !strings.Contains(body, siteops.MsgVhostManaged) {
		t.Error("refus de l'enregistrement non dit")
	}
	if _, body = b.get(admin, "/site/app.example.test/settings"); !strings.Contains(body, "data-reverse-proxy-module") || strings.Contains(body, "site_reverse_proxy_settings") {
		t.Error("Paramètres d'un vhost tenu")
	}
	b.unchanged("administrateur", id, held)
	if got := b.commands(); got != "" {
		t.Errorf("commandes : %s", got)
	}
}

// Un vhost qui n'est plus celui d'un reverse proxy simple (modifié à la main) n'est pas converti :
// il serait remplacé. Le refus est dit, rien ne change, aucune commande n'est lancée. Un site qui
// vient d'être créé par la carte est pris sans cette exigence.
func TestCustomVhostIsNotConverted(t *testing.T) {
	b := setup(t)
	ctx := context.Background()
	id := b.addProxy("www.example.test", "exwww01", "http://192.0.2.10:8080")
	b.setTemplate(id, strings.Replace(b.site(id).VhostTemplate, "client_max_body_size", "# taille des envois\n  client_max_body_size", 1))
	// Un commentaire ou un retrait de plus ne change pas ce que le vhost sert : converti.
	if err := b.mod.TakeSite(ctx, id, false); err != nil {
		t.Fatalf("vhost commenté refusé : %v", err)
	}
	if err := b.mod.ReleaseSite(ctx, id); err != nil {
		t.Fatal(err)
	}

	b.setTemplate(id, strings.Replace(b.site(id).VhostTemplate, "client_max_body_size 512M;", "client_max_body_size 2G;", 1))
	custom := b.state(id)
	if !strings.Contains(custom.file, "client_max_body_size 2G;") {
		t.Fatal("vhost modifié non posé")
	}
	admin := b.login("admin")
	b.run.Reset()
	page := b.check(admin, id)
	if !strings.Contains(page, "www.example.test: "+siteproxy.MsgManualVhost[:60]) {
		t.Error("refus du vhost modifié à la main non dit")
	}
	if got := b.commands(); got != "" {
		t.Errorf("commandes : %s", got)
	}
	b.unchanged("vhost modifié à la main", id, custom)
	if err := b.mod.TakeSite(ctx, id, false); codeOf(err) != proxyconf.CodeManualVhost {
		t.Errorf("code du refus : %v", err)
	}
	// Site tout juste créé : pris tel quel.
	if err := b.mod.TakeSite(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	if got := b.state(id); !got.held || strings.Contains(got.file, "client_max_body_size 2G;") {
		t.Errorf("site créé par la carte : %+v", got.held)
	}
	// Déjà tenu : rien à faire, aucune commande.
	b.run.Reset()
	if err := b.mod.TakeSite(ctx, id, false); err != nil || b.commands() != "" {
		t.Errorf("site déjà tenu : %v, commandes %s", err, b.commands())
	}
}

// Ce qui ne devient pas un proxy avancé : un site d'un autre type, une adresse avec des arguments,
// un backend désigné par un nom sur un serveur sans serveur DNS.
func TestWhatIsNotTaken(t *testing.T) {
	b := setup(t)
	ctx := context.Background()
	b.exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'static.example.test', 'static.example.test', 'exstat01', 0, 'server { }', 0, 0)`)
	var static int64
	if err := b.db.QueryRow(`SELECT id FROM site WHERE type = 'static'`).Scan(&static); err != nil {
		t.Fatal(err)
	}
	b.run.Reset()
	if err := b.mod.TakeSite(ctx, static, true); codeOf(err) != proxyconf.CodeNotProxy {
		t.Errorf("site statique : %v", err)
	}
	query := b.addProxy("query.example.test", "exquer01", "http://192.0.2.10:8080/app?x=1")
	before := b.state(query)
	b.run.Reset()
	err := b.mod.TakeSite(ctx, query, false)
	var pe *proxyconf.Error
	if !errors.As(err, &pe) || pe.Code != proxyconf.CodeInvalid || pe.Message != siteproxy.MsgNotConvertible {
		t.Errorf("adresse avec des arguments : %v", err)
	}
	b.unchanged("adresse avec des arguments", query, before)

	// Backend par son nom : converti quand le serveur a un serveur DNS, à l'identique.
	named := b.addProxy("named.example.test", "exname01", "https://backend.example.com:8443/base/")
	before = b.state(named)
	if !strings.Contains(before.file, "resolver 192.0.2.53 valid=30s;") {
		t.Fatalf("vhost de départ sans resolver\n%s", before.file)
	}
	b.fixedHost(func() []string { return nil })
	b.run.Reset()
	if err := b.mod.TakeSite(ctx, named, true); !errors.As(err, &pe) || pe.Code != proxyconf.CodeInvalid || pe.Message != siteproxy.MsgNoResolver {
		t.Errorf("backend par son nom sans serveur DNS : %v", err)
	}
	if got := b.commands(); got != "" {
		t.Errorf("commandes : %s", got)
	}
	b.unchanged("sans serveur DNS", named, before)
	b.fixedHost(fixedDNS)
	if err := b.mod.TakeSite(ctx, named, false); err != nil {
		t.Fatal(err)
	}
	after := b.state(named)
	if served(before.file) != served(after.file) || !strings.Contains(after.file, "resolver 192.0.2.53 valid=30s;") ||
		!strings.Contains(after.file, "proxy_pass https://backend.example.com:8443/base$request_uri;") {
		t.Errorf("backend par son nom : le vhost converti ne sert pas la même chose\n%s", after.file)
	}
}

// Décocher rend le site au cœur : il redevient le reverse proxy simple d'avant, au caractère près
// tant que rien n'a été réglé, et vers le premier backend du groupe par défaut ensuite. Le document
// est effacé (G-488) ; reprendre le site repart de son adresse.
func TestReleaseGivesTheSiteBack(t *testing.T) {
	b := setup(t)
	ctx := context.Background()
	www := b.addProxy("www.example.test", "exwww01", "http://192.0.2.10:8080/app/")
	app := b.addProxy("app.example.test", "exapp01", "https://192.0.2.20")
	simpleWWW, simpleApp := b.state(www), b.state(app)
	admin := b.login("admin")
	b.check(admin, www, app)
	heldWWW, heldApp := b.state(www), b.state(app)
	if !heldWWW.held || !heldApp.held {
		t.Fatal("sites non confiés au module")
	}

	// Décoché sans réglage : le modèle, le fichier et l'adresse d'avant ; le document est effacé.
	b.run.Reset()
	page := b.check(admin, app)
	if !strings.Contains(page, "Access to the modules by site has been saved.") {
		t.Error("message de la page Modules")
	}
	if got := b.commands(); got != "écriture de exwww01.conf | nginx -t | systemctl reload nginx" {
		t.Errorf("commandes : %s", got)
	}
	back := b.state(www)
	if back != simpleWWW {
		t.Errorf("site rendu différent du reverse proxy simple d'avant\n--- avant\n%+v\n--- après\n%+v", simpleWWW, back)
	}
	b.unchanged("site resté coché", app, heldApp)
	if ev := b.events(); !strings.Contains(ev, `"disabled":["www.example.test"]`) {
		t.Errorf("journal d'audit : %s", ev)
	}
	// Ses onglets ne répondent plus, son éditeur et son adresse sont revenus.
	if code, _ := b.get(admin, "/site/www.example.test/"+Name+"/routing"); code != http.StatusNotFound {
		t.Errorf("onglet d'un site rendu : %d", code)
	}
	if _, body := b.get(admin, "/site/www.example.test/vhost"); !strings.Contains(body, `name="vhost-template"`) {
		t.Error("éditeur de vhost d'un site rendu")
	}
	// Repris : document refait d'après l'adresse.
	if err := b.mod.TakeSite(ctx, www, false); err != nil {
		t.Fatal(err)
	}
	if again := b.state(www); again != heldWWW {
		t.Errorf("site repris : %+v", again)
	}

	// Réglé puis rendu : reverse proxy simple vers le premier backend du groupe par défaut.
	if err := b.mod.Save(ctx, adminRef, app, other(t)); err != nil {
		t.Fatal(err)
	}
	if err := b.mod.ReleaseSite(ctx, app); err != nil {
		t.Fatal(err)
	}
	back = b.state(app)
	if back.held || back.url != "http://192.0.2.99:9000" || !strings.Contains(back.file, "proxy_pass http://192.0.2.99:9000;") || !strings.Contains(back.file, "proxy_read_timeout 3600s;") ||
		back.template != simpleApp.template || strings.Contains(back.file, vhost.ProxyLogFormat) {
		t.Errorf("site réglé puis rendu : %+v", back)
	}
	// Rendu deux fois : refusé, sans commande.
	b.run.Reset()
	if err := b.mod.ReleaseSite(ctx, app); codeOf(err) != proxyconf.CodeNotHeld {
		t.Errorf("site rendu deux fois : %v", err)
	}
	if got := b.commands(); got != "" {
		t.Errorf("commandes : %s", got)
	}
}

// Le modèle remis à un site rendu est celui de la table des modèles, comme pour un site créé
// aujourd'hui : un modèle ReverseProxy personnalisé par l'administrateur est respecté.
func TestReleaseUsesTheTableTemplate(t *testing.T) {
	b := setup(t)
	ctx := context.Background()
	id := b.addProxy("app.example.test", "exapp01", "http://192.0.2.20:3000")
	if err := b.mod.TakeSite(ctx, id, false); err != nil {
		t.Fatal(err)
	}
	b.exec(`UPDATE vhost_template SET template = ? WHERE name = 'ReverseProxy'`, strings.Replace(resources.ReverseProxyVhost, "client_max_body_size 512M;", "client_max_body_size 64M;", 1))
	if err := b.mod.ReleaseSite(ctx, id); err != nil {
		t.Fatal(err)
	}
	if got := b.state(id); !strings.Contains(got.file, "client_max_body_size 64M;") || !strings.Contains(got.template, "server_name app.example.test;") {
		t.Errorf("modèle de la table non repris\n%s", got.template)
	}
}

// Le module ne se désactive pas tant qu'il tient des vhosts : ses pages ne répondraient plus alors
// que ces vhosts ne se règlent que par elles.
func TestModuleStaysEnabledWhileItHoldsSites(t *testing.T) {
	b := setup(t)
	ctx := context.Background()
	id := b.addProxy("app.example.test", "exapp01", "http://192.0.2.20:3000")
	admin := b.login("admin")
	b.check(admin, id)
	held := b.state(id)
	if err := b.manager().Disable(ctx, Name); !errors.Is(err, module.ErrHoldsSites) {
		t.Fatalf("désactivation avec un site tenu : %v", err)
	}
	if page := b.modulesAction(admin, "disable"); !strings.Contains(page, "The module cannot be disabled while it generates the vhost of sites: uncheck its sites first.") {
		t.Error("refus de la désactivation non dit")
	}
	if on, err := module.Enabled(ctx, b.db, Name); err != nil || !on {
		t.Fatalf("module désactivé : %v", err)
	}
	b.unchanged("désactivation refusée", id, held)
	b.check(admin) // plus aucun site
	if page := b.modulesAction(admin, "disable"); !strings.Contains(page, "The module has been disabled. Its data is kept.") {
		t.Error("désactivation sans site tenu")
	}
	if on, _ := module.Enabled(ctx, b.db, Name); on {
		t.Fatal("module resté activé")
	}
	// Désactivé : ni carte, ni page de création.
	if _, body := b.get(admin, "/site/new"); strings.Contains(body, "data-proxy-card") {
		t.Error("carte d'un module désactivé")
	}
	if code, _ := b.get(admin, "/site/new/"+Name); code != http.StatusNotFound {
		t.Errorf("page de création d'un module désactivé : %d", code)
	}
}

// La carte de « Créer un site » : le formulaire du cœur, à l'adresse du module ; le site est créé
// comme un reverse proxy simple puis confié au module. Si le module ne peut pas le prendre, le
// site reste un reverse proxy simple, et la page le dit.
func TestCreateByTheCard(t *testing.T) {
	b := setup(t)
	admin := b.login("admin")
	_, page := b.get(admin, "/site/new")
	if !strings.Contains(page, "data-proxy-card") || !strings.Contains(page, `href="/site/new/`+Name+`"`) || !strings.Contains(page, "Create an Advanced Proxy") {
		t.Fatal("carte du module absente de « Créer un site »")
	}
	code, form := b.get(admin, "/site/new/"+Name)
	for _, want := range []string{"New Advanced Proxy", "First Backend Url", `action="/site/new/` + Name + `"`} {
		if code != 200 || !strings.Contains(form, want) {
			t.Fatalf("page de création : %d, %q absent", code, want)
		}
	}
	create := func(domain, user, target string) int64 {
		t.Helper()
		tok := b.tokenOf(admin, "/site/new/"+Name, "site_new_reverse_proxy[_token]")
		code, loc := b.post(admin, "/site/new/"+Name, url.Values{"site_new_reverse_proxy[domainName]": {domain}, "site_new_reverse_proxy[siteUser]": {user},
			"site_new_reverse_proxy[reverseProxyUrl]": {target}, "site_new_reverse_proxy[_token]": {tok}})
		if code != http.StatusFound {
			t.Fatalf("création de %s : %d %s", domain, code, loc)
		}
		var id int64
		if err := b.db.QueryRow(`SELECT id FROM site WHERE domain_name = ?`, domain).Scan(&id); err != nil {
			t.Fatalf("site %s : %v", domain, err)
		}
		return id
	}
	id := create("www.example.test", "exwww01", "http://192.0.2.10:8080")
	got := b.state(id)
	redirect := vhost.RenderNames(resources.RedirectVhost, b.vhostSite(id))
	if !got.held || !strings.HasPrefix(got.template, redirect+proxyconf.Marker) || got.url != "http://192.0.2.10:8080" ||
		!strings.Contains(got.file, "proxy_pass http://192.0.2.10:8080;") || !strings.Contains(got.file, "access.log "+vhost.ProxyLogFormat+";") ||
		!strings.Contains(got.file, "return 301 https://www.example.test$request_uri;") {
		t.Errorf("site créé par la carte : %+v", got)
	}
	if ev := b.events(); !strings.Contains(ev, `SITE_REVERSE_PROXY_CREATE {"module":"advproxy","reverseProxyUrl":"http://192.0.2.10:8080","site":"www.example.test","siteUser":"exwww01"}`) {
		t.Errorf("journal d'audit : %s", ev)
	}
	if _, body := b.get(admin, "/site/www.example.test/"+Name+"/balancing"); !strings.Contains(body, "192.0.2.10:8080") {
		t.Error("onglet Load Balancing du site créé")
	}

	// Le module ne peut pas prendre le site (nginx refuse son vhost) : reverse proxy simple.
	n := 0
	b.run.refuse = func(c system.Cmd) error {
		if c.Name != system.NginxTest().Name {
			return nil
		}
		if n++; n == 1 { // vhost de la création : accepté
			return nil
		}
		return nginxRefuses(c)
	}
	id = create("app.example.test", "exapp01", "http://192.0.2.20:3000")
	b.run.refuse = nil
	got = b.state(id)
	if got.held || got.document != "" || !strings.Contains(got.file, "proxy_pass http://192.0.2.20:3000;") || strings.Contains(got.file, vhost.ProxyLogFormat) ||
		strings.Contains(got.template, proxyconf.Marker) {
		t.Errorf("site que le module n'a pas pu prendre : %+v", got)
	}
	_, home := b.get(admin, "/")
	if !strings.Contains(home, "The site was created as a simple reverse proxy: the module could not take it.") || !strings.Contains(home, "nginx refused the configuration.") {
		t.Error("avertissement absent après une création sans le module")
	}
	if ev := b.events(); !strings.Contains(ev, `"moduleError":"nginx refused the configuration.`) {
		t.Errorf("journal d'audit : %s", ev)
	}

	// Un Client ne crée pas de site, par cette carte non plus.
	if code, _ := b.get(b.login("client"), "/site/new/"+Name); code == http.StatusOK {
		t.Error("page de création ouverte à un Client")
	}
}

// wpanelctl : module:site:enable et module:site:disable font la même conversion que la page
// Modules, avec le même retour arrière ; module:disable est refusé tant que le module tient un
// vhost.
func TestCommandLine(t *testing.T) {
	b := setup(t)
	ctx := context.Background()
	id := b.addProxy("app.example.test", "exapp01", "http://192.0.2.20:3000")
	b.exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'static.example.test', 'static.example.test', 'exstat01', 0, 'server { }', 0, 0)`)
	simple := b.state(id)
	run := func(args ...string) (int, string) {
		var out bytes.Buffer
		e := &cli.Env{Out: &out, Err: &out, In: strings.NewReader(""), DB: b.db, Caller: "root", Now: time.Now, AppName: "W3Panel CLI",
			Registry: cli.Registry(), Modules: b.reg, Ops: b.ops}
		return cli.Run(ctx, e, args), out.String()
	}
	enable := []string{"module:site:enable", "--name=" + Name, "--domainName=app.example.test"}
	disable := []string{"module:site:disable", "--name=" + Name, "--domainName=app.example.test"}

	if code, out := run("module:site:enable", "--name="+Name, "--domainName=static.example.test"); code != 1 || !strings.Contains(out, `is not available for a site of type static`) {
		t.Errorf("site d'un autre type : %d %q", code, out)
	}
	// nginx refuse : dit, et rien ne change.
	b.run.refuse = nginxRefuses
	if code, out := run(enable...); code != 1 || !strings.Contains(out, "nginx refused the configuration. Nothing was changed.") {
		t.Errorf("conversion refusée par nginx : %d %q", code, out)
	}
	b.unchanged("wpanelctl, conversion refusée", id, simple)
	b.run.refuse = nil

	if code, out := run(enable...); code != 0 || !strings.Contains(out, `Module "advproxy" is enabled for the site app.example.test: its vhost is now generated by the module.`) {
		t.Fatalf("module:site:enable : %d %q", code, out)
	}
	held := b.state(id)
	if !held.held || served(held.file) != served(simple.file) {
		t.Fatalf("site non converti : %+v", held)
	}
	b.run.Reset()
	if code, _ := run(enable...); code != 0 || b.commands() != "" {
		t.Errorf("site déjà tenu : %d, commandes %s", code, b.commands())
	}
	if code, out := run("module:site:list", "--name="+Name); code != 0 || !strings.Contains(out, "app.example.test\n") {
		t.Errorf("module:site:list : %d %q", code, out)
	}
	if code, out := run("module:disable", "--name="+Name); code != 1 || !strings.Contains(out, "still generates the vhost of sites") {
		t.Errorf("module:disable avec un vhost tenu : %d %q", code, out)
	}
	b.unchanged("module:disable refusé", id, held)

	if code, out := run(disable...); code != 0 || !strings.Contains(out, "it is a simple reverse proxy again. Its data is kept.") {
		t.Fatalf("module:site:disable : %d %q", code, out)
	}
	b.unchanged("wpanelctl, site rendu", id, simple)
	if ev := b.events(); strings.Count(ev, `MODULE_SITE_ACCESS {"allowed":`) != 2 {
		t.Errorf("journal d'audit : %s", ev)
	}
	if code, out := run("module:disable", "--name="+Name); code != 0 {
		t.Fatalf("module:disable : %d %q", code, out)
	}
	// Module désactivé : aucun site ne lui est confié.
	b.run.Reset()
	if code, out := run(enable...); code != 1 || b.commands() != "" {
		t.Errorf("module désactivé : %d %q, commandes %s", code, out, b.commands())
	}
	b.unchanged("module désactivé", id, simple)
}

// Un site supprimé emporte sa case et son document : rien ne reste qui tiendrait le module activé
// ou reparaîtrait sur un site du même identifiant.
func TestDocumentGoesWithTheSite(t *testing.T) {
	b := setup(t)
	ctx := context.Background()
	id := b.addProxy("app.example.test", "exapp01", "http://192.0.2.20:3000")
	if err := b.mod.TakeSite(ctx, id, false); err != nil {
		t.Fatal(err)
	}
	b.exec(`DELETE FROM site WHERE id = ?`, id)
	var docs, rows int
	if err := b.db.QueryRow(`SELECT (SELECT COUNT(*) FROM w3panel_site_proxy), (SELECT COUNT(*) FROM `+module.SiteAccessTable+` WHERE module = ?)`, Name).Scan(&docs, &rows); err != nil {
		t.Fatal(err)
	}
	if docs != 0 || rows != 0 {
		t.Fatalf("restes d'un site supprimé : %d document(s), %d case(s)", docs, rows)
	}
	if err := b.manager().Disable(ctx, Name); err != nil {
		t.Fatalf("module tenu par un site supprimé : %v", err)
	}
}

// served : directives d'un vhost rendu, sans commentaire, ligne vide ni retrait ; format du journal
// d'accès et port par défaut d'une cible ramenés à une seule écriture. Deux vhosts de même texte
// servent la même chose.
func served(text string) string {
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

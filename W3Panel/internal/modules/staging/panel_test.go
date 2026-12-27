package staging

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/auth"
	"w3panel/internal/module"
	"w3panel/internal/panel"
	"w3panel/internal/session"
	"w3panel/internal/sitelock"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/view"
	"w3panel/internal/web"
)

const (
	prod, stag  = "www.example.test", "staging.example.test"
	sqlPassword = "Staging-Sql-Secret-9"
)

// fakeHost : opérations du cœur simulées ; Create ajoute vraiment le site. Access est celle du cœur,
// réécrite d'après les droits du panneau.
type fakeHost struct {
	t           *testing.T
	db          *store.DB
	mu          sync.Mutex
	creates     []module.StagingCreate
	refreshes   []module.StagingRefresh
	recovers    int
	plans       []int64
	err         error         // échec de la prochaine copie
	panics      bool          // panne pendant la copie
	block       chan struct{} // retient la copie
	interrupted *module.StagingInterrupted
	wg          sync.WaitGroup
}

func (f *fakeHost) Plan(_ context.Context, _, stagingID int64, _ []string) (*module.StagingPlan, error) {
	f.mu.Lock()
	f.plans = append(f.plans, stagingID)
	f.mu.Unlock()
	return &module.StagingPlan{Type: "php", Domain: stag, SiteUser: "staging-example", Databases: []module.StagingDatabase{{Production: "exdb01", Staging: "staging-exdb01"}},
		EnvFiles: []string{".env", "api/.env.local"}, Folders: []string{"uploads", "vendor", "vendor/composer"}, AppPort: 3002, Files: 1234, Bytes: 5 << 20}, nil
}

func (f *fakeHost) copy(step func(string)) error {
	step(module.StagingStepFiles)
	f.mu.Lock()
	block, err, panics := f.block, f.err, f.panics
	f.mu.Unlock()
	if block != nil {
		<-block
	}
	if panics {
		panic("panne")
	}
	return err
}

func (f *fakeHost) Create(ctx context.Context, r module.StagingCreate) (*module.StagingResult, error) {
	f.mu.Lock()
	f.creates = append(f.creates, r)
	f.mu.Unlock()
	id := addSite(f.t, f.db, stag, "staging-example")
	if err := r.Created(ctx, id); err != nil {
		return nil, err
	}
	if err := f.copy(r.Step); err != nil {
		_, _ = f.db.Exec(`DELETE FROM site WHERE id = ?`, id)
		return nil, err
	}
	return &module.StagingResult{StagingID: id, Domain: stag, At: time.Now(), Files: 10, Bytes: 2048, SecretFiles: []string{"config.php"},
		Databases: []module.StagingDatabase{{Production: "exdb01", Staging: "staging-exdb01"}}}, nil
}

func (f *fakeHost) Refresh(_ context.Context, r module.StagingRefresh) (*module.StagingResult, error) {
	f.mu.Lock()
	f.refreshes = append(f.refreshes, r)
	f.mu.Unlock()
	if err := f.copy(r.Step); err != nil {
		return nil, err
	}
	return &module.StagingResult{StagingID: r.StagingID, Domain: stag, At: time.Now(), Files: 11, Bytes: 4096}, nil
}

func (f *fakeHost) Interrupted(context.Context, int64) (*module.StagingInterrupted, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.interrupted, nil
}

func (f *fakeHost) Recover(context.Context, int64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recovers++
	f.interrupted = nil
	return nil
}

func (f *fakeHost) Access(ctx context.Context, userID, siteID int64) (module.SiteRef, bool, error) {
	s := module.SiteRef{ID: siteID}
	var ok bool
	err := f.db.QueryRowContext(ctx, `SELECT domain_name, user, type, EXISTS (SELECT 1 FROM user u WHERE u.id = ? AND (u.role <> 'ROLE_USER'
		OR EXISTS (SELECT 1 FROM user_sites x WHERE x.user_id = u.id AND x.site_id = site.id))) FROM site WHERE id = ?`, userID, siteID).Scan(&s.Domain, &s.User, &s.Type, &ok)
	return s, ok, err
}

func (f *fakeHost) Go(fn func(ctx context.Context)) {
	f.wg.Add(1)
	go func() { defer f.wg.Done(); fn(context.Background()) }()
}

func (f *fakeHost) Connections(context.Context, int64) ([]module.StagingConnection, error) {
	return []module.StagingConnection{{Engine: "MariaDB", Host: "127.0.0.1", Port: 3306, Database: "staging-exdb01", User: "staging-exus01", Password: sqlPassword}}, nil
}

func (f *fakeHost) NewPassword() string { return "Generated-Http-7" }

func addSite(t *testing.T, db *store.DB, domain, user string) int64 {
	t.Helper()
	res, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', ?, ?, ?, 0, 'server { }', 0, 0)`, domain, domain, user)
	if err != nil {
		t.Error(err)
		return 0
	}
	id, _ := res.LastInsertId()
	if _, err := db.Exec(`INSERT INTO php_settings (site_id, created_at, updated_at, php_version, pool_port, memory_limit, max_execution_time, max_input_time, max_input_vars, post_max_size, upload_max_file_size, additional_configuration)
		VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '8.3', ?, '512M', '60', '60', '10000', '64M', '64M', '')`, id, 17000+id); err != nil {
		t.Error(err)
	}
	return id
}

type noSystem struct{}

func (noSystem) Run(context.Context, system.Cmd) (system.Result, error) {
	return system.Result{}, system.ErrNotAllowed
}

type env struct {
	t    *testing.T
	srv  *httptest.Server
	db   *store.DB
	reg  *module.Registry
	host *fakeHost
	site int64
}

// setup : panneau avec le seul module Staging (sans le module Git), permis pour le site.
func setup(t *testing.T) *env {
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
	v, err := view.New("1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	reg := &module.Registry{}
	if err := reg.Add(&Module{}); err != nil {
		t.Fatal(err)
	}
	host := &fakeHost{t: t, db: db}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := &panel.Panel{DB: db, Sessions: session.NewStore(db), Accounts: &account.Service{DB: db, Limiter: auth.NewLimiter(), Now: time.Now},
		View: v, Log: log, TokenDir: t.TempDir(), Now: time.Now, System: noSystem{}, Modules: reg, Staging: host}
	srv := httptest.NewServer(web.New(web.Options{Log: log, Register: p.Register, Wrap: p.Handler}))
	t.Cleanup(srv.Close)
	t.Cleanup(host.wg.Wait)
	e := &env{t: t, srv: srv, db: db, reg: reg, host: host, site: addSite(t, db, prod, "example")}
	h, _ := auth.HashPassword("admin123!")
	for _, u := range []struct{ name, role string }{{"admin", account.RoleAdmin}, {"manager", account.RoleSiteManager}, {"client", account.RoleUser}} {
		if _, err := db.Exec(`INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
			VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, 'A', 'B', ?, ?, ?, 0, ?, 1)`, u.name, u.name+"@example.test", h, u.role, "SECRET"+u.name); err != nil {
			t.Fatal(err)
		}
	}
	e.grant(e.site)
	if _, err := e.manager().Enable(ctx, Name); err != nil {
		t.Fatal(err)
	}
	e.allow(true)
	return e
}

func (e *env) manager() *module.Manager { return &module.Manager{DB: e.db, Registry: e.reg} }

func (e *env) allow(ok bool) {
	e.t.Helper()
	if err := module.SetSiteAllowed(context.Background(), e.db, Name, e.site, ok, time.Now()); err != nil {
		e.t.Fatal(err)
	}
}

// grant donne le site au client.
func (e *env) grant(site int64) {
	e.t.Helper()
	if _, err := e.db.Exec(`INSERT INTO user_sites (user_id, site_id) SELECT id, ? FROM user WHERE user_name = 'client'`, site); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) login(name string) *http.Client {
	e.t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	_, body := e.get(c, "/login")
	tok := regexp.MustCompile(`name="_csrf_token"\s+value="([^"]+)"`).FindStringSubmatch(body)
	if tok == nil {
		e.t.Fatal("jeton CSRF absent")
	}
	resp, err := c.PostForm(e.srv.URL+"/login", url.Values{"userName": {name}, "password": {"admin123!"}, "_csrf_token": {tok[1]}})
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return c
}

func (e *env) get(c *http.Client, path string) (int, string) {
	e.t.Helper()
	resp, err := c.Get(e.srv.URL + path)
	if err != nil {
		e.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(b)
}

// token : jeton de l'onglet, lu dans une page qui a un formulaire.
func (e *env) token(c *http.Client, domain string) string {
	e.t.Helper()
	code, body := e.get(c, tabURL(domain))
	m := regexp.MustCompile(`(?s)action="/site/[^"]+/staging/[a-z]+"[^>]*>\s*<input type="hidden" name="_token" value="([^"]+)"`).FindStringSubmatch(body)
	if code != 200 || m == nil {
		e.t.Fatalf("aucun formulaire dans l'onglet (%d)", code)
	}
	return m[1]
}

func (e *env) post(c *http.Client, action, token string, form url.Values) (int, string) {
	e.t.Helper()
	if form == nil {
		form = url.Values{}
	}
	form.Set("_token", token)
	resp, err := c.PostForm(e.srv.URL+tabURL(prod)+"/"+action, form)
	if err != nil {
		e.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(b)
}

func (e *env) want(c *http.Client, state string, texts ...string) string {
	e.t.Helper()
	code, body := e.get(c, tabURL(prod))
	if code != 200 || !strings.Contains(body, `data-staging-state="`+state+`"`) {
		m := regexp.MustCompile(`data-staging-state="[^"]*"`).FindString(body)
		e.t.Fatalf("onglet : %d %s, attendu %s", code, m, state)
	}
	for _, x := range texts {
		if !strings.Contains(body, x) {
			e.t.Errorf("onglet %s : %q absent", state, x)
		}
	}
	return body
}

// create crée le Staging sous un administrateur et attend la fin.
func (e *env) create(c *http.Client) *Link {
	e.t.Helper()
	code, _ := e.post(c, "create", e.token(c, prod), url.Values{"exclude[]": {"uploads"}, "excludeOther": {"a/b/c\r\n\r\n"},
		"authUser": {"staging"}, "authPassword": {"Http-Secret-5"}})
	if code != http.StatusFound {
		e.t.Fatalf("création : %d", code)
	}
	e.host.wg.Wait()
	l, err := linkOf(context.Background(), e.db, "production_id", e.site)
	if err != nil {
		e.t.Fatal(err)
	}
	return l
}

func (e *env) audits() string {
	e.t.Helper()
	rows, err := e.db.Query(`SELECT event_name || ' ' || COALESCE(event_data, '') FROM event ORDER BY id`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, s)
	}
	return strings.Join(out, "\n")
}

// Module désactivé ou site décoché : 404 partout, et le lien reste.
func TestAccessGate(t *testing.T) {
	t.Parallel()
	e := setup(t)
	c := e.login("admin")
	tok := e.token(c, prod)
	e.create(c)
	check := func(what string) {
		t.Helper()
		for _, p := range []string{"", "/status"} {
			if code, _ := e.get(c, tabURL(prod)+p); code != 404 {
				t.Errorf("%s : GET %q donne %d", what, p, code)
			}
		}
		for _, a := range []string{"create", "refresh", "recover", "connections"} {
			if code, _ := e.post(c, a, tok, nil); code != 404 {
				t.Errorf("%s : POST %s donne %d", what, a, code)
			}
		}
	}
	e.allow(false)
	check("site décoché")
	e.allow(true)
	if err := e.manager().Disable(context.Background(), Name); err != nil {
		t.Fatal(err)
	}
	check("module désactivé")
	if _, err := e.manager().Enable(context.Background(), Name); err != nil {
		t.Fatal(err)
	}
	e.want(c, "linked")
	if len(e.host.creates) != 1 || len(e.host.refreshes) != 0 {
		t.Errorf("opérations lancées : %d, %d", len(e.host.creates), len(e.host.refreshes))
	}
}

func TestCreate(t *testing.T) {
	t.Parallel()
	e := setup(t)
	c := e.login("manager")
	page := e.want(c, "new", stag, "staging-example", "exdb01 → staging-exdb01", "Generated-Http-7", `<li><bdi dir="ltr">.env</bdi></li>`, `<li><bdi dir="ltr">api/.env.local</bdi></li>`, "APP_KEY")
	if n := strings.Count(page, `<bdi dir="ltr">.env</bdi>`) + strings.Count(page, "/.env"); n != 2 {
		t.Errorf("%d fichiers .env listés", n)
	}
	if strings.Contains(page, " checked>") {
		t.Error("dossier exclu d'avance")
	}
	l := e.create(c)
	if l == nil || l.Result == nil || strings.Join(l.Excludes, " ") != "uploads a/b/c" {
		t.Fatalf("lien : %+v", l)
	}
	r := e.host.creates[0]
	if r.ProductionID != e.site || r.AuthUser != "staging" || r.AuthPassword != "Http-Secret-5" || strings.Join(r.Excludes, " ") != strings.Join(l.Excludes, " ") {
		t.Errorf("demande : %+v", r)
	}
	// Réglages : dossiers cochés gardés, dossier plus profond dans le champ libre, fichier non copié
	// signalé ; mots de passe montrés seulement à la demande.
	page = e.want(c, "linked", "https://"+stag, "config.php", `value="uploads" checked`, ">a/b/c</textarea>", "s Encrypt certificate", "Port 3002", "already exist on the staging site", `href="/site/staging.example.test/certificates"`)
	if e.host.plans[len(e.host.plans)-1] != l.StagingID {
		t.Error("aperçu demandé pour une création")
	}
	for _, s := range []string{sqlPassword, "Http-Secret-5"} {
		if strings.Contains(page, s) {
			t.Errorf("%s dans l'onglet", s)
		}
	}
	tok := e.token(c, prod)
	code, page := e.post(c, "connections", tok, nil)
	if code != 200 || !strings.Contains(page, "DB_HOST=127.0.0.1\nDB_PORT=3306\nDB_DATABASE=staging-exdb01\nDB_USERNAME=staging-exus01\nDB_PASSWORD="+sqlPassword) {
		t.Errorf("réglages SQL : %d", code)
	}
	// L'onglet du Staging renvoie à sa production.
	if err := module.SetSiteAllowed(context.Background(), e.db, Name, l.StagingID, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, body := e.get(c, tabURL(stag)); !strings.Contains(body, `data-staging-state="child"`) || !strings.Contains(body, `href="/site/www.example.test/staging"`) {
		t.Error("onglet du Staging")
	}
	log := e.audits()
	for _, ev := range []string{EventCreate, EventFinished, EventCredentials} {
		if !strings.Contains(log, ev) {
			t.Errorf("audit : %s absent", ev)
		}
	}
	var dump string
	_ = e.db.QueryRow(`SELECT (SELECT group_concat(excludes || result) FROM w3panel_staging) || (SELECT group_concat(error || detail) FROM w3panel_staging_operation)`).Scan(&dump)
	for _, s := range []string{sqlPassword, "Http-Secret-5"} {
		if strings.Contains(log+dump, s) {
			t.Errorf("%s dans l'audit ou la base", s)
		}
	}
	if got, err := (&Module{}).SitesWithData(context.Background(), e.db); err != nil || len(got) != 1 || !got[e.site] {
		t.Errorf("SitesWithData : %v %v", got, err)
	}
	// Staging supprimé : le lien part, la création est de nouveau proposée.
	if _, err := e.db.Exec(`DELETE FROM site WHERE id = ?`, l.StagingID); err != nil {
		t.Fatal(err)
	}
	e.want(c, "new")
}

// Client : jamais de création ; actualisation s'il a les deux sites.
func TestClientRights(t *testing.T) {
	t.Parallel()
	e := setup(t)
	admin, client := e.login("admin"), e.login("client")
	if page := e.want(client, "none"); strings.Contains(page, "/staging/create") {
		t.Error("bouton de création montré au client")
	}
	l := e.create(admin)
	page := e.want(client, "denied")
	if strings.Contains(page, stag) {
		t.Error("adresse du Staging montrée sans accès")
	}
	// Le client obtient un jeton valable quand il a les deux sites ; l'accès retiré, il ne suffit plus.
	e.grant(l.StagingID)
	tok := e.token(client, prod)
	if code, _ := e.post(client, "create", tok, nil); code != http.StatusForbidden {
		t.Errorf("création par le client : %d", code)
	}
	if code, _ := e.post(client, "refresh", tok, url.Values{"exclude[]": {"vendor"}}); code != http.StatusFound {
		t.Errorf("actualisation par le client : %d", code)
	}
	e.host.wg.Wait()
	if len(e.host.refreshes) != 1 || e.host.refreshes[0].StagingID != l.StagingID || e.host.refreshes[0].ProductionID != e.site {
		t.Fatalf("actualisations : %+v", e.host.refreshes)
	}
	if l, _ = linkOf(context.Background(), e.db, "production_id", e.site); strings.Join(l.Excludes, " ") != "vendor" || l.Result.Files != 11 {
		t.Errorf("après l'actualisation : %+v", l)
	}
	if _, err := e.db.Exec(`DELETE FROM user_sites WHERE site_id = ?`, l.StagingID); err != nil {
		t.Fatal(err)
	}
	for _, a := range []string{"refresh", "connections"} {
		if code, body := e.post(client, a, tok, nil); code != http.StatusForbidden || strings.Contains(body, sqlPassword) {
			t.Errorf("client sans le Staging, %s : %d", a, code)
		}
	}
	// Accès au seul Staging : la production reste inconnue.
	if _, err := e.db.Exec(`DELETE FROM user_sites`); err != nil {
		t.Fatal(err)
	}
	e.grant(l.StagingID)
	if code, _ := e.post(client, "refresh", tok, nil); code == http.StatusOK { // site inconnu : renvoi du cœur à la liste
		t.Errorf("client sans la production : %d", code)
	}
	e.host.wg.Wait()
	if err := module.SetSiteAllowed(context.Background(), e.db, Name, l.StagingID, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, body := e.get(client, tabURL(stag)); !strings.Contains(body, `data-staging-state="child"`) || strings.Contains(body, `"/site/www.example.test`) {
		t.Error("production montrée à un client qui n'y a pas accès")
	}
	if len(e.host.refreshes) != 1 {
		t.Errorf("%d actualisations", len(e.host.refreshes))
	}
}

func TestCSRF(t *testing.T) {
	t.Parallel()
	e := setup(t)
	c := e.login("admin")
	for _, a := range []string{"create", "refresh", "recover", "connections"} {
		if code, _ := e.post(c, a, "faux", nil); code != http.StatusForbidden {
			t.Errorf("%s sans jeton valable : %d", a, code)
		}
	}
	if len(e.host.creates) != 0 {
		t.Error("création lancée")
	}
}

func TestProgressAndDoubleClick(t *testing.T) {
	t.Parallel()
	e := setup(t)
	c := e.login("admin")
	tok := e.token(c, prod)
	block := make(chan struct{})
	e.host.block = block
	form := url.Values{"authUser": {"staging"}, "authPassword": {"x"}}
	e.post(c, "create", tok, form)
	deadline := time.Now().Add(10 * time.Second)
	var st struct {
		State, Text string
		Step, Steps int
	}
	for st.Text != "Copying the files" && time.Now().Before(deadline) {
		_, body := e.get(c, tabURL(prod)+"/status")
		if err := json.Unmarshal([]byte(body), &st); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if st.State != statusRunning || st.Text != "Copying the files" || st.Step == 0 || st.Step > st.Steps {
		t.Errorf("avancement : %+v", st)
	}
	e.want(c, "running", `data-module-job="running"`, "Copying the files")
	e.post(c, "create", tok, form) // seconde demande : rien de plus
	close(block)
	e.host.wg.Wait()
	if len(e.host.creates) != 1 {
		t.Errorf("%d créations", len(e.host.creates))
	}
	if _, body := e.get(c, tabURL(prod)+"/status"); !strings.Contains(body, `"done"`) {
		t.Errorf("fin : %s", body)
	}
	e.want(c, "linked")
}

// Échec : message pour tous, détail technique pour les administrateurs et gestionnaires.
func TestFailures(t *testing.T) {
	t.Parallel()
	e := setup(t)
	admin, client := e.login("admin"), e.login("client")
	e.host.err = &module.StagingError{StagingMessage: module.StagingMessage{Message: "Not enough disk space."}}
	if l := e.create(admin); l != nil {
		t.Fatalf("lien gardé : %+v", l)
	}
	e.want(admin, "new", "Not enough disk space.")
	// Refus avec des valeurs : rien de technique en plus (le texte dit tout).
	e.host.err = &module.StagingError{StagingMessage: module.StagingMessage{Message: "The domain %domain% is not available: %reason%",
		Values: map[string]string{"%domain%": "staging.x.com", module.StagingReason: "This value already exists."}}}
	e.create(admin)
	if page := e.want(admin, "new", "The domain staging.x.com is not available: This value already exists."); strings.Contains(page, "data-staging-detail") {
		t.Error("détail technique en double du refus")
	}
	e.host.err = nil
	l := e.create(admin)
	e.grant(l.StagingID)
	tok := e.token(client, prod)
	for _, tc := range []struct {
		err          error
		panics       bool
		text, detail string
	}{
		{err: errors.New("exit status 7"), text: "could not be refreshed", detail: "exit status 7"},
		{err: sitelock.ErrBusy, text: "Another operation is running"},
		{panics: true, text: "could not be refreshed", detail: "internal error: panne"},
	} {
		e.host.err, e.host.panics = tc.err, tc.panics
		e.post(client, "refresh", tok, nil)
		e.host.wg.Wait()
		if page := e.want(client, "linked", tc.text); tc.detail != "" && strings.Contains(page, tc.detail) {
			t.Errorf("%s montré au client", tc.detail)
		}
		e.want(admin, "linked", tc.text, tc.detail)
	}
	e.host.err, e.host.panics = nil, false
	e.post(client, "refresh", tok, nil)
	e.host.wg.Wait()
	if page := e.want(client, "linked"); strings.Contains(page, "data-staging-failure") {
		t.Error("échec encore montré après une réussite")
	}
}

// Opération coupée par un arrêt : à défaire avant une autre, avec les droits de l'opération.
func TestInterrupted(t *testing.T) {
	t.Parallel()
	e := setup(t)
	admin, client := e.login("admin"), e.login("client")
	l := e.create(admin)
	e.grant(l.StagingID)
	tok := e.token(client, prod)
	if err := startOperation(context.Background(), e.db, e.site, opRefresh, "client", time.Now()); err != nil {
		t.Fatal(err)
	}
	e.want(client, "linked", "interrupted by a restart") // rien à défaire
	e.host.interrupted = &module.StagingInterrupted{Creation: true}
	if page := e.want(client, "interrupted"); strings.Contains(page, "/staging/recover") {
		t.Error("reprise d'une création proposée au client")
	}
	if code, _ := e.post(client, "recover", tok, nil); code != http.StatusForbidden {
		t.Errorf("reprise d'une création par le client : %d", code)
	}
	e.host.interrupted = &module.StagingInterrupted{}
	e.want(client, "interrupted", "/staging/recover")
	if code, _ := e.post(client, "recover", tok, nil); code != http.StatusFound {
		t.Errorf("reprise : %d", code)
	}
	e.host.wg.Wait()
	if e.host.recovers != 1 {
		t.Errorf("%d reprises", e.host.recovers)
	}
	e.want(client, "linked")
}

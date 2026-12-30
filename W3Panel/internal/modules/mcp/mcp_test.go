package mcp

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/auth"
	"w3panel/internal/module"
	"w3panel/internal/panel"
	"w3panel/internal/session"
	"w3panel/internal/store"
	"w3panel/internal/view"
	"w3panel/internal/web"
)

const domain = "www.example.test"

// clock : horloge réglable des essais.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type env struct {
	t     *testing.T
	srv   *httptest.Server
	db    *store.DB
	reg   *module.Registry
	mod   *Module
	clock *clock
	site  int64
	users map[string]int64
}

func openDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(context.Background(), store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(context.Background(), db, time.Now()); err != nil {
		t.Fatal(err)
	}
	return db
}

func setup(t *testing.T) *env { t.Helper(); return setupWith(t, nil) }

// setupWith : setup, avec configure appelé sur le panneau avant son démarrage.
func setupWith(t *testing.T, configure func(*panel.Panel)) *env {
	t.Helper()
	db := openDB(t)
	v, err := view.New("1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	clk := &clock{t: time.Now().UTC().Truncate(time.Second)}
	reg := &module.Registry{}
	mod := &Module{Now: clk.Now}
	if err := reg.Add(mod); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := &panel.Panel{DB: db, Sessions: session.NewStore(db), Accounts: &account.Service{DB: db, Limiter: auth.NewLimiter(), Now: time.Now},
		View: v, Log: log, TokenDir: t.TempDir(), Now: time.Now, Modules: reg, ModuleExecutable: func(string) bool { return true }}
	if configure != nil {
		configure(p)
	}
	srv := httptest.NewServer(web.New(web.Options{Log: log, Register: p.Register, Wrap: p.Handler}))
	t.Cleanup(srv.Close)
	res, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', ?, 'public', 'example', 0, 'server { }', 0, 0)`, domain)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, srv: srv, db: db, reg: reg, mod: mod, clock: clk, users: map[string]int64{}}
	e.site, _ = res.LastInsertId()
	for i, u := range []struct{ name, role string }{{"admin", account.RoleAdmin}, {"manager", account.RoleSiteManager}, {"client", account.RoleUser}, {"other", account.RoleUser}} {
		h, _ := auth.HashPassword("admin123!")
		res, err := db.Exec(`INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
			VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, 'A', 'B', ?, ?, ?, 0, ?, 1)`, u.name, u.name+"@example.test", h, u.role, "SECRET"+strconv.Itoa(i))
		if err != nil {
			t.Fatal(err)
		}
		e.users[u.name], _ = res.LastInsertId()
	}
	db.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?), (?, ?)`, e.users["client"], e.site, e.users["other"], e.site)
	return e
}

// enable : module activé et permis pour le site.
func (e *env) enable() {
	e.t.Helper()
	if _, err := (&module.Manager{DB: e.db, Registry: e.reg, Executable: func(string) bool { return true }}).Enable(context.Background(), Name); err != nil {
		e.t.Fatal(err)
	}
	if err := module.SetSiteAllowed(context.Background(), e.db, Name, e.site, true, time.Now()); err != nil {
		e.t.Fatal(err)
	}
}

// login : client HTTP connecté sous le compte name.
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

func (e *env) get(c *http.Client, path string) (*http.Response, string) {
	e.t.Helper()
	resp, err := c.Get(e.srv.URL + path)
	if err != nil {
		e.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

var formTokenRe = regexp.MustCompile(`action="/site/[^"]+/mcp/tokens" [^>]*>\s*<input type="hidden" name="_token" value="([^"]+)"`)

// post : formulaire de l'onglet envoyé avec son jeton CSRF ; rend la redirection.
func (e *env) post(c *http.Client, path string, v url.Values) *http.Response {
	e.t.Helper()
	_, body := e.get(c, tabURL(domain))
	m := formTokenRe.FindStringSubmatch(body)
	if m == nil {
		e.t.Fatalf("formulaire de création absent :\n%s", body)
	}
	v.Set("_token", m[1])
	resp, err := c.PostForm(e.srv.URL+path, v)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

// create : jeton à accès complet créé depuis l'onglet par c ; rend le jeton montré.
func (e *env) create(c *http.Client, name string, days int) string {
	e.t.Helper()
	return e.createWith(c, url.Values{"name": {name}, "days": {strconv.Itoa(days)}, "access": {"full"}})
}

// createWith : jeton créé depuis l'onglet par c avec le formulaire v ; rend le jeton montré.
func (e *env) createWith(c *http.Client, v url.Values) string {
	e.t.Helper()
	resp := e.post(c, tabURL(domain)+"/tokens", v)
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(loc, tabURL(domain)+"?created=") {
		e.t.Fatalf("création : %d %q", resp.StatusCode, loc)
	}
	_, body := e.get(c, loc)
	m := regexp.MustCompile(`id="mcp_new_token" class="font-mono" value="(lpmcp_[0-9a-f]{12}_[A-Za-z0-9_-]{43})"`).FindStringSubmatch(body)
	if m == nil {
		e.t.Fatalf("jeton non montré :\n%s", body)
	}
	// Montré une seule fois.
	if _, again := e.get(c, loc); strings.Contains(again, m[1]) {
		e.t.Fatal("jeton montré deux fois")
	}
	return m[1]
}

// rpc : POST /mcp, corps JSON, avec le jeton (vide : sans en-tête) et des en-têtes de plus
// (nom, valeur…) ; rend la réponse et son corps.
func (e *env) rpc(token, path, body string, headers ...string) (*http.Response, string) {
	e.t.Helper()
	req, _ := http.NewRequest("POST", e.srv.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		e.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

const ping = `{"jsonrpc":"2.0","id":1,"method":"ping"}`

// call : ping sur /mcp (query : paramètres d'adresse) ; rend la réponse.
func (e *env) call(token, query string) *http.Response {
	e.t.Helper()
	resp, _ := e.rpc(token, "/mcp"+query, ping)
	return resp
}

func (e *env) count(q string, args ...any) int {
	var n int
	if err := e.db.QueryRow(q, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// Jetons : format, empreinte seule en base, contrôles du nom et de la durée, refus sans
// distinction (mal formé, inconnu, faux, révoqué, expiré), dernière utilisation, effacement après
// 90 jours.
func TestTokenStore(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if got, err := e.mod.SitesWithData(ctx, e.db); err != nil || len(got) != 0 {
		t.Fatalf("module jamais activé : %v %v", got, err)
	}
	e.enable()
	st := &Store{DB: e.db, Now: e.clock.Now}
	admin := e.users["admin"]
	for _, name := range []string{"", "   ", strings.Repeat("é", 65), "a\tb", "a\x00b", "\xff"} {
		if _, _, err := st.Create(ctx, e.site, admin, name, 30, AccessFull); err != ErrName {
			t.Errorf("nom %q : %v", name, err)
		}
	}
	for _, days := range []int{0, 1, 31, 366, -7} {
		if _, _, err := st.Create(ctx, e.site, admin, "x", days, AccessFull); err != ErrDuration {
			t.Errorf("durée %d : %v", days, err)
		}
	}
	tok, tk, err := st.Create(ctx, e.site, admin, "  "+strings.Repeat("é", 64)+"  ", 7, AccessFull)
	if err != nil || !tokenRe.MatchString(tok) || tk.Name != strings.Repeat("é", 64) || !tk.ExpiresAt.Equal(e.clock.Now().Add(7*24*time.Hour)) {
		t.Fatalf("création : %q %+v %v", tok, tk, err)
	}
	secret := tok[len(tok)-43:]
	if e.count(`SELECT COUNT(*) FROM w3panel_mcp_token WHERE secret_hash = ? AND public_id = ?`, hashSecret(secret), tk.PublicID) != 1 ||
		e.count(`SELECT COUNT(*) FROM w3panel_mcp_token WHERE instr(secret_hash || public_id || name, ?) > 0`, secret) != 0 {
		t.Fatal("secret gardé en base")
	}
	if got, err := st.Verify(ctx, tok); err != nil || got.ID != tk.ID || got.UserName != "admin" {
		t.Fatalf("jeton juste : %+v %v", got, err)
	}
	other := strings.Repeat("A", 43)
	for _, bad := range []string{"", "lpmcp_", tok + "x", "lpk_" + tk.PublicID + "_" + secret, "lpmcp_" + tk.PublicID + "_" + other, "lpmcp_000000000000_" + secret, strings.ToUpper(tok)} {
		if _, err := st.Verify(ctx, bad); err != ErrInvalid {
			t.Errorf("jeton %q : %v", bad, err)
		}
	}
	// Dernière utilisation : écrite, puis pas avant une minute.
	got, _ := st.Verify(ctx, tok)
	st.MarkUsed(ctx, got)
	got, _ = st.Verify(ctx, tok)
	if got.LastUsedAt == nil || !got.LastUsedAt.Equal(e.clock.Now()) {
		t.Fatalf("dernière utilisation : %v", got.LastUsedAt)
	}
	e.clock.Add(30 * time.Second)
	st.MarkUsed(ctx, got)
	if got, _ = st.Verify(ctx, tok); !got.LastUsedAt.Equal(e.clock.Now().Add(-30 * time.Second)) {
		t.Fatal("dernière utilisation réécrite avant une minute")
	}
	// Expiré : refusé ; révoqué : refusé.
	e.clock.Add(7 * 24 * time.Hour)
	if _, err := st.Verify(ctx, tok); err != ErrInvalid {
		t.Fatalf("jeton expiré : %v", err)
	}
	tok2, tk2, _ := st.Create(ctx, e.site, admin, "b", 365, AccessFull)
	if err := st.Revoke(ctx, e.site+1, tk2.ID); err != ErrNotFound {
		t.Fatalf("révocation par un autre site : %v", err)
	}
	if err := st.Revoke(ctx, e.site, tk2.ID); err != nil {
		t.Fatal(err)
	}
	// G-428 : révoqué = effacé (ni en base ni dans la liste).
	if n := e.count(`SELECT COUNT(*) FROM w3panel_mcp_token WHERE id = ?`, tk2.ID); n != 0 {
		t.Fatalf("jeton révoqué gardé en base : %d", n)
	}
	if err := st.Revoke(ctx, e.site, tk2.ID); err != ErrNotFound {
		t.Fatalf("double révocation : %v", err)
	}
	if err := st.Revoke(ctx, e.site+1, tk.ID); err != ErrNotFound {
		t.Fatalf("révocation par un autre site : %v", err)
	}
	if _, err := st.Verify(ctx, tok2); err != ErrInvalid {
		t.Fatalf("jeton révoqué : %v", err)
	}
	// Sites signalés dans Paramètres > Modules : ceux qui ont un jeton non révoqué.
	if got, err := e.mod.SitesWithData(ctx, e.db); err != nil || len(got) != 1 || !got[e.site] {
		t.Fatalf("sites avec des jetons : %v %v", got, err)
	}
	// Expiré : gardé dans la liste, effacé 90 jours après son expiration.
	if list, _ := st.List(ctx, e.site); len(list) != 1 || list[0].ID != tk.ID {
		t.Fatalf("liste : %d", len(list))
	}
	e.clock.Add(91 * 24 * time.Hour)
	if list, _ := st.List(ctx, e.site); len(list) != 0 {
		t.Fatalf("liste après 90 jours : %d", len(list))
	}
}

// Onglet MCP Access : module désactivé ou site non coché, 404 ; création (montrée une fois,
// commande de Claude Code, audit sans secret) ; un client voit tous les jetons du site mais ne
// révoque que les siens ; administrateur et gestionnaire révoquent tout ; bandeau du certificat.
func TestTokensTab(t *testing.T) {
	e := setup(t)
	admin, manager, client := e.login("admin"), e.login("manager"), e.login("client")
	if r, _ := e.get(admin, tabURL(domain)); r.StatusCode != http.StatusNotFound {
		t.Fatalf("module désactivé : %d", r.StatusCode)
	}
	e.enable()
	r, body := e.get(admin, tabURL(domain))
	if r.StatusCode != 200 || !strings.Contains(body, "No token yet.") || !strings.Contains(body, "data-mcp-untrusted") ||
		!strings.Contains(body, `value="https://`+strings.TrimPrefix(e.srv.URL, "http://")+`/mcp"`) || r.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("onglet : %d\n%s", r.StatusCode, body)
	}
	tokAdmin := e.create(admin, "Claude Code — portable", 30)
	_, body = e.get(admin, tabURL(domain))
	if !strings.Contains(body, "Claude Code — portable") || strings.Contains(body, tokAdmin) {
		t.Fatal("liste")
	}
	// Montré seulement à son créateur (un autre compte ne le consomme pas), avec la commande de
	// Claude Code (adresse et jeton).
	resp := e.post(admin, tabURL(domain)+"/tokens", url.Values{"name": {"cmd"}, "days": {"7"}, "access": {"read"}})
	loc := resp.Header.Get("Location")
	if _, other := e.get(client, loc); strings.Contains(other, "data-mcp-new-token") {
		t.Fatal("jeton montré à un autre compte")
	}
	_, shown := e.get(admin, loc)
	if !regexp.MustCompile(`claude mcp add --transport http w3panel-www-example-test https://127\.0\.0\.1:\d+/mcp --header (?:&#34;|&quot;)Authorization: Bearer lpmcp_[0-9a-f]{12}_`).MatchString(shown) {
		t.Fatalf("commande :\n%s", shown)
	}
	var data string
	e.db.QueryRow(`SELECT event_data FROM event WHERE event_name = ? AND user_name = 'admin' ORDER BY id LIMIT 1`, EventTokenCreated).Scan(&data)
	if !strings.Contains(data, domain) || strings.Contains(data, tokAdmin[len(tokAdmin)-43:]) {
		t.Fatalf("audit : %q", data)
	}
	// Nom et durée refusés.
	for _, v := range []url.Values{{"name": {""}, "days": {"30"}, "access": {"read"}}, {"name": {"x"}, "days": {"1000"}, "access": {"read"}}} {
		before := e.count(`SELECT COUNT(*) FROM w3panel_mcp_token`)
		if resp := e.post(admin, tabURL(domain)+"/tokens", v); resp.Header.Get("Location") != tabURL(domain) || e.count(`SELECT COUNT(*) FROM w3panel_mcp_token`) != before {
			t.Fatalf("formulaire invalide %v accepté", v)
		}
	}
	// CSRF faux.
	if resp, _ := client.PostForm(e.srv.URL+tabURL(domain)+"/tokens", url.Values{"_token": {"faux"}, "name": {"x"}, "days": {"30"}}); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("CSRF : %d", resp.StatusCode)
	}

	// Le client voit le jeton de l'administrateur, sans pouvoir le révoquer.
	idOf := func(publicID string) int64 {
		var id int64
		e.db.QueryRow(`SELECT id FROM w3panel_mcp_token WHERE public_id = ?`, publicID).Scan(&id)
		return id
	}
	adminID := idOf(tokAdmin[6:18])
	_, body = e.get(client, tabURL(domain))
	if !strings.Contains(body, "Claude Code — portable") || strings.Contains(body, "/mcp/tokens/"+strconv.FormatInt(adminID, 10)+"/revoke") {
		t.Fatal("client : liste ou bouton de révocation")
	}
	e.post(client, tabURL(domain)+"/tokens/"+strconv.FormatInt(adminID, 10)+"/revoke", url.Values{})
	if e.count(`SELECT COUNT(*) FROM w3panel_mcp_token WHERE id = ? AND revoked_at IS NULL`, adminID) != 1 {
		t.Fatal("jeton de l'administrateur révoqué par un client")
	}
	// Le client révoque le sien ; l'administrateur et le gestionnaire révoquent ceux des autres.
	for _, c := range []struct {
		owner, by *http.Client
		who       string
	}{{client, client, "client"}, {client, admin, "admin"}, {client, manager, "manager"}, {admin, manager, "manager"}} {
		tok := e.create(c.owner, "x", 7)
		id := idOf(tok[6:18])
		e.post(c.by, tabURL(domain)+"/tokens/"+strconv.FormatInt(id, 10)+"/revoke", url.Values{})
		// G-428 : révoqué = effacé ; l'audit garde qui l'a fait.
		if e.count(`SELECT COUNT(*) FROM w3panel_mcp_token WHERE id = ?`, id) != 0 ||
			e.count(`SELECT COUNT(*) FROM event WHERE event_name = ? AND user_name = ? AND event_data LIKE ?`, EventTokenRevoked, c.who, `%`+tok[6:18]+`%`) != 1 {
			t.Fatalf("révocation par %s", c.who)
		}
	}
	if e.count(`SELECT COUNT(*) FROM event WHERE event_name = ?`, EventTokenRevoked) != 4 {
		t.Fatal("révocations non journalisées")
	}
	// Domaine du panneau avec un certificat reconnu : adresse sur ce domaine, pas de bandeau.
	e.db.Exec(`INSERT INTO config ("key", value) VALUES ('custom_domain', 'panel.example.test'), ('custom_domain_certificate', 'letsencrypt')`)
	_, body = e.get(admin, tabURL(domain))
	if strings.Contains(body, "data-mcp-untrusted") || !regexp.MustCompile(`value="https://panel\.example\.test:\d+/mcp"`).MatchString(body) {
		t.Fatalf("domaine du panneau :\n%s", body)
	}
	e.db.Exec(`UPDATE config SET value = 'self-signed' WHERE "key" = 'custom_domain_certificate'`)
	if _, body = e.get(admin, tabURL(domain)); !strings.Contains(body, "data-mcp-untrusted") {
		t.Fatal("certificat autosigné sans bandeau")
	}
}

// /mcp : jeton exigé dans l'en-tête et relu avec le compte, le site et le module à chaque
// requête ; tout refus rend 401 sans dire pourquoi.
func TestEndpointAuthentication(t *testing.T) {
	e := setup(t)
	e.enable()
	admin, client := e.login("admin"), e.login("client")
	tokAdmin, tokClient := e.create(admin, "a", 7), e.create(client, "c", 30)

	// Jeton juste : accepté, dernière utilisation notée.
	if r := e.call(tokClient, ""); r.StatusCode != http.StatusOK || r.Header.Get("Set-Cookie") != "" {
		t.Fatalf("jeton juste : %d", r.StatusCode)
	}
	if e.count(`SELECT COUNT(*) FROM w3panel_mcp_token WHERE public_id = ? AND last_used_at IS NOT NULL`, tokClient[6:18]) != 1 {
		t.Fatal("dernière utilisation non notée")
	}
	// « bearer » en minuscules accepté.
	if r, _ := e.rpc("", "/mcp", ping, "Authorization", "bearer "+tokAdmin); r.StatusCode != http.StatusOK {
		t.Fatalf("bearer : %d", r.StatusCode)
	}
	// Refus.
	for label, tok := range map[string]string{"sans jeton": "", "faux": tokAdmin[:len(tokAdmin)-1] + "x", "clé d'API": "lpk_0123456789ab_" + strings.Repeat("a", 43)} {
		if r := e.call(tok, ""); r.StatusCode != http.StatusUnauthorized || r.Header.Get("WWW-Authenticate") == "" {
			t.Errorf("%s : %d", label, r.StatusCode)
		}
	}
	if r := e.call(tokAdmin, "?token="+tokAdmin); r.StatusCode != http.StatusBadRequest {
		t.Fatalf("jeton dans l'adresse : %d", r.StatusCode)
	}
	// Client retiré du site : refusé, jeton « inactif » dans l'onglet ; rendu : accepté.
	e.db.Exec(`DELETE FROM user_sites WHERE user_id = ?`, e.users["client"])
	if r := e.call(tokClient, ""); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("client sans le site : %d", r.StatusCode)
	}
	if _, body := e.get(admin, tabURL(domain)); !strings.Contains(body, `data-mcp-token-row="`+tokClient[6:18]+`" data-mcp-state="inactive"`) {
		t.Fatal("état inactif absent")
	}
	e.db.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, e.users["client"], e.site)
	if r := e.call(tokClient, ""); r.StatusCode != http.StatusOK {
		t.Fatalf("client rendu au site : %d", r.StatusCode)
	}
	// Compte désactivé.
	e.db.Exec(`UPDATE user SET status = 0 WHERE id = ?`, e.users["client"])
	if r := e.call(tokClient, ""); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("compte désactivé : %d", r.StatusCode)
	}
	e.db.Exec(`UPDATE user SET status = 1 WHERE id = ?`, e.users["client"])
	// Site décoché : refusé ; module désactivé : 404.
	module.SetSiteAllowed(context.Background(), e.db, Name, e.site, false, time.Now())
	if r := e.call(tokAdmin, ""); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("site décoché : %d", r.StatusCode)
	}
	module.SetSiteAllowed(context.Background(), e.db, Name, e.site, true, time.Now())
	if err := (&module.Manager{DB: e.db, Registry: e.reg}).Disable(context.Background(), Name); err != nil {
		t.Fatal(err)
	}
	if r := e.call(tokAdmin, ""); r.StatusCode != http.StatusNotFound {
		t.Fatalf("module désactivé : %d", r.StatusCode)
	}
	e.enable()
	// Révoqué : refusé à la requête suivante.
	e.post(admin, tabURL(domain)+"/tokens/"+strconv.Itoa(e.count(`SELECT id FROM w3panel_mcp_token WHERE public_id = ?`, tokAdmin[6:18]))+"/revoke", url.Values{})
	if r := e.call(tokAdmin, ""); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("jeton révoqué : %d", r.StatusCode)
	}
	// Expiré : refusé.
	e.clock.Add(31 * 24 * time.Hour)
	if r := e.call(tokClient, ""); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("jeton expiré : %d", r.StatusCode)
	}
	// Compte supprimé : ses jetons aussi ; site supprimé : tous.
	e.db.Exec(`DELETE FROM user WHERE id = ?`, e.users["client"])
	if e.count(`SELECT COUNT(*) FROM w3panel_mcp_token WHERE user_id = ?`, e.users["client"]) != 0 {
		t.Fatal("jetons d'un compte supprimé gardés")
	}
	e.db.Exec(`DELETE FROM site WHERE id = ?`, e.site)
	if e.count(`SELECT COUNT(*) FROM w3panel_mcp_token`) != 0 {
		t.Fatal("jetons d'un site supprimé gardés")
	}
}

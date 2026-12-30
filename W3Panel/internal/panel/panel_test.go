package panel

import (
	"context"
	"io"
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
	"w3panel/internal/secret"
	"w3panel/internal/session"
	"w3panel/internal/store"
	"w3panel/internal/view"
	"w3panel/internal/web"
)

type env struct {
	srv *httptest.Server
	c   *http.Client
	p   *Panel
	now *time.Time
}

func setup(t *testing.T) *env { t.Helper(); return setupWith(t, nil) }

// setupWith : setup, avec configure appelé avant l'enregistrement des routes (modules…).
func setupWith(t *testing.T, configure func(*Panel), serverOptions ...func(*web.Options)) *env {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	v, err := view.New("2.5.5")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	clock := func() time.Time { return now }
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st := session.NewStore(db)
	p := &Panel{DB: db, Sessions: st, Accounts: &account.Service{DB: db, Limiter: auth.NewLimiter(), Now: clock, Cipher: testCipher()},
		View: v, Log: log, TokenDir: t.TempDir(), Now: clock}
	// Jeton d'installation de la création du premier administrateur (audit AE-1).
	p.SetupTokenFile = filepath.Join(t.TempDir(), "setup_token")
	os.WriteFile(p.SetupTokenFile, []byte(testSetupToken+"\n"), 0o600)
	if configure != nil {
		configure(p)
	}
	o := web.Options{Log: log, Register: p.Register, Wrap: p.Handler}
	for _, f := range serverOptions {
		f(&o)
	}
	h := web.New(o)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &env{srv: srv, c: c, p: p, now: &now}
}

func (e *env) addUser(t *testing.T, name, pass, role string, mfa bool, secret string) int64 {
	t.Helper()
	h, _ := auth.HashPassword(pass)
	res, err := e.p.DB.Exec(`INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
		VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, 'Jane', 'Doe', ?, ?, ?, ?, ?, 1)`, name, name+"@example.test", h, role, mfa, secret)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

func (e *env) get(t *testing.T, path string) (*http.Response, string) {
	t.Helper()
	resp, err := e.c.Get(e.srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	checkPageCSP(t, path, resp, string(b))
	return resp, string(b)
}

// checkPageCSP : une page servie avec panel.ModernCSP est contrôlée par checkModernHTML ;
// une page qui charge le build Vite sans ce CSP est une erreur (G-038).
func checkPageCSP(t *testing.T, path string, resp *http.Response, body string) {
	t.Helper()
	modern := resp.Header.Get("Content-Security-Policy") == ModernCSP
	vite := strings.Contains(body, `src="/assets/build/main-`)
	if vite && !modern {
		t.Errorf("%s : page de la nouvelle interface servie sans le CSP strict", path)
	}
	if modern {
		checkModernHTML(t, path, body)
	}
}

func (e *env) post(t *testing.T, path string, v url.Values) *http.Response {
	t.Helper()
	resp, err := e.c.PostForm(e.srv.URL+path, v)
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp
}

var csrfRe = regexp.MustCompile(`name="_csrf_token"\s+value="([^"]+)"`)

func (e *env) login(t *testing.T, user, pass string) *http.Response {
	t.Helper()
	_, body := e.get(t, "/login")
	m := csrfRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("jeton CSRF absent de /login")
	}
	return e.post(t, "/login", url.Values{"userName": {user}, "password": {pass}, "_csrf_token": {m[1]}})
}

func TestEmptyDatabaseRedirectsToAdminCreation(t *testing.T) {
	e := setup(t)
	resp, _ := e.get(t, "/login")
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/admin/user/creation" {
		t.Fatalf("%d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestLoginFlowAndSitesList(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.p.DB.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'www.example.test', '', 'example', 0, '', 0, 0)`)

	// Page protégée sans session : redirection vers /login, puis retour après connexion.
	resp, _ := e.get(t, "/")
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/login" {
		t.Fatalf("accès anonyme : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	// Mauvais mot de passe : retour à /login avec le message.
	if r := e.login(t, "admin", "nope"); r.Header.Get("Location") != "/login" {
		t.Fatal("échec non redirigé")
	}
	if _, body := e.get(t, "/login"); !strings.Contains(body, "Invalid credentials.") {
		t.Fatal("message d'erreur absent")
	}
	// Jeton CSRF faux.
	if r := e.post(t, "/login", url.Values{"userName": {"admin"}, "password": {"admin123!"}, "_csrf_token": {"x"}}); r.Header.Get("Location") != "/login" {
		t.Fatal("CSRF ignoré")
	}
	if _, body := e.get(t, "/login"); !strings.Contains(body, "Invalid CSRF token.") {
		t.Fatal("message CSRF absent")
	}
	r := e.login(t, "admin", "admin123!")
	if r.StatusCode != 302 || r.Header.Get("Location") != "/" {
		t.Fatalf("connexion : %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	resp, body := e.get(t, "/")
	if resp.StatusCode != 200 || !strings.Contains(body, "www.example.test") || !strings.Contains(body, "Jane") {
		t.Fatalf("liste des sites : %d", resp.StatusCode)
	}
	// Déconnexion.
	e.get(t, "/logout")
	if resp, _ := e.get(t, "/"); resp.StatusCode != 302 {
		t.Fatal("session encore valide après déconnexion")
	}
}

func TestMFAFlow(t *testing.T) {
	e := setup(t)
	secret, _ := auth.NewTOTPSecret()
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, true, secret)
	if r := e.login(t, "admin", "admin123!"); r.Header.Get("Location") != "/login/mfa" {
		t.Fatalf("étape MFA absente : %s", r.Header.Get("Location"))
	}
	// Tant que le code n'est pas saisi, tout renvoie vers /login/mfa.
	if resp, _ := e.get(t, "/"); resp.Header.Get("Location") != "/login/mfa" {
		t.Fatalf("contournement MFA : %s", resp.Header.Get("Location"))
	}
	_, body := e.get(t, "/login/mfa")
	tok := regexp.MustCompile(`name="login_mfa\[_token\]" value="([^"]+)"`).FindStringSubmatch(body)
	if tok == nil {
		t.Fatal("jeton du formulaire MFA absent")
	}
	code, _ := auth.TOTPCode(secret, auth.TimeSlice(*e.now))
	r := e.post(t, "/login/mfa", url.Values{"login_mfa[mfaCode]": {code}, "login_mfa[_token]": {tok[1]}})
	if r.Header.Get("Location") != "/" {
		t.Fatalf("validation MFA : %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if resp, _ := e.get(t, "/"); resp.StatusCode != 200 {
		t.Fatal("accès refusé après MFA")
	}
}

func TestAdminAreaRequiresAdmin(t *testing.T) {
	e := setup(t)
	e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "bob", "bob12345!")
	resp, _ := e.get(t, "/admin/users")
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/" {
		t.Fatalf("zone admin : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestAutologin(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	token := "abcdefghijklmnop1234"
	write := func(exp int64) {
		os.WriteFile(filepath.Join(e.p.TokenDir, ".token_"+token), []byte(`{"userName":"admin","expiration":`+itoa(exp)+`}`), 0o600)
	}
	write(e.now.Add(-time.Minute).Unix())
	if resp, body := e.get(t, "/autologin?token="+token); resp.StatusCode != 401 || !strings.Contains(body, "Token expired") {
		t.Fatalf("jeton expiré : %d %s", resp.StatusCode, body)
	}
	write(e.now.Add(time.Minute).Unix())
	if resp, _ := e.get(t, "/autologin?token="+token); resp.Header.Get("Location") != "/" {
		t.Fatalf("autologin : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if _, err := os.Stat(filepath.Join(e.p.TokenDir, ".token_"+token)); err == nil {
		t.Fatal("jeton non supprimé")
	}
	if resp, body := e.get(t, "/autologin?token="+token); resp.StatusCode != 401 || !strings.Contains(body, "Token file not found") {
		t.Fatal("jeton réutilisable")
	}
	if resp, _ := e.get(t, "/autologin?token=../../etc/passwd"); resp.StatusCode != 401 {
		t.Fatal("jeton invalide accepté")
	}
}

func TestLocaleCookieAndChange(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	resp, body := e.get(t, "/login?locale=fr")
	if !strings.Contains(body, "Se connecter") {
		t.Fatal("locale fr non appliquée")
	}
	var c *http.Cookie
	for _, k := range resp.Cookies() {
		if k.Name == "locale" {
			c = k
		}
	}
	if c == nil || c.Value != "fr" || !c.HttpOnly {
		t.Fatalf("cookie locale : %+v", c)
	}
	if _, body := e.get(t, "/login"); !strings.Contains(body, "Se connecter") {
		t.Fatal("cookie locale non relu")
	}
	if _, body := e.get(t, "/login?locale=xx"); !strings.Contains(body, "Se connecter") {
		t.Fatal("locale hors liste blanche acceptée")
	}
}

func TestSafeTarget(t *testing.T) {
	for in, want := range map[string]string{"/site/a.com": "/site/a.com", "//evil.com/x": "/", "https://evil.com": "/", "": "/", "javascript:x": "/"} {
		if got := safeTarget(in); got != want {
			t.Errorf("%q : %q", in, got)
		}
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

func TestFirstAdminCreation(t *testing.T) {
	e := setup(t)
	resp, body := e.get(t, "/admin/user/creation")
	if resp.StatusCode != 200 || !strings.Contains(body, `id="user_admin_user_creation_userName"`) || !strings.Contains(body, `selected="selected">Europe/Berlin</option>`) {
		t.Fatalf("page de création : %d", resp.StatusCode)
	}
	tok := regexp.MustCompile(`name="user_admin_user_creation\[_token\]" value="([^"]+)"`).FindStringSubmatch(body)[1]
	tz := regexp.MustCompile(`<option value="(\d+)" selected="selected">Europe/Berlin`).FindStringSubmatch(body)[1]
	form := func(user, email, pass string) url.Values {
		return url.Values{
			"user_admin_user_creation[setupToken]": {testSetupToken},
			"user_admin_user_creation[userName]":   {user}, "user_admin_user_creation[email]": {email},
			"user_admin_user_creation[firstName]": {"jane"}, "user_admin_user_creation[lastName]": {"doe"},
			"user_admin_user_creation[plainPassword]": {pass}, "user_admin_user_creation[timezone]": {tz},
			"user_admin_user_creation[_token]": {tok},
		}
	}
	// Erreurs de validation : page réaffichée avec les messages de validation.
	resp2, err := e.c.PostForm(e.srv.URL+"/admin/user/creation", form("1bad", "not-an-email", "short"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	for _, want := range []string{"This value is not valid.", "This value is not a valid email address.", "This value is too short. It should have 8 characters or more."} {
		if !strings.Contains(string(b), want) {
			t.Errorf("message absent : %q", want)
		}
	}
	// Envoi valide : utilisateur créé (minuscules, majuscule initiale), retour à /login.
	if r := e.post(t, "/admin/user/creation", form("Admin", "admin@example.test", "admin123!")); r.Header.Get("Location") != "/login" {
		t.Fatalf("création : %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	var name, first, role string
	e.p.DB.QueryRow(`SELECT user_name, first_name, role FROM user`).Scan(&name, &first, &role)
	if name != "admin" || first != "Jane" || role != "ROLE_ADMIN" {
		t.Fatalf("utilisateur : %s %s %s", name, first, role)
	}
	if _, err := os.Stat(e.p.SetupTokenFile); !os.IsNotExist(err) {
		t.Fatal("jeton d'installation conservé après la création")
	}
	// La page n'est plus accessible ensuite.
	if resp, _ := e.get(t, "/admin/user/creation"); resp.Header.Get("Location") != "/login" {
		t.Fatal("création d'un second admin possible")
	}
	if r := e.login(t, "admin", "admin123!"); r.Header.Get("Location") != "/" {
		t.Fatal("connexion du nouvel admin impossible")
	}
}

// testSetupToken : jeton d'installation des essais.
const testSetupToken = "0123456789abcdef0123456789abcdef"

// TestFirstAdminCreationRequiresSetupToken : sans le jeton d'installation (absent, faux, ou
// fichier manquant), le premier administrateur n'est pas créé (audit AE-1).
func TestFirstAdminCreationRequiresSetupToken(t *testing.T) {
	e := setup(t)
	_, body := e.get(t, "/admin/user/creation")
	tok := regexp.MustCompile(`name="user_admin_user_creation\[_token\]" value="([^"]+)"`).FindStringSubmatch(body)[1]
	tz := regexp.MustCompile(`<option value="(\d+)" selected="selected">Europe/Berlin`).FindStringSubmatch(body)[1]
	try := func(setupToken string) string {
		t.Helper()
		v := url.Values{
			"user_admin_user_creation[userName]": {"admin"}, "user_admin_user_creation[email]": {"admin@example.test"},
			"user_admin_user_creation[firstName]": {"jane"}, "user_admin_user_creation[lastName]": {"doe"},
			"user_admin_user_creation[plainPassword]": {"admin123!"}, "user_admin_user_creation[timezone]": {tz},
			"user_admin_user_creation[_token]": {tok}, "user_admin_user_creation[setupToken]": {setupToken},
		}
		resp, err := e.c.PostForm(e.srv.URL+"/admin/user/creation", v)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return string(b)
	}
	for _, bad := range []string{"", "faux", testSetupToken[:16]} {
		if body := try(bad); !strings.Contains(body, "Invalid setup token.") {
			t.Errorf("jeton %q : message absent", bad)
		}
	}
	os.Remove(e.p.SetupTokenFile)
	if body := try(testSetupToken); !strings.Contains(body, "Invalid setup token.") {
		t.Error("création acceptée sans fichier de jeton")
	}
	var n int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM user`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d utilisateur(s) créé(s) sans jeton valide", n)
	}
}

// TestSetupTokenFieldFromLink : le champ du jeton est rempli par le lien de l'installation
// (« #setup=<jeton> », comportement data-fill-from-hash du front, G-048) et garde sa valeur
// quand le formulaire revient avec une erreur (un champ mot de passe reviendrait vide).
func TestSetupTokenFieldFromLink(t *testing.T) {
	e := setup(t)
	_, body := e.get(t, "/admin/user/creation")
	field := regexp.MustCompile(`<input[^>]*id="user_admin_user_creation_setupToken"[^>]*>`).FindString(body)
	if !strings.Contains(field, `type="text"`) || !strings.Contains(field, `data-fill-from-hash="setup"`) || !strings.Contains(field, `autocomplete="off"`) {
		t.Fatalf("champ du jeton : %s", field)
	}
	tok := regexp.MustCompile(`name="user_admin_user_creation\[_token\]" value="([^"]+)"`).FindStringSubmatch(body)[1]
	resp, err := e.c.PostForm(e.srv.URL+"/admin/user/creation", url.Values{
		"user_admin_user_creation[setupToken]": {testSetupToken}, "user_admin_user_creation[userName]": {"admin"},
		"user_admin_user_creation[email]": {"admin@example.test"}, "user_admin_user_creation[firstName]": {"jane"},
		"user_admin_user_creation[lastName]": {"doe"}, "user_admin_user_creation[plainPassword]": {"short"},
		"user_admin_user_creation[_token]": {tok},
	})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), "This value is too short.") {
		t.Fatalf("erreur attendue (mot de passe court) : %d", resp.StatusCode)
	}
	field = regexp.MustCompile(`<input[^>]*id="user_admin_user_creation_setupToken"[^>]*>`).FindString(string(b))
	if !strings.Contains(field, `value="`+testSetupToken+`"`) {
		t.Errorf("jeton perdu après l'erreur : %s", field)
	}
	if strings.Contains(string(b), `value="short"`) {
		t.Error("mot de passe réaffiché")
	}
}

// Connexion bloquée en russe : une seule forme plurielle du message (choisie par %count%),
// pas les trois formes séparées par « | » du catalogue « security » (G-070).
func TestLoginThrottledPluralForm(t *testing.T) {
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.get(t, "/login?locale=ru")
	for i := 0; i < 6; i++ {
		e.login(t, "admin", "nope")
	}
	_, body := e.get(t, "/login")
	if !strings.Contains(body, "повторите попытку через 15 минут.") || strings.Contains(body, "минуту.|") {
		t.Fatalf("message de blocage : %s", body)
	}
}

// testCipher : chiffreur des essais (secret applicatif fixe).
func testCipher() *secret.Cipher {
	c, _ := secret.New([]byte("app-secret"))
	return c
}

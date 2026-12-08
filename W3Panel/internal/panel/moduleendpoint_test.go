package panel

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"w3panel/internal/account"
	"w3panel/internal/auth"
	"w3panel/internal/module"
)

// endpointModule : module d'essai à point d'entrée public (todo_module-mcp.md, lot M0) ; seul le
// nom « mcp » est permis. Son point d'entrée répond « mcp » et rend le cookie reçu, s'il y en a.
type endpointModule struct{ host module.EndpointHost }

func (m *endpointModule) Name() string                       { return "mcp" }
func (m *endpointModule) Title() string                      { return "MCP" }
func (m *endpointModule) Description() string                { return "Module d'essai." }
func (m *endpointModule) Requirements() []module.Requirement { return nil }
func (m *endpointModule) Migrations() []module.Migration     { return nil }
func (m *endpointModule) SiteTabs() []module.Tab {
	return []module.Tab{{Key: "mcp", Label: "MCP Access", Icon: "activity", Page: "mcp"}}
}
func (m *endpointModule) Endpoint(h module.EndpointHost) http.Handler {
	m.host = h
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "mcp %s cookies=%d", r.Method, len(r.Cookies()))
	})
}

func endpointEnv(t *testing.T) (*env, *endpointModule) {
	t.Helper()
	m := &endpointModule{}
	reg := &module.Registry{}
	if err := reg.Add(m); err != nil {
		t.Fatal(err)
	}
	return setupWith(t, func(p *Panel) { p.Modules = reg }), m
}

// do : requête sans le client à cookies (un client MCP n'en a pas).
func (e *env) do(t *testing.T, method, path string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(method, e.srv.URL+path, strings.NewReader(`{}`))
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(b)
}

// Lot M0 du module MCP : /mcp, et elle seule, est servie hors de la session, de la connexion et
// de l'authentification HTTP du panneau ; module désactivé, 404 ; aucun cookie de session posé.
func TestModuleEndpointOutsideSession(t *testing.T) {
	e, _ := endpointEnv(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")

	for _, method := range []string{"GET", "POST"} {
		resp, _ := e.do(t, method, "/mcp")
		if resp.StatusCode != http.StatusNotFound || resp.Header.Get("Set-Cookie") != "" {
			t.Fatalf("module désactivé, %s /mcp : %d, cookie %q", method, resp.StatusCode, resp.Header.Get("Set-Cookie"))
		}
	}
	if _, err := e.p.moduleManager().Enable(t.Context(), "mcp"); err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"GET", "POST", "DELETE"} {
		resp, body := e.do(t, method, "/mcp")
		if resp.StatusCode != 200 || body != "mcp "+method+" cookies=0" || resp.Header.Get("Set-Cookie") != "" {
			t.Fatalf("%s /mcp : %d %q, cookie %q", method, resp.StatusCode, body, resp.Header.Get("Set-Cookie"))
		}
		// En-têtes communs du serveur toujours posés.
		if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("%s /mcp : en-têtes de sécurité absents", method)
		}
	}
	// Rien d'autre n'échappe à la connexion : ni sous /mcp, ni à côté, ni en majuscules.
	for _, path := range []string{"/mcp/", "/mcp/x", "/mcpx", "/MCP", "/mcp/../admin", "/site/www.example.test/mcp"} {
		resp, _ := e.do(t, "POST", path)
		if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/login" {
			t.Errorf("POST %s sans connexion : %d %q", path, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	// Authentification HTTP du panneau active : /mcp reste servie (le client n'envoie que son
	// jeton), le reste non.
	cred := filepath.Join(t.TempDir(), "credentials")
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret"), 4)
	os.WriteFile(cred, []byte("admin:"+string(hash)), 0o640)
	e.p.BasicAuth = &BasicAuthGuard{File: cred, Limiter: auth.NewLimiter()}
	h := e.p.Handler(http.NotFoundHandler())
	e.p.BasicAuth = nil
	for path, want := range map[string]int{"/mcp": 200, "/mcp/": 401, "/": 401, "/mcpx": 401} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", path, nil))
		if w.Code != want {
			t.Errorf("authentification HTTP, %s : %d, attendu %d", path, w.Code, want)
		}
	}
}

// Lot M0 du module MCP : EndpointHost.Access relit tout à chaque appel (compte, accès au site,
// activation, case du module pour le site) ; Audit écrit au nom du compte.
func TestModuleEndpointAccess(t *testing.T) {
	e, m := endpointEnv(t)
	siteID := e.seedSite(t)
	admin := e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	client := e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "QRSTUVWXYZ234567")
	ctx := t.Context()
	if m.host == nil {
		t.Fatal("point d'entrée non construit")
	}
	check := func(label string, user, site int64, want bool) {
		t.Helper()
		ref, u, ok, err := m.host.Access(ctx, user, site)
		if err != nil || ok != want {
			t.Fatalf("%s : ok=%v err=%v, attendu %v", label, ok, err, want)
		}
		if ok && (ref.ID != site || ref.Domain != "www.example.test" || ref.User != "example" || u.ID != user) {
			t.Fatalf("%s : %+v %+v", label, ref, u)
		}
	}
	check("module désactivé", admin, siteID, false)
	if _, err := e.p.moduleManager().Enable(ctx, "mcp"); err != nil {
		t.Fatal(err)
	}
	check("site non coché", admin, siteID, false)
	if err := module.SetSiteAllowed(ctx, e.p.DB, "mcp", siteID, true, e.p.Now()); err != nil {
		t.Fatal(err)
	}
	check("administrateur", admin, siteID, true)
	check("client sans le site", client, siteID, false)
	check("site inconnu", admin, siteID+100, false)
	check("compte inconnu", client+100, siteID, false)
	e.p.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, client, siteID)
	check("client avec le site", client, siteID, true)
	e.p.DB.Exec(`UPDATE user SET status = 0 WHERE id = ?`, client)
	check("client désactivé", client, siteID, false)
	if err := module.SetSiteAllowed(ctx, e.p.DB, "mcp", siteID, false, e.p.Now()); err != nil {
		t.Fatal(err)
	}
	check("site décoché", admin, siteID, false)
	if err := module.SetSiteAllowed(ctx, e.p.DB, "mcp", siteID, true, e.p.Now()); err != nil {
		t.Fatal(err)
	}
	if err := e.p.moduleManager().Disable(ctx, "mcp"); err != nil {
		t.Fatal(err)
	}
	check("module désactivé ensuite", admin, siteID, false)

	r := httptest.NewRequest("POST", "/mcp", nil)
	m.host.Audit(r, module.UserRef{ID: admin, Name: "admin", Role: account.RoleAdmin}, "MCP_TEST", map[string]any{"site": strconv.FormatInt(siteID, 10)})
	var user, role string
	if err := e.p.DB.QueryRow(`SELECT user_name, user_role FROM event WHERE event_name = 'MCP_TEST'`).Scan(&user, &role); err != nil || user != "admin" || role != account.RoleAdmin {
		t.Fatalf("journal d'audit : %q %q %v", user, role, err)
	}
}

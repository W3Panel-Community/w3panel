package panel

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"w3panel/internal/account"
	"w3panel/internal/auth"
)

// Documentation de l'API sur le port du panneau (G-172) : Swagger UI et spécification sous
// /api/docs/, sans que le service de l'API tourne. Publique depuis G-174 : servie sans session,
// à tout rôle, et avant l'authentification HTTP du panneau.
func TestAPIDocsOnPanel(t *testing.T) {
	e := setup(t)
	e.p.APIListen = ":8444"
	e.p.Version = "9.9.9"
	e.addUser(t, "alice", "alice123!x", account.RoleUser, false, "QRSTUVWXYZABCDEF")
	paths := []string{"/api/docs/", "/api/docs/init.js", "/api/docs/swagger-ui.css", "/api/docs/swagger-ui-bundle.js", "/api/docs/swagger-ui-standalone-preset.js", "/api/docs/openapi.json"}
	// Sans session puis avec le rôle Utilisateur : tout est servi, sans retour à la connexion.
	for _, who := range []string{"sans session", "Utilisateur"} {
		if who == "Utilisateur" {
			e.login(t, "alice", "alice123!x")
		}
		for _, path := range paths {
			if resp, body := e.get(t, path); resp.StatusCode != 200 || len(body) < 100 {
				t.Errorf("%s, %s : %d", who, path, resp.StatusCode)
			}
		}
	}
	// Autre méthode que GET : refusée, rien n'atteint le panneau.
	if resp, err := e.c.Post(e.srv.URL+"/api/docs/", "text/plain", strings.NewReader("x")); err != nil || resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "GET, HEAD" {
		t.Errorf("POST /api/docs/ : %v %v", resp, err)
	}
	// Authentification HTTP du panneau active : la documentation reste libre, le reste non.
	cred := filepath.Join(t.TempDir(), "credentials")
	hash, _ := bcrypt.GenerateFromPassword([]byte("secret"), 4)
	os.WriteFile(cred, []byte("admin:"+string(hash)), 0o640)
	e.p.BasicAuth = &BasicAuthGuard{File: cred, Limiter: auth.NewLimiter()}
	h := e.p.Handler(http.NotFoundHandler())
	e.p.BasicAuth = nil
	for path, want := range map[string]int{"/api/docs/": 200, "/api/docs/openapi.json": 200, "/api/docs": http.StatusMovedPermanently, "/": 401, "/api/docsx": 401} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != want {
			t.Errorf("authentification HTTP, %s : %d, attendu %d", path, w.Code, want)
		}
	}
	// Page, script, styles, spécification.
	if resp, _ := e.get(t, "/api/docs"); resp.StatusCode != http.StatusMovedPermanently || resp.Header.Get("Location") != "/api/docs/" {
		t.Errorf("/api/docs : %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, body := e.get(t, "/api/docs/")
	if resp.StatusCode != 200 || !strings.Contains(body, `<script src="init.js">`) || !strings.Contains(resp.Header.Get("Content-Type"), "text/html") ||
		!strings.Contains(resp.Header.Get("Content-Security-Policy"), "script-src 'self'") {
		t.Fatalf("page : %d %v", resp.StatusCode, resp.Header)
	}
	if _, js := e.get(t, "/api/docs/init.js"); !strings.Contains(js, `specURL = "/api/docs/openapi.json"`) || !strings.Contains(js, `meURL = "/api/v1/users/me"`) || !strings.Contains(js, "SwaggerUIBundle") {
		t.Errorf("init.js : %s", js)
	}
	for _, f := range []string{"swagger-ui.css", "swagger-ui-bundle.js", "swagger-ui-standalone-preset.js"} {
		if r, b := e.get(t, "/api/docs/"+f); r.StatusCode != 200 || len(b) < 10000 {
			t.Errorf("%s : %d, %d octets", f, r.StatusCode, len(b))
		}
	}
	// Spécification : celle de la table des routes, version du panneau, serveur d'essai = l'API sur son port.
	resp, body = e.get(t, "/api/docs/openapi.json")
	var spec struct {
		OpenAPI string
		Info    struct{ Title, Version string }
		Servers []struct{ URL string }
		Paths   map[string]map[string]any
	}
	if err := json.Unmarshal([]byte(body), &spec); err != nil {
		t.Fatalf("%v : %.200s", err, body)
	}
	n := 0
	for _, ops := range spec.Paths {
		n += len(ops)
	}
	host := strings.TrimPrefix(e.srv.URL, "http://")
	host = host[:strings.LastIndex(host, ":")]
	if resp.StatusCode != 200 || spec.OpenAPI != "3.1.0" || spec.Info.Version != "9.9.9" || n < 90 || len(spec.Servers) != 1 || spec.Servers[0].URL != "https://"+host+":8444" ||
		spec.Paths["/api/v1/host/info"] == nil || spec.Paths["/api/v1/sites/{site}/accounts"] == nil || !strings.Contains(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("spécification : %d, %d opérations, %+v", resp.StatusCode, n, spec.Servers)
	}
	// Chaque requête part d'une copie : la version et le serveur ne se mélangent pas d'une requête à l'autre.
	e.p.Version = "9.9.10"
	_, body = e.get(t, "/api/docs/openapi.json")
	if !strings.Contains(body, `"version":"9.9.10"`) {
		t.Errorf("version non relue : %.120s", body)
	}
	// Chemin inconnu sous /api/docs/ : 404 de l'API, pas la page.
	if r, b := e.get(t, "/api/docs/inconnu"); r.StatusCode != 404 || strings.Contains(b, "swagger-ui") {
		t.Errorf("chemin inconnu : %d", r.StatusCode)
	}
	// Panneau sans service d'API configuré : spécification sans serveur imposé (adresse relative).
	e.p.APIListen = ""
	_, body = e.get(t, "/api/docs/openapi.json")
	var bare struct{ Servers []struct{ URL string } }
	json.Unmarshal([]byte(body), &bare)
	if len(bare.Servers) != 1 || bare.Servers[0].URL != "/" {
		t.Errorf("sans adresse d'API : %+v", bare.Servers)
	}
	_ = io.Discard
}

package routes

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"w3panel/internal/account"

	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/system"
)

func TestVhostTemplates(t *testing.T) {
	e := newEnv(t)
	body, _ := json.Marshal(NewVhostTemplate{Name: "My-App", Content: "# {\"rootDirectory\":\"/public/\",\"phpVersion\":\"8.3\"}\nserver { {{server_name}} {{root}} }\n"})
	var det VhostTemplateDetail
	r := httptest.NewRequest("POST", "https://api.test/api/v1/host/vhost-templates", strings.NewReader(string(body)))
	r.Header.Set("Authorization", "Bearer "+e.admin)
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	var created struct{ Data VhostTemplateDetail }
	json.Unmarshal(w.Body.Bytes(), &created)
	det = created.Data
	if w.Code != 201 || w.Header().Get("Location") != "/api/v1/host/vhost-templates/My-App" {
		t.Fatalf("%d %s (Location %q)", w.Code, w.Body.String(), w.Header().Get("Location"))
	}
	if det.Name != "My-App" || det.Type != "custom" || det.RootDirectory != "public" || det.PHPVersion != "8.3" || det.Template != "server { {{server_name}} {{root}} }" {
		t.Fatalf("%+v", det)
	}
	if status, env := e.call("POST", "/api/v1/host/vhost-templates", e.admin, string(body)); status != 409 || errCode(env) != "VHOST_TEMPLATE_EXISTS" {
		t.Fatalf("%d %s", status, env["error"])
	}
	var list []VhostTemplate
	// Lecture sous host:read ; écriture sous vhosts:write seulement (directives nginx libres),
	// jamais sous host:write.
	e.data("GET", "/api/v1/host/vhost-templates", e.token(apikey.ScopeHostRead), "", 200, &list)
	found := false
	for _, v := range list {
		found = found || v.Name == "My-App"
	}
	if !found {
		t.Fatalf("%+v", list)
	}
	for _, c := range [][3]string{{"POST", "/api/v1/host/vhost-templates", `{"name":"Autre","content":"server { }"}`}, {"DELETE", "/api/v1/host/vhost-templates/My-App?confirm=My-App", ""}} {
		if status, env := e.call(c[0], c[1], e.token(apikey.ScopeHostWrite), c[2]); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
			t.Errorf("%s %s sous host:write : %d %s", c[0], c[1], status, env["error"])
		}
	}
	// Import des modèles livrés avec W3Panel (audit de l'API, API-8) : source, sans nom ni contenu.
	// Dossier des modèles absent : 409, pas une erreur interne.
	if status, env := e.call("POST", "/api/v1/host/vhost-templates", e.admin, `{"source":"system"}`); status != 409 || errCode(env) != "VHOST_TEMPLATES_UNAVAILABLE" {
		t.Fatalf("sans modèles livrés : %d %s", status, env["error"])
	}
	dir := e.deps.Cfg.App.TemplatesDir()
	write := func(app, name string) {
		os.MkdirAll(filepath.Join(dir, app), 0o755)
		os.WriteFile(filepath.Join(dir, app, name), []byte("server { {{server_name}} {{root}} }\n"), 0o644)
	}
	// Un modèle livré du nom d'un modèle personnalisé : 409, rien n'est importé ni retiré.
	write("livre", "Livre")
	write("conflit", "My-App")
	if status, env := e.call("POST", "/api/v1/host/vhost-templates", e.admin, `{"source":"system"}`); status != 409 || errCode(env) != "VHOST_TEMPLATE_EXISTS" {
		t.Fatalf("conflit avec un modèle personnalisé : %d %s", status, env["error"])
	}
	e.data("GET", "/api/v1/host/vhost-templates/Static", e.admin, "", 200, nil)
	if status, _ := e.call("GET", "/api/v1/host/vhost-templates/Livre", e.admin, ""); status != 404 {
		t.Fatalf("modèle importé malgré le conflit : %d", status)
	}
	os.RemoveAll(filepath.Join(dir, "conflit"))
	// AX-14 : nom obligatoire et sûr, contenu refusé en 422 sur le champ content.
	tpl := `server { {{server_name}} {{root}} }`
	for body, field := range map[string]string{`{"source":"ailleurs"}`: "source", `{"source":"system","name":"X"}`: "name",
		`{"content":"` + tpl + `"}`: "name", `{"name":"a/b c","content":"` + tpl + `"}`: "name", `{"name":"-x","content":"` + tpl + `"}`: "name",
		`{"name":"sans-jeton","content":"server { }"}`: "content", `{"name":"vide","content":"  "}`: "content"} {
		if status, env := e.call("POST", "/api/v1/host/vhost-templates", e.admin, body); status != 422 || len(errFields(env)[field]) == 0 {
			t.Errorf("%s : %d %s", body, status, env["error"])
		}
	}
	var imp ImportResult
	e.data("POST", "/api/v1/host/vhost-templates", e.token(apikey.ScopeVhostsWrite), `{"source":"system"}`, 200, &imp)
	if imp.Imported != 1 {
		t.Fatalf("%+v", imp)
	}
	e.data("GET", "/api/v1/host/vhost-templates/Livre", e.admin, "", 200, &det)
	if det.Name != "Livre" || det.Type != "system" {
		t.Fatalf("modèle importé : %+v", det)
	}
	// Les modèles système d'avant sont remplacés ; le modèle personnalisé reste.
	if status, _ := e.call("GET", "/api/v1/host/vhost-templates/Static", e.admin, ""); status != 404 {
		t.Fatalf("ancien modèle système gardé : %d", status)
	}
	e.data("GET", "/api/v1/host/vhost-templates/My-App", e.admin, "", 200, nil)
	e.data("DELETE", "/api/v1/host/vhost-templates/My-App?confirm=My-App", e.token(apikey.ScopeVhostsWrite), "", 204, nil)
	if status, env := e.call("GET", "/api/v1/host/vhost-templates/My-App", e.admin, ""); status != 404 || errCode(env) != "VHOST_TEMPLATE_NOT_FOUND" {
		t.Fatalf("%d %s", status, env["error"])
	}
	if status, _ := e.call("POST", "/api/v1/vhost-templates/import", e.admin, ""); status != 404 {
		t.Fatalf("ancienne adresse de l'import : %d", status)
	}
}

func TestSiteVhostEdit(t *testing.T) {
	e := newEnv(t)
	var j jobs.Job
	e.data("POST", "/api/v1/sites", e.admin, staticBody, 202, &j)
	e.waitJob(j.ID)
	var v SiteVhost
	e.data("GET", "/api/v1/sites/www.example.test/vhost", e.admin, "", 200, &v)
	if !strings.Contains(v.Rendered, "www.example.test") || v.Template == "" {
		t.Fatalf("%+v", v)
	}
	// G-215 : le gestionnaire de sites écrit le vhost librement, comme l'administrateur et comme
	// dans le panneau (plus de liste blanche) ; le rôle Utilisateur reste refusé.
	for _, u := range [][2]string{{"marc", account.RoleSiteManager}, {"alice", account.RoleUser}} {
		if _, err := e.panel.Exec(`INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
			VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, 'A', 'B', ?, 'x', ?, 0, ?, 1)`, u[0], u[0]+"@example.test", u[1], "SECRET"+u[0]); err != nil {
			t.Fatal(err)
		}
	}
	e.panel.Exec(`INSERT INTO user_sites (user_id, site_id) SELECT u.id, s.id FROM user u, site s WHERE u.user_name = 'alice' AND s.domain_name = 'www.example.test'`)
	free := `{"template":"server {\n  {{server_name}}\n  location /x/ { alias /etc/; }\n}"}`
	var saved SiteVhost
	e.data("PUT", "/api/v1/sites/www.example.test/vhost", e.userToken("marc"), free, 200, &saved)
	if !strings.Contains(saved.Template, "alias /etc/;") {
		t.Fatalf("vhost libre du gestionnaire : %+v", saved)
	}
	if status, env := e.call("PUT", "/api/v1/sites/www.example.test/vhost", e.userToken("alice"), free); status != 403 || errCode(env) != "INSUFFICIENT_ROLE" {
		t.Fatalf("vhost écrit par le rôle Utilisateur : %d %s", status, env["error"])
	}
	// Lecture sous sites:read ; écriture sous vhosts:write seulement (équivaut à root), jamais
	// sous sites:write. L'ancienne adresse n'existe plus.
	e.data("GET", "/api/v1/sites/www.example.test/vhost", e.token(apikey.ScopeSitesRead), "", 200, nil)
	if status, env := e.call("PUT", "/api/v1/sites/www.example.test/vhost", e.token(apikey.ScopeSitesWrite), `{"template":"server { }"}`); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
		t.Fatalf("vhost écrit sous sites:write : %d %s", status, env["error"])
	}
	if status, _ := e.call("GET", "/api/v1/sites/www.example.test/nginx", e.admin, ""); status != 404 {
		t.Fatalf("ancienne adresse du vhost : %d", status)
	}
	// disable_symlinks : refus avant toute écriture.
	before := len(e.fake.Snapshot())
	if status, env := e.call("PUT", "/api/v1/sites/www.example.test/vhost", e.admin, `{"template":"server { disable_symlinks off; }"}`); status != 422 || errCode(env) != "INVALID_VHOST" {
		t.Fatalf("%d %s", status, env["error"])
	}
	if len(e.fake.Snapshot()) != before {
		t.Fatal("écriture malgré le refus")
	}
	// nginx -t refuse : 422 avec le message de nginx, ancien modèle conservé en base.
	e.fake.Responses = map[string]system.FakeResponse{system.NginxTest().Name: {Err: &system.Error{Name: system.NginxTest().Name, Code: 1, Stderr: "unknown directive \"oops\""}}}
	status, env := e.call("PUT", "/api/v1/sites/www.example.test/vhost", e.admin, `{"template":"server { oops; {{server_name}} }"}`)
	if status != 422 || errCode(env) != "INVALID_VHOST" || !strings.Contains(string(env["error"]), "oops") {
		t.Fatalf("%d %s", status, env["error"])
	}
	var after SiteVhost
	e.data("GET", "/api/v1/sites/www.example.test/vhost", e.admin, "", 200, &after)
	if after.Template != saved.Template { // dernier modèle accepté : celui du gestionnaire
		t.Fatal("modèle changé malgré le refus de nginx")
	}
	// Accepté : enregistré et rendu.
	e.fake.Responses = nil
	e.data("PUT", "/api/v1/sites/www.example.test/vhost", e.admin, `{"template":"server { # perso\n{{server_name}} }"}`, 200, &after)
	if !strings.Contains(after.Template, "# perso") || !strings.Contains(after.Rendered, "www.example.test") || countEvents(e, "SITE_VHOST_UPDATE") != 1 { // événements de la clé administrateur seulement
		t.Fatalf("%+v", after)
	}
}

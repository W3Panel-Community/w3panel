package routes

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"w3panel/internal/api/apikey"
	"w3panel/internal/system"
)

// protectEnv : deux sites (shop, blog), alice rattachée au premier ; le vhost de shop porte
// {{settings}}, celui de blog non (vhost modifié à la main).
func protectEnv(t *testing.T) *testEnv {
	t.Helper()
	e := accessEnv(t)
	if _, err := e.panel.Exec(`UPDATE site SET type = 'static', vhost_template = ? WHERE domain_name = 'shop.example.test'`,
		"server {\n  listen 443 ssl http2;\n{{server_name}}\n{{settings}}\n}\n"); err != nil {
		t.Fatal(err)
	}
	e.panel.Exec(`UPDATE site SET type = 'static' WHERE domain_name = 'blog.example.test'`)
	e.fake.Responses = map[string]system.FakeResponse{"pare-feu applicatif : status": {Result: system.Result{Stdout: []byte("loaded nginx=1.30.6 modsecurity=3.0.17 crs=4.25.2\n")}}}
	return e
}

// Protection d'un site (docs/doc_api.md ; G-166) : authentification HTTP, limite des
// tentatives de connexion, accès réservé à Cloudflare ; rubriques contrôlées toutes avant que
// la première soit appliquée.
func TestSiteSecurity(t *testing.T) {
	e := protectEnv(t)
	path := "/api/v1/sites/shop.example.test/security"
	var sec SiteSecurity
	status, env := e.call("GET", path, e.token(apikey.ScopeSitesRead), "")
	json.Unmarshal(env["data"], &sec)
	if status != 200 || sec.BasicAuth.Enabled || sec.BasicAuth.PasswordSet || sec.LoginLimit.Enabled || sec.LoginLimit.PerMinute != 5 || sec.CloudflareOnly ||
		!strings.Contains(string(env["data"]), `"allowedIps":[]`) {
		t.Fatalf("%d %s", status, env["data"])
	}
	// Refus avant toute écriture : rien à modifier ; une rubrique refusée empêche aussi l'autre.
	before := len(e.fake.Snapshot())
	if status, env := e.call("PATCH", path, e.admin, `{}`); status != 422 || errCode(env) != "VALIDATION_FAILED" {
		t.Fatalf("%d %s", status, env["error"])
	}
	status, env = e.call("PATCH", path, e.admin, `{"basicAuth":{"enabled":true,"userName":"client","password":"un-mot-de-passe-long"},"loginLimit":{"enabled":true,"path":"pas un chemin","perMinute":0},"cloudflareOnly":true}`)
	if f := errFields(env); status != 422 || len(f["loginLimit.path"]) == 0 || len(f["loginLimit.perMinute"]) == 0 || len(f["basicAuth.userName"]) != 0 {
		t.Fatalf("%d %s", status, env["error"])
	}
	for field, in := range map[string]string{
		"basicAuth.userName":   `{"basicAuth":{"enabled":true,"userName":"a b","password":"un-mot-de-passe-long"}}`,
		"basicAuth.password":   `{"basicAuth":{"enabled":true,"userName":"client"}}`,
		"basicAuth.allowedIps": `{"basicAuth":{"allowedIps":["203.0.113.1","pas une adresse"]}}`,
		"loginLimit.path":      `{"loginLimit":{"enabled":true}}`,
	} {
		if status, env := e.call("PATCH", path, e.admin, in); status != 422 || len(errFields(env)[field]) == 0 {
			t.Errorf("%s : %d %s", in, status, env["error"])
		}
	}
	if status, env := e.call("PATCH", path, e.admin, `{"basicAuth":{"allowedIps":["203.0.113.1,203.0.113.2"]}}`); status != 422 || len(errFields(env)["basicAuth.allowedIps"]) == 0 {
		t.Errorf("deux adresses dans un élément : %d %s", status, env["error"])
	}
	// AX-21 : 200 adresses au plus.
	ips := make([]string, maxBasicAuthIPs+1)
	for i := range ips {
		ips[i] = fmt.Sprintf("10.0.%d.%d", i/250, i%250+1)
	}
	tooMany, _ := json.Marshal(map[string]any{"basicAuth": map[string]any{"allowedIps": ips}})
	if status, env := e.call("PATCH", path, e.admin, string(tooMany)); status != 422 || len(errFields(env)["basicAuth.allowedIps"]) == 0 {
		t.Errorf("trop d'adresses : %d %s", status, env["error"])
	}
	if n := len(e.fake.Snapshot()) - before; n != 0 {
		t.Fatalf("%d commandes pour des saisies refusées :\n%s", n, cmdLines(e.fake, before))
	}
	e.data("GET", path, e.admin, "", 200, &sec)
	if sec.BasicAuth.Enabled || sec.LoginLimit.Enabled || sec.CloudflareOnly {
		t.Fatalf("protection changée malgré le refus : %+v", sec)
	}
	if status, env := e.call("PATCH", path, e.token(apikey.ScopeSitesRead), `{"cloudflareOnly":true}`); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
		t.Fatalf("%d %s", status, env["error"])
	}

	// Authentification HTTP : fichier écrit par root, vhost contrôlé, mot de passe jamais rendu.
	before = len(e.fake.Snapshot())
	status, env = e.call("PATCH", path, e.token(apikey.ScopeSitesWrite), `{"basicAuth":{"enabled":true,"userName":"client","password":"un-mot-de-passe-long","allowedIps":["203.0.113.1","198.51.100.0/24"]}}`)
	json.Unmarshal(env["data"], &sec)
	if status != 200 || !sec.BasicAuth.Enabled || sec.BasicAuth.UserName != "client" || !sec.BasicAuth.PasswordSet || strings.Join(sec.BasicAuth.AllowedIPs, ",") != "203.0.113.1,198.51.100.0/24" ||
		strings.Contains(string(env["data"]), "un-mot-de-passe-long") {
		t.Fatalf("%d %s", status, env["data"])
	}
	cmds := cmdLines(e.fake, before)
	if !strings.Contains(cmds, "basic-auth") || !strings.Contains(cmds, "nginx test") {
		t.Fatalf("authentification HTTP non appliquée :\n%s", cmds)
	}
	for _, c := range e.fake.Snapshot()[before:] {
		if strings.Contains(strings.Join(c.Args, " "), "un-mot-de-passe-long") || strings.Contains(string(c.Stdin), "un-mot-de-passe-long") {
			t.Fatalf("mot de passe en clair dans une commande : %+v", c)
		}
	}
	// Modification partielle : le nom change, le mot de passe et les adresses restent.
	e.data("PATCH", path, e.admin, `{"basicAuth":{"userName":"cliente"}}`, 200, &sec)
	if !sec.BasicAuth.Enabled || sec.BasicAuth.UserName != "cliente" || !sec.BasicAuth.PasswordSet || len(sec.BasicAuth.AllowedIPs) != 2 {
		t.Fatalf("%+v", sec.BasicAuth)
	}
	// Limite des tentatives et Cloudflare dans la même requête ; chemin normalisé.
	// Liste des adresses de Cloudflare absente et listes publiées vides (serveur local, jamais
	// le vrai) : l'accès réservé à Cloudflare ne restreindrait rien, 409.
	empty := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer empty.Close()
	cf := e.deps.Services.Cloudflare
	cf.File, cf.URLs, cf.HTTP = t.TempDir()+"/ips", []string{empty.URL + "/ips-v4", empty.URL + "/ips-v6"}, empty.Client()
	if status, env := e.call("PATCH", path, e.admin, `{"cloudflareOnly":true}`); status != 409 || errCode(env) != "CLOUDFLARE_IPS_UNAVAILABLE" {
		t.Fatalf("liste de Cloudflare vide : %d %s", status, env["error"])
	}
	e.deps.Services.SiteSecurity.Cloudflare = nil // liste tenue pour prête
	e.data("PATCH", path, e.admin, `{"loginLimit":{"enabled":true,"path":"/wp-login.php/","perMinute":8},"cloudflareOnly":true}`, 200, &sec)
	if !sec.LoginLimit.Enabled || sec.LoginLimit.Path != "/wp-login.php" || sec.LoginLimit.PerMinute != 8 || !sec.CloudflareOnly || !sec.BasicAuth.Enabled {
		t.Fatalf("%+v", sec)
	}
	e.data("PATCH", path, e.admin, `{"loginLimit":{"perMinute":3}}`, 200, &sec)
	if !sec.LoginLimit.Enabled || sec.LoginLimit.Path != "/wp-login.php" || sec.LoginLimit.PerMinute != 3 {
		t.Fatalf("%+v", sec.LoginLimit)
	}
	// Même valeur de cloudflareOnly : rien n'est réécrit ni inscrit.
	before = len(e.fake.Snapshot())
	events := len(e.panelEvents("EVENT_SITE_CLOUDFLARE_SETTINGS")) + len(e.panelEvents("API_WRITE"))
	e.data("PATCH", path, e.admin, `{"cloudflareOnly":true}`, 200, &sec)
	if n := len(e.fake.Snapshot()) - before; n != 0 || len(e.panelEvents("EVENT_SITE_CLOUDFLARE_SETTINGS"))+len(e.panelEvents("API_WRITE")) != events || !sec.CloudflareOnly {
		t.Fatalf("%d commandes pour une valeur inchangée", n)
	}
	e.data("PATCH", path, e.admin, `{"basicAuth":{"enabled":false},"cloudflareOnly":false}`, 200, &sec)
	if sec.BasicAuth.Enabled || sec.CloudflareOnly || !sec.LoginLimit.Enabled || sec.BasicAuth.UserName != "cliente" {
		t.Fatalf("%+v", sec)
	}
	// Vhost modifié sans {{settings}} : la limite ne s'y appliquerait pas, 409, rien d'enregistré.
	blog := "/api/v1/sites/blog.example.test/security"
	if status, env := e.call("PATCH", blog, e.admin, `{"loginLimit":{"enabled":true,"path":"/login","perMinute":5}}`); status != 409 || errCode(env) != "VHOST_NEEDS_SETTINGS" {
		t.Fatalf("%d %s", status, env["error"])
	}
	e.data("GET", blog, e.admin, "", 200, &sec)
	if sec.LoginLimit.Enabled {
		t.Fatalf("limite enregistrée malgré le refus : %+v", sec.LoginLimit)
	}
	// nginx refuse la configuration : 409, sans le détail de nginx.
	e.fake.Responses[system.NginxTest().Name] = system.FakeResponse{Err: &system.Error{Name: system.NginxTest().Name, Code: 1, Stderr: "unknown directive secrète"}}
	status, env = e.call("PATCH", path, e.admin, `{"cloudflareOnly":true}`)
	if status != 409 || errCode(env) != "NGINX_REJECTED" || strings.Contains(string(env["error"]), "secrète") {
		t.Fatalf("%d %s", status, env["error"])
	}
	delete(e.fake.Responses, system.NginxTest().Name)
	// Audit : les événements du panneau, jamais le mot de passe.
	all := strings.Join(append(e.panelEvents("SITE_BASIC_AUTHENTIFICATION_SETTINGS"), e.panelEvents("SITE_LOGIN_LIMIT_UPDATE")...), "\n")
	if len(e.panelEvents("SITE_BASIC_AUTHENTIFICATION_SETTINGS")) != 3 || countEvents(e, "SITE_LOGIN_LIMIT_UPDATE") != 2 || countEvents(e, "EVENT_SITE_CLOUDFLARE_SETTINGS") != 2 ||
		strings.Contains(all, "mot-de-passe") || !strings.Contains(all, `"userName":"cliente"`) {
		t.Fatalf("audit : %s", all)
	}
	// Utilisateur limité à ses sites : le sien oui, celui d'un autre non.
	alice := e.userToken("alice")
	e.data("GET", path, alice, "", 200, nil)
	for _, c := range [][3]string{{"GET", blog, ""}, {"PATCH", blog, `{"cloudflareOnly":true}`}, {"GET", blog + "/firewall", ""}, {"PATCH", blog + "/firewall", `{"mode":"detection"}`}} {
		if status, env := e.call(c[0], c[1], alice, c[2]); status != 404 || errCode(env) != "SITE_NOT_FOUND" {
			t.Errorf("alice, %s %s : %d %s", c[0], c[1], status, env["error"])
		}
	}
}

// Pare-feu applicatif d'un site : mode, profil, exclusions ; saisies contrôlées avant toute
// écriture ; module absent ou configuration refusée : 409, réglages gardés.
func TestSiteFirewall(t *testing.T) {
	e := protectEnv(t)
	path := "/api/v1/sites/shop.example.test/security/firewall"
	var fw SiteFirewall
	status, env := e.call("GET", path, e.token(apikey.ScopeSitesRead), "")
	if status != 200 || string(env["data"]) != `{"mode":"off","profile":"none","exclusions":[]}` {
		t.Fatalf("%d %s", status, env["data"])
	}
	before := len(e.fake.Snapshot())
	for field, in := range map[string]string{
		"mode":       `{"mode":"paranoid"}`,
		"profile":    `{"profile":"magento"}`,
		"exclusions": `{"exclusions":[{"ruleId":10001,"path":"","note":""}]}`,
	} {
		if status, env := e.call("PATCH", path, e.admin, in); status != 422 || len(errFields(env)[field]) != 1 {
			t.Errorf("%s : %d %s", in, status, env["error"])
		}
	}
	for _, in := range []string{`{}`, `{"exclusions":[{"ruleId":942100,"path":"wp-admin","note":""}]}`,
		`{"exclusions":[{"ruleId":942100,"path":"/a","note":""},{"ruleId":942100,"path":"/a","note":"doublon"}]}`} {
		if status, env := e.call("PATCH", path, e.admin, in); status != 422 || errCode(env) != "VALIDATION_FAILED" {
			t.Errorf("%s : %d %s", in, status, env["error"])
		}
	}
	if n := len(e.fake.Snapshot()) - before; n != 0 {
		t.Fatalf("%d commandes pour des saisies refusées", n)
	}
	if status, env := e.call("PATCH", path, e.token(apikey.ScopeSitesRead), `{"mode":"detection"}`); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
		t.Fatalf("%d %s", status, env["error"])
	}
	// Activation : fichier du site, sync, vhost ; réglages rendus.
	e.data("PATCH", path, e.token(apikey.ScopeSitesWrite), `{"mode":"detection","profile":"wordpress","exclusions":[{"ruleId":942100,"path":" /wp-admin/admin-ajax.php ","note":" faux positif "}]}`, 200, &fw)
	if fw.Mode != "detection" || fw.Profile != "wordpress" || len(fw.Exclusions) != 1 || fw.Exclusions[0] != (FirewallExclusion{RuleID: 942100, Path: "/wp-admin/admin-ajax.php", Note: "faux positif"}) {
		t.Fatalf("%+v", fw)
	}
	cmds := cmdLines(e.fake, before)
	if !strings.Contains(cmds, "sync") || !strings.Contains(cmds, "nginx test") {
		t.Fatalf("pare-feu non appliqué :\n%s", cmds)
	}
	// Modification partielle : le mode change, profil et exclusions restent.
	e.data("PATCH", path, e.admin, `{"mode":"blocking"}`, 200, &fw)
	if fw.Mode != "blocking" || fw.Profile != "wordpress" || len(fw.Exclusions) != 1 {
		t.Fatalf("%+v", fw)
	}
	// exclusions remplace toute la liste ; liste vide : plus aucune.
	e.data("PATCH", path, e.admin, `{"exclusions":[]}`, 200, &fw)
	if fw.Mode != "blocking" || len(fw.Exclusions) != 0 {
		t.Fatalf("%+v", fw)
	}
	// Module non chargé : 409, réglages gardés.
	e.data("PATCH", path, e.admin, `{"mode":"off"}`, 200, &fw)
	e.fake.Responses["pare-feu applicatif : status"] = system.FakeResponse{Result: system.Result{Stdout: []byte("unavailable module absent\n")}}
	if status, env := e.call("PATCH", path, e.admin, `{"mode":"blocking"}`); status != 409 || errCode(env) != "FIREWALL_UNAVAILABLE" {
		t.Fatalf("%d %s", status, env["error"])
	}
	e.data("GET", path, e.admin, "", 200, &fw)
	if fw.Mode != "off" {
		t.Fatalf("mode enregistré malgré le module absent : %+v", fw)
	}
	e.fake.Responses["pare-feu applicatif : status"] = system.FakeResponse{Result: system.Result{Stdout: []byte("loaded nginx=1.30.6 modsecurity=3.0.17 crs=4.25.2\n")}}
	// Configuration refusée par nginx au sync : 409, réglages gardés.
	e.fake.Responses["pare-feu applicatif : sync"] = system.FakeResponse{Err: &system.Error{Name: "pare-feu applicatif : sync", Code: 1, Stderr: "nginx: [emerg]"}}
	if status, env := e.call("PATCH", path, e.admin, `{"mode":"detection"}`); status != 409 || errCode(env) != "NGINX_REJECTED" {
		t.Fatalf("%d %s", status, env["error"])
	}
	delete(e.fake.Responses, "pare-feu applicatif : sync")
	// Vhost sans {{settings}} : le site ne serait pas analysé, 409.
	blog := "/api/v1/sites/blog.example.test/security/firewall"
	if status, env := e.call("PATCH", blog, e.admin, `{"mode":"detection"}`); status != 409 || errCode(env) != "VHOST_NEEDS_SETTINGS" {
		t.Fatalf("%d %s", status, env["error"])
	}
	e.data("GET", blog, e.admin, "", 200, &fw)
	if fw.Mode != "off" {
		t.Fatalf("pare-feu de blog : %+v", fw)
	}
	if ev := e.panelEvents("SITE_WAF_SETTINGS_UPDATE"); len(ev) != 4 || !strings.Contains(ev[0], `"mode":"detection"`) || !strings.Contains(ev[0], `"exclusions":1`) || !strings.Contains(ev[1], `"mode":"blocking"`) {
		t.Fatalf("audit : %v", ev)
	}
}

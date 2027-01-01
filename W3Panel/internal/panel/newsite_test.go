package panel

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/databases"
	"w3panel/internal/secret"
	"w3panel/internal/system"
)

func (e *env) newSiteSetup(t *testing.T) *system.Fake {
	t.Helper()
	fake := &system.Fake{}
	e.p.System, e.p.VhostDir, e.p.SiteKeyBits = fake, t.TempDir(), 1024
	phpDir := t.TempDir()
	os.MkdirAll(filepath.Join(phpDir, "8.3", "fpm", "pool.d"), 0o755)
	os.WriteFile(filepath.Join(phpDir, "8.3", "fpm", "pool.d", "www.conf"), []byte("[www]\nlisten = 127.0.0.1:9000\n"), 0o644)
	e.p.PHPDir = phpDir
	res := t.TempDir()
	for p, c := range map[string]string{
		"nginx/vhost_template/redirect": "server { {{redirect_server_name}} }\n",
		"etc/logrotate/template":        "/home/{{user}}/logs/*.log {}",
	} {
		os.MkdirAll(filepath.Dir(filepath.Join(res, p)), 0o755)
		os.WriteFile(filepath.Join(res, p), []byte(c), 0o644)
	}
	e.p.ResourcesDir = res
	for _, tpl := range [][3]string{{"Static", "server { {{server_name}} {{root}} }", ""}, {"WordPress", "server { {{server_name}} }", "8.3"}, {"Nodejs", "x", ""}} {
		e.p.DB.Exec(`INSERT INTO vhost_template (created_at, updated_at, name, template, php_version, type) VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, ?, ?, 1)`, tpl[0], tpl[1], tpl[2])
	}
	if e.p.Databases == nil { // chiffreur des clés de certificat (Panel.cipher)
		e.p.Databases = &databases.Service{DB: e.p.DB, Cipher: testCipher(), Now: time.Now}
	}
	return fake
}

// siteUserInput : balise du champ du compte du site d'un formulaire de création.
var siteUserInput = regexp.MustCompile(`<input[^>]*name="site_new_[a-z_]+\[siteUser\]"[^>]*>`)

// Deux onglets dans « Créer un site » (G-496) : chaque type de site dans un seul, et le retour d'un
// formulaire d'application ramène à l'onglet Applications.
func TestNewSiteTabs(t *testing.T) {
	e := setup(t)
	e.newSiteSetup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.addUser(t, "manager", "admin123!", account.RoleSiteManager, false, "BBCDEFGHIJKLMNOP")
	sites := []string{"php", "nodejs", "static", "python", "reverse-proxy"}
	for _, user := range []string{"admin", "manager"} {
		e.login(t, user, "admin123!")
		for _, c := range []struct {
			url, current string
			shown, moved []string
		}{
			{"/site/new", "/site/new", sites, []string{"wordpress"}},
			{"/site/new?tab=inconnu", "/site/new", sites, []string{"wordpress"}},
			{newSiteApplications, newSiteApplications, []string{"wordpress"}, sites},
		} {
			resp, body := e.get(t, c.url)
			if resp.StatusCode != http.StatusOK || strings.Count(body, `<a class="tab"`) != 2 || !strings.Contains(body, `<a class="tab" href="`+c.current+`" aria-current="page">`) {
				t.Errorf("%s, %s : %d, onglets", user, c.url, resp.StatusCode)
			}
			for _, kind := range c.shown {
				if strings.Count(body, `href="/site/new/`+kind+`"`) != 1 {
					t.Errorf("%s, %s : carte %s absente", user, c.url, kind)
				}
			}
			for _, kind := range c.moved {
				if strings.Contains(body, `href="/site/new/`+kind+`"`) {
					t.Errorf("%s, %s : carte %s de l'autre onglet", user, c.url, kind)
				}
			}
		}
		if _, body := e.get(t, "/site/new/wordpress"); !strings.Contains(body, `href="`+newSiteApplications+`" class="btn btn-secondary"`) {
			t.Errorf("%s : retour du formulaire WordPress", user)
		}
		if _, body := e.get(t, "/site/new/php"); !strings.Contains(body, `href="/site/new" class="btn btn-secondary"`) {
			t.Errorf("%s : retour du formulaire PHP", user)
		}
	}
}

func TestNewSitePages(t *testing.T) {
	e := setup(t)
	e.newSiteSetup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	if resp, body := e.get(t, "/site/new"); resp.StatusCode != 200 || !strings.Contains(body, `href="/site/new/reverse-proxy"`) {
		t.Fatalf("/site/new : %d", resp.StatusCode)
	}
	_, body := e.get(t, "/site/new/php")
	for _, want := range []string{
		`<select id="site_new_php_application" name="site_new_php[application]" class="form-select form-select-lg"><option value="Generic" selected="selected">Generic</option><option value="WordPress" data-php-version="8.3">WordPress</option></select>`,
		`<option value="8.3">PHP 8.3</option>`,
		`placeholder="www.domain.com"`, "Linux account of the site, chosen freely: 6 to 12 characters",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/site/new/php : absent %q", want)
		}
	}
	// Compte du site choisi librement (G-341, G-357) : champ vide, obligatoire, 6 à 12 caractères.
	if tag := siteUserInput.FindString(body); !strings.Contains(tag, `required="required"`) || !strings.Contains(tag, `minlength="6"`) || !strings.Contains(tag, `maxlength="12"`) || strings.Contains(tag, "readonly") || strings.Contains(tag, "value=") {
		t.Errorf("/site/new/php : champ du compte %q", tag)
	}
	if strings.Contains(body, `value="Nodejs"`) || strings.Contains(body, `value="Static"`) {
		t.Error("modèles réservés proposés comme application")
	}
	cases := map[string][]string{
		"/site/new/nodejs":        {`id="new-nodejs-site-form"`, `name="site_new_nodejs[port]" class="form-control form-control-lg" value="3000"`, `<option value="socket" selected="selected">`},
		"/site/new/python":        {`id="new-python-site-form"`, `value="8090"`},
		"/site/new/reverse-proxy": {`value="http://127.0.0.1:8000"`},
		"/site/new/static":        {`name="site_new_static[siteUser]"`}, // plus de mot de passe du compte (G-216)
	}
	for path, wants := range cases {
		resp, body := e.get(t, path)
		for _, w := range wants {
			if resp.StatusCode != 200 || !strings.Contains(body, w) {
				t.Errorf("%s : %d, absent %q", path, resp.StatusCode, w)
			}
		}
	}
	// G-131 : chaque création de site affiche un indicateur et avertit que le site est en cours
	// de création (data-submit-progress, data-submit-message, web/src/behaviors.js).
	for _, kind := range []string{"php", "wordpress", "static", "nodejs", "python", "reverse-proxy"} {
		_, body := e.get(t, "/site/new/"+kind)
		if !strings.Contains(body, `data-submit-progress="Creating"`) || !strings.Contains(body, `data-submit-message="The site is being created: this can take a minute or more. Do not close or reload this page."`) {
			t.Errorf("/site/new/%s : indicateur ou avertissement de création absent", kind)
		}
	}
}

func TestNewSiteForbiddenForUserRole(t *testing.T) {
	e := setup(t)
	e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "bob", "bob12345!")
	for _, p := range []string{"/site/new", "/site/new/php"} {
		if resp, _ := e.get(t, p); resp.StatusCode != 302 || resp.Header.Get("Location") != "/" {
			t.Fatalf("%s : %d %s", p, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
}

func TestCreateStaticSiteFlow(t *testing.T) {
	e := setup(t)
	fake := e.newSiteSetup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/site/new/static")
	tok := formToken(t, body, "site_new_static")
	post := func(domain, user, pass string) (int, string) {
		resp, body := e.postForm(t, "/site/new/static", url.Values{"site_new_static[domainName]": {domain}, "site_new_static[siteUser]": {user},
			"site_new_static[siteUserPassword]": {pass}, "site_new_static[_token]": {tok}})
		return resp.StatusCode, body + resp.Header.Get("Location")
	}
	code, body := post("not a domain", "1x", "short")
	if code != 200 || !strings.Contains(body, "Domain Name: This value is not valid.") {
		t.Error("erreurs : domaine invalide accepté")
	}
	// G-341 : le compte envoyé est lu et contrôlé.
	if !strings.Contains(body, "Site User: This value is too short.") {
		t.Error("compte de 2 caractères accepté")
	}
	// G-216 : plus de mot de passe du compte du site ; un champ envoyé quand même est ignoré.
	if strings.Contains(body, "Site User Password") {
		t.Error("erreur sur le mot de passe du compte du site")
	}
	if len(fake.Calls) != 0 {
		t.Fatal("commandes lancées malgré les erreurs")
	}
	if code, body := post("Static-Site.dev", "StaticSite-12", "password123"); code != 200 || !strings.Contains(body, "Site User: This value is too long. It should have 12 characters or less.") {
		t.Error("compte de 13 caractères accepté")
	}
	if code, body := post("Static-Site.dev", "Stati", "password123"); code != 200 || !strings.Contains(body, "Site User: This value is too short. It should have 6 characters or more.") {
		t.Error("compte de 5 caractères accepté")
	}
	code, loc := post("Static-Site.dev", "StaticSite", "password123")
	if code != 302 || loc != "/" {
		t.Fatalf("création : %d %s", code, loc)
	}
	var typ, user, app string
	if err := e.p.DB.QueryRow(`SELECT type, user, application FROM site WHERE domain_name = 'static-site.dev'`).Scan(&typ, &user, &app); err != nil {
		t.Fatal(err)
	}
	if typ != "static" || user != "staticsite" || app != "Static" {
		t.Fatalf("site : %s %s %s", typ, user, app)
	}
	// Le panneau construit ses propres opérations (siteOperations) : elles ont le chiffreur.
	var key string
	e.p.DB.QueryRow(`SELECT private_key FROM certificate`).Scan(&key)
	if plain, err := secret.Open(testCipher(), key); !secret.Sealed(key) || err != nil || !strings.Contains(plain, "PRIVATE KEY") {
		t.Fatalf("clé du certificat en base : %.40q %v", key, err)
	}
	var ev string
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = 'SITE_STATIC_CREATE'`).Scan(&ev)
	if ev != `{"site":"static-site.dev","siteUser":"staticsite"}` {
		t.Fatalf("audit : %s", ev)
	}
	if _, body := e.get(t, "/"); !strings.Contains(body, "Site has been created.") || !strings.Contains(body, "static-site.dev") {
		t.Fatal("message ou site absent de la liste")
	}
	// Même domaine : refusé.
	if code, body := post("static-site.dev", "othersite", "password123"); code != 200 || !strings.Contains(body, "Domain Name: This value already exists.") {
		t.Fatal("domaine en double accepté")
	}
	// Compte déjà pris : refusé sur le compte.
	if code, body := post("autre.dev", "staticsite", "password123"); code != 200 || !strings.Contains(body, "Site User: This value already exists.") {
		t.Fatal("compte en double accepté")
	}
}

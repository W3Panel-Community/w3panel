package panel

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"w3panel/internal/account"
	"w3panel/internal/system"
)

// Éditeur de vhost du panneau : même contrat que le PHP (jeton vhost-update,
// disable_symlinks refusé, nginx -t avec retour arrière, événement SITE_VHOST_UPDATE) et
// même fonction que l'API (siteops.UpdateVhostTemplate).
func TestSiteVhostSave(t *testing.T) {
	e := setup(t)
	fake := &system.Fake{Responses: map[string]system.FakeResponse{}}
	e.p.System, e.p.VhostDir, e.p.PHPDir = fake, t.TempDir(), t.TempDir()
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	siteID := e.seedSite(t)
	e.p.DB.Exec(`UPDATE site SET type = 'static' WHERE id = ?`, siteID) // vhost sans réglages PHP
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/site/www.example.test/vhost")
	tok := regexp.MustCompile(`name="token" value="([^"]+)"`).FindStringSubmatch(body)
	if tok == nil || !strings.Contains(body, `data-code-editor="vhost-template"`) || !strings.Contains(body, "server { &lt;vhost&gt; }") {
		t.Fatal("page de l'éditeur")
	}
	stored := func() (v string) {
		e.p.DB.QueryRow(`SELECT vhost_template FROM site WHERE domain_name = 'www.example.test'`).Scan(&v)
		return v
	}
	post := func(tpl, token string) (*http.Response, string) {
		return e.postForm(t, "/site/www.example.test/vhost", url.Values{"vhost-template": {tpl}, "token": {token}})
	}

	// Jeton faux : 403, rien d'enregistré ni lancé.
	if resp, _ := post("server { listen 80; }", "faux"); resp.StatusCode != 403 || stored() != "server { <vhost> }" || len(fake.Snapshot()) != 0 {
		t.Fatalf("jeton faux : %d", resp.StatusCode)
	}
	// disable_symlinks refusé avant toute commande ; page réaffichée avec le texte saisi.
	resp, body := post("server { disable_symlinks off; }", tok[1])
	if resp.StatusCode != 200 || !strings.Contains(body, "Vhost is not valid, error message: disable_symlinks is not allowed.") ||
		!strings.Contains(body, "disable_symlinks off;") || stored() != "server { <vhost> }" || len(fake.Snapshot()) != 0 {
		t.Fatalf("disable_symlinks : %d", resp.StatusCode)
	}
	// nginx -t en échec : modèle non enregistré, message de nginx.
	fake.Responses[system.NginxTest().Name] = system.FakeResponse{Result: system.Result{Stderr: []byte("unexpected }")}, Err: &system.Error{Name: system.NginxTest().Name, Stderr: "unexpected }"}}
	if _, body := post("server { bad", tok[1]); !strings.Contains(body, "Vhost is not valid") || !strings.Contains(body, "unexpected }") || stored() != "server { <vhost> }" {
		t.Fatal("nginx -t en échec")
	}
	// Succès : enregistré, nginx contrôlé, événement, redirection avec message.
	delete(fake.Responses, system.NginxTest().Name)
	resp, _ = post("  server { listen 8080; }  ", tok[1])
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/site/www.example.test/vhost" || stored() != "server { listen 8080; }" {
		t.Fatalf("succès : %d %q", resp.StatusCode, stored())
	}
	ran := false
	for _, c := range fake.Snapshot() {
		ran = ran || c.Name == system.NginxTest().Name
	}
	var n int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = 'SITE_VHOST_UPDATE'`).Scan(&n)
	if !ran || n != 1 {
		t.Fatalf("nginx -t lancé : %v, événements : %d", ran, n)
	}
	if _, body := e.get(t, "/site/www.example.test/vhost"); !strings.Contains(body, "Vhost has been saved.") {
		t.Error("message de succès")
	}
	// Modèle vide : page réaffichée, rien changé.
	if resp, _ := post("   ", tok[1]); resp.StatusCode != 200 || stored() != "server { listen 8080; }" {
		t.Error("modèle vide")
	}
}

// TestSiteVhostEditRoles : seuls l'administrateur et le gestionnaire de sites enregistrent le
// vhost ; le rôle Utilisateur le voit en lecture seule et son enregistrement est refusé
// (décision de l'utilisateur, 14 nov. 2026, audit AC-4) ; même règle pour les deux rôles (G-215).
func TestSiteVhostEditRoles(t *testing.T) {
	e := setup(t)
	fake := &system.Fake{Responses: map[string]system.FakeResponse{}}
	e.p.System, e.p.VhostDir, e.p.PHPDir = fake, t.TempDir(), t.TempDir()
	siteID := e.seedSite(t)
	e.p.DB.Exec(`UPDATE site SET type = 'static' WHERE id = ?`, siteID)
	bob := e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	e.p.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, bob, siteID)
	e.addUser(t, "sam", "sam12345!", account.RoleSiteManager, false, "SSSSSSSSSSSSSSSS")
	stored := func() (v string) {
		e.p.DB.QueryRow(`SELECT vhost_template FROM site WHERE id = ?`, siteID).Scan(&v)
		return v
	}

	// Rôle Utilisateur : lecture seule, sans formulaire ni jeton ; enregistrement refusé.
	e.login(t, "bob", "bob12345!")
	resp, body := e.get(t, "/site/www.example.test/vhost")
	if resp.StatusCode != 200 || !strings.Contains(body, "server { &lt;vhost&gt; }") || !strings.Contains(body, " readonly ") ||
		strings.Contains(body, `id="vhost-update-form"`) || strings.Contains(body, `name="token"`) || strings.Contains(body, `name="vhost-template"`) {
		t.Fatalf("page en lecture seule : %d", resp.StatusCode)
	}
	if resp, _ := e.postForm(t, "/site/www.example.test/vhost", url.Values{"vhost-template": {"server { access_log /tmp/x; }"}, "token": {"x"}}); resp.StatusCode != 302 || resp.Header.Get("Location") != "/" { // refus du panneau (denied)
		t.Fatalf("enregistrement par le rôle Utilisateur : %d", resp.StatusCode)
	}
	if stored() != "server { <vhost> }" || len(fake.Snapshot()) != 0 {
		t.Fatal("vhost modifié par le rôle Utilisateur")
	}

	// Gestionnaire de sites : éditeur et enregistrement.
	e.login(t, "sam", "sam12345!")
	_, body = e.get(t, "/site/www.example.test/vhost")
	tok := regexp.MustCompile(`name="token" value="([^"]+)"`).FindStringSubmatch(body)
	if tok == nil || !strings.Contains(body, `id="vhost-update-form"`) {
		t.Fatal("éditeur du gestionnaire de sites")
	}
	// Plus de liste blanche (G-215) : le gestionnaire écrit les mêmes directives que
	// l'administrateur ; ce qui ferait agir root reste refusé par w3panel-root (G-128).
	free := "server {\n  {{server_name}}\n  {{root}}\n  location /x/ { alias /etc/; }\n}"
	if resp, _ := e.postForm(t, "/site/www.example.test/vhost", url.Values{"vhost-template": {free}, "token": {tok[1]}}); resp.StatusCode != 302 || stored() != free {
		t.Fatalf("vhost libre du gestionnaire refusé : %d %q", resp.StatusCode, stored())
	}
	allowed := "server {\n  listen 80;\n  {{server_name}}\n  {{root}}\n  add_header X-Test 1;\n}"
	if resp, _ := e.postForm(t, "/site/www.example.test/vhost", url.Values{"vhost-template": {allowed}, "token": {tok[1]}}); resp.StatusCode != 302 || stored() != allowed {
		t.Fatalf("enregistrement par le gestionnaire de sites : %d %q", resp.StatusCode, stored())
	}
}

// G-506 : l'éditeur de vhost montre, dans une infobulle, les jetons {{…}} que le panneau remplace
// pour ce site et ce qu'il met à leur place ; le client, qui lit le vhost sans l'éditer, la voit
// aussi. Les jetons que le rendu laisse tels quels n'y sont pas.
func TestVhostTagsTooltip(t *testing.T) {
	e := setup(t)
	e.p.System, e.p.VhostDir, e.p.PHPDir = &system.Fake{Responses: map[string]system.FakeResponse{}}, t.TempDir(), t.TempDir()
	siteID := e.seedSite(t)
	e.p.DB.Exec(`UPDATE site SET type = 'static' WHERE id = ?`, siteID)
	var user string
	if err := e.p.DB.QueryRow(`SELECT user FROM site WHERE id = ?`, siteID).Scan(&user); err != nil {
		t.Fatal(err)
	}
	bob := e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	e.p.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, bob, siteID)
	e.addUser(t, "sam", "sam12345!", account.RoleSiteManager, false, "SSSSSSSSSSSSSSSS")
	for _, who := range []string{"bob", "sam"} {
		e.login(t, who, who+"12345!")
		_, body := e.get(t, "/site/www.example.test/vhost")
		for _, want := range []string{
			`data-tooltip-target="vhost-tags"`, `id="vhost-tags" role="tooltip"`, "Placeholders filled in by the panel",
			"<dt class=\"whitespace-nowrap text-amber-300\">{{root}}</dt><dd class=\"break-all text-gray-200\">root /home/" + user + "/htdocs/",
			">{{server_name}}</dt><dd class=\"break-all text-gray-200\">server_name www.example.test;</dd>",
			">{{settings}}</dt>", ">{{ssl_certificate}}</dt>", ">{{nginx_access_log}}</dt>",
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s : %q absent de la page", who, want)
			}
		}
		for _, absent := range []string{"{{php_fpm_socket}}", "{{php_fpm_port}}", "{{app_port}}", "{{varnish_proxy_pass}}"} {
			if strings.Contains(body, absent) {
				t.Errorf("%s : %q montré pour un site statique", who, absent)
			}
		}
	}
}

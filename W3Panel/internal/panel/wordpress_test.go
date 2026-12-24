package panel

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/databases"
	"w3panel/internal/mysqladmin"
	"w3panel/internal/secret"
	"w3panel/internal/sitecreate"
)

func TestWordPressFlow(t *testing.T) {
	e := setup(t)
	fake := e.newSiteSetup(t)
	c, _ := secret.New([]byte("app-secret"))
	fa := &panelFakeAdmin{}
	e.p.Databases = &databases.Service{DB: e.p.DB, Cipher: c, Now: time.Now, Open: func(context.Context, mysqladmin.Server) (databases.Admin, error) { return fa, nil }}
	enc, _ := c.Encrypt("root")
	e.p.DB.Exec(`INSERT INTO database_server (created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, port) VALUES ('2024-01-01 00:00:00','2024-01-01 00:00:00',1,1,'MySQL','8.0','127.0.0.1','root',?,3306)`, enc)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")

	// Sans identifiants en session : retour à la liste.
	if resp, _ := e.get(t, "/site/installed/wordpress"); resp.Header.Get("Location") != "/" {
		t.Fatal("page des identifiants sans création")
	}
	_, body := e.get(t, "/site/new/wordpress")
	for _, want := range []string{`id="new-wordpress-site-form"`, `value="Site Title"`, `value="admin"`, `type="email" id="site_new_wordpress_adminEmail"`,
		`<option value="0" selected="selected">No</option><option value="1">Yes</option>`} {
		if !strings.Contains(body, want) {
			t.Errorf("formulaire : absent %q", want)
		}
	}
	// Compte du site choisi librement (G-341, G-357).
	if tag := siteUserInput.FindString(body); strings.Contains(tag, "readonly") || !strings.Contains(tag, `required="required"`) || !strings.Contains(tag, `minlength="6"`) || !strings.Contains(tag, `maxlength="12"`) {
		t.Errorf("formulaire : champ du compte %q", tag)
	}
	tok := formToken(t, body, "site_new_wordpress")
	vals := url.Values{"site_new_wordpress[domainName]": {"https://WWW.Shop.test"}, "site_new_wordpress[siteTitle]": {"Shop"},
		"site_new_wordpress[siteUser]": {"shopsite"}, "site_new_wordpress[siteUserPassword]": {"password123"}, "site_new_wordpress[adminUserName]": {"admin"},
		"site_new_wordpress[adminPassword]": {"wp-secret"}, "site_new_wordpress[adminEmail]": {"a@shop.test"}, "site_new_wordpress[multiSite]": {"0"},
		"site_new_wordpress[_token]": {tok}}
	resp, _ := e.postForm(t, "/site/new/wordpress", vals)
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/site/installed/wordpress" {
		t.Fatalf("création : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	// Compte « shopsite » choisi (G-341) ; base wpdb01, utilisateur wpus01 (G-357).
	if strings.Join(fa.ops, " | ") != "create db wpdb01 | create user wpus01 rw wpdb01" {
		t.Fatalf("SQL : %v", fa.ops)
	}
	resp, body = e.get(t, "/site/installed/wordpress")
	for _, want := range []string{"Site\n------------------------------------------------------\nIP Address: 127.0.0.1\nDomain Name: https://www.shop.test\nSite User: shopsite\n\n", // plus de mot de passe du compte du site (G-216)
		"Database Name: wpdb01\nDatabase User Name: wpus01\nDatabase User Password: ", "Admin Password: wp-secret\nAdmin Url: https://www.shop.test/wp-admin/\n"} {
		if !strings.Contains(body, want) {
			t.Errorf("identifiants : absent %q\n%s", want, body)
		}
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Error("page des identifiants mise en cache")
	}
	// Affichés une seule fois.
	if resp, _ := e.get(t, "/site/installed/wordpress"); resp.Header.Get("Location") != "/" {
		t.Fatal("identifiants encore en session")
	}
	var ev string
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = 'SITE_WORDPRESS_CREATE'`).Scan(&ev)
	if ev != `{"site":"www.shop.test","siteUser":"shopsite"}` {
		t.Fatalf("audit : %s", ev)
	}
	wp := 0
	for _, c := range fake.Calls {
		if strings.HasPrefix(c.Name, "wp ") {
			wp++
		}
	}
	// Neuf, plus FS_CHMOD_FILE et FS_CHMOD_DIR depuis G-239 (WordPress pose 640 et 750).
	if wp != 11 {
		t.Fatalf("%d commandes wp", wp)
	}
}

// Q7 : la version PHP du modèle WordPress n'est plus proposée à la création des sites
// (Réglages > PHP) ; le formulaire WordPress, qui n'a pas de champ de version, aboutit
// quand même (L180) au lieu d'être réaffiché avec une erreur invisible sur « phpVersion ».
func TestWordPressTemplateVersionNotOffered(t *testing.T) {
	e := setup(t)
	e.newSiteSetup(t)
	c, _ := secret.New([]byte("app-secret"))
	fa := &panelFakeAdmin{}
	e.p.Databases = &databases.Service{DB: e.p.DB, Cipher: c, Now: time.Now, Open: func(context.Context, mysqladmin.Server) (databases.Admin, error) { return fa, nil }}
	enc, _ := c.Encrypt("root")
	e.p.DB.Exec(`INSERT INTO database_server (created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, port) VALUES ('2024-01-01 00:00:00','2024-01-01 00:00:00',1,1,'MySQL','8.0','127.0.0.1','root',?,3306)`, enc)
	e.p.DB.Exec(`INSERT INTO config ("key", value) VALUES ('php_versions_disabled', '8.3')`)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/site/new/wordpress")
	vals := url.Values{"site_new_wordpress[domainName]": {"blog.test"}, "site_new_wordpress[siteTitle]": {"Blog"},
		"site_new_wordpress[siteUser]": {"blogsite"}, "site_new_wordpress[siteUserPassword]": {"password123"}, "site_new_wordpress[adminUserName]": {"admin"},
		"site_new_wordpress[adminPassword]": {"wp-secret"}, "site_new_wordpress[adminEmail]": {"a@blog.test"}, "site_new_wordpress[multiSite]": {"0"},
		"site_new_wordpress[_token]": {formToken(t, body, "site_new_wordpress")}}
	resp, body := e.postForm(t, "/site/new/wordpress", vals)
	if resp.StatusCode != 302 || resp.Header.Get("Location") != "/site/installed/wordpress" {
		t.Fatalf("création refusée : %d %s\n%s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	var php string
	e.p.DB.QueryRow(`SELECT php_version FROM php_settings JOIN site ON site.php_settings_id = php_settings.id WHERE site.domain_name = 'blog.test'`).Scan(&php)
	if php != "8.3" {
		t.Fatalf("version PHP du site : %q", php)
	}
}

// Identifiants : la section porte le nom de l'application installée (G-436).
func TestRenderCredentialsApplication(t *testing.T) {
	tr := func(s string) string { return s }
	got := renderCredentials(tr, &sitecreate.Credentials{Application: "Dolibarr", AdminUser: "admin", AdminURL: "https://erp.test/"})
	if !strings.Contains(got, "\nDolibarr\n---") || strings.Contains(got, "WordPress") || !strings.Contains(got, "Admin Url: https://erp.test/\n") {
		t.Fatalf("identifiants : %s", got)
	}
	if got := renderCredentials(tr, &sitecreate.Credentials{}); !strings.Contains(got, "\nWordPress\n---") {
		t.Fatalf("sans application : %s", got)
	}
}

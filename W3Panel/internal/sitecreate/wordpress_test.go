package sitecreate

import (
	"context"
	"errors"
	"strings"
	"testing"

	"w3panel/internal/databases"
	"w3panel/internal/mysqladmin"
	"w3panel/internal/site"
	"w3panel/internal/sitelock"
	"w3panel/internal/system"
)

type fakeDBs struct {
	noServer bool
	added    []string
	deleted  []int64
}

func (f *fakeDBs) ActiveServer(context.Context) (*databases.Server, error) {
	if f.noServer {
		return nil, databases.ErrNoServer
	}
	return &databases.Server{ID: 1, Server: mysqladmin.Server{Host: "127.0.0.1", Port: 3306}}, nil
}
func (f *fakeDBs) UniqueNames(_ context.Context) (string, string, error) {
	return "wpdb01", "wpus01", nil
}
func (f *fakeDBs) AddDatabase(_ context.Context, _ int64, name, user, password string) (databases.Violations, error) {
	f.added = append(f.added, name+"/"+user+"/"+password)
	return nil, nil
}
func (f *fakeDBs) DeleteSiteDatabases(_ context.Context, id int64) error {
	f.deleted = append(f.deleted, id)
	return nil
}

func wpRequest() *WordPressRequest {
	return &WordPressRequest{Request: Request{DomainName: "blog.example.com", SiteUser: "blogsite"},
		Title: "My Blog", AdminUser: "admin", AdminPassword: "adm in'pass", AdminEmail: "a@example.com"}
}

func TestCreateWordPress(t *testing.T) {
	f := setup(t)
	dbs := &fakeDBs{}
	r := wpRequest()
	r.MultiSite = true
	v, err := f.c.ValidateWordPress(ctx, r, dbs)
	if err != nil || len(v) > 0 {
		t.Fatalf("%v %v", v, err)
	}
	cred, err := f.c.CreateWordPress(ctx, r, dbs, "203.0.113.5")
	if err != nil {
		t.Fatal(err)
	}
	if len(dbs.added) != 1 || !strings.HasPrefix(dbs.added[0], "wpdb01/wpus01/") { // noms générés (G-341, G-357)
		t.Fatalf("base : %v", dbs.added)
	}
	dbPass := strings.Split(dbs.added[0], "/")[2]
	if len(dbPass) != 20 || cred.DBPassword != dbPass || cred.IP != "203.0.113.5" || cred.AdminURL != "https://blog.example.com/wp-admin/" {
		t.Fatalf("identifiants : %+v", cred)
	}
	var root string
	f.db.QueryRow(`SELECT root_directory FROM site WHERE domain_name = 'blog.example.com'`).Scan(&root)
	if root != "blog.example.com" {
		t.Fatalf("racine : %q", root)
	}
	var names []string
	for _, c := range f.fake.Calls {
		for _, a := range c.Args {
			if strings.Contains(a, dbPass) || strings.Contains(a, "adm in'pass") {
				t.Fatalf("secret en argument : %s %v", c.Name, c.Args)
			}
		}
		if c.Program == system.ProgCurl || c.Program == system.ProgTar || c.Program == system.ProgWp || strings.HasPrefix(c.Name, "mv ") {
			if c.As != "blogsite" {
				t.Fatalf("%s hors de l'identité du site : %s", c.Name, c.As)
			}
		}
		if c.Program == system.ProgWp || c.Program == system.ProgCurl || c.Program == system.ProgTar || c.Name == "chmod htdocs" {
			names = append(names, c.Name)
		}
		if c.Name == "wp config create" && string(c.Stdin) != dbPass+"\n" {
			t.Fatalf("mot de passe SQL : %q", c.Stdin)
		}
		if c.Name == "wp core multisite-install" && (string(c.Stdin) != "adm in'pass\n" || !contains(c.Args, "--title=My Blog") || !contains(c.Args, "--path=/home/blogsite/htdocs/blog.example.com")) {
			t.Fatalf("installation : %+v", c)
		}
		if c.Program == system.ProgCurl && (!contains(c.Args, "=https") || contains(c.Args, "-k") || c.Args[len(c.Args)-1] != WordPressLatest) {
			t.Fatalf("téléchargement : %v", c.Args)
		}
		for _, a := range c.Args {
			if a == "--allow-root" {
				t.Fatal("--allow-root")
			}
		}
	}
	want := "téléchargement de latest.tar.gz | extraction de wordpress-"
	if got := strings.Join(names, " | "); !strings.HasPrefix(got, want) || !strings.HasSuffix(got, "wp config create | wp core multisite-install | wp config set FS_METHOD | wp config set WP_DEBUG_DISPLAY | wp config set WP_DEBUG_LOG | wp config set CONCATENATE_SCRIPTS | wp config set AUTOSAVE_INTERVAL | wp config set WP_POST_REVISIONS | wp config set EMPTY_TRASH_DAYS | wp config set FS_CHMOD_FILE | wp config set FS_CHMOD_DIR | wp config set WP_ALLOW_MULTISITE | wp config set MULTISITE | wp config set SUBDOMAIN_INSTALL | wp config set DOMAIN_CURRENT_SITE | wp config set PATH_CURRENT_SITE | wp config set SITE_ID_CURRENT_SITE | wp config set BLOG_ID_CURRENT_SITE | chmod htdocs") {
		t.Fatalf("étapes :\n%s", got)
	}
	// Modèle « un compte par site » (lot 1) : 640 et 750 dans htdocs, wp-config.php en 600,
	// WordPress réglé pour poser lui-même 640 et 750, puis accès de nginx reposé (WordPress est
	// arrivé à la racine web par un déplacement, sans l'entrée de nginx).
	var last []string
	for _, c := range f.fake.Calls {
		switch {
		case c.Name == "chmod htdocs":
			if strings.Join(c.Args, " ") != "-R u=rwX,g=rX,o= -- /home/blogsite/htdocs" {
				t.Fatalf("modes de htdocs : %v", c.Args)
			}
			last = nil
		case c.Program == system.ProgChmod && c.As == "blogsite":
			last = append(last, "chmod "+strings.Join(c.Args, " "))
		case c.Name == "accès de nginx par ACL":
			last = append(last, "acl "+strings.Join(c.Args[2:], " "))
		case c.Name == "wp config set FS_CHMOD_FILE" && strings.Join(c.Args[1:], " ") != "config set FS_CHMOD_FILE 0640 --raw",
			c.Name == "wp config set FS_CHMOD_DIR" && strings.Join(c.Args[1:], " ") != "config set FS_CHMOD_DIR 0750 --raw":
			t.Fatalf("constante : %v", c.Args)
		}
	}
	if strings.Join(last, " | ") != "chmod 600 -- /home/blogsite/htdocs/blog.example.com/wp-config.php | acl w3panel-web-access www-data /home/blogsite 1 htdocs/blog.example.com" {
		t.Fatalf("après les modes de htdocs : %q", last)
	}
	for _, c := range f.fake.Calls {
		if c.Name == "wp config set DOMAIN_CURRENT_SITE" && strings.Join(c.Args[1:], " ") != "config set DOMAIN_CURRENT_SITE blog.example.com" {
			t.Fatalf("constante : %v", c.Args)
		}
		// G-279 (LP-AUDIT-167) : journal de débogage hors de la racine web, chaîne (pas --raw).
		if c.Name == "wp config set WP_DEBUG_LOG" && (c.Args[len(c.Args)-1] == "--raw" || !strings.HasPrefix(c.Args[len(c.Args)-1], "/home/") || !strings.HasSuffix(c.Args[len(c.Args)-1], "/logs/php/wordpress-debug.log")) {
			t.Fatalf("WP_DEBUG_LOG : %v", c.Args)
		}
	}
}

func TestCreateWordPressRollsBack(t *testing.T) {
	// OPS-08 (G-376) : installation sous le verrou du site ; la suppression de rattrapage, appelée
	// avec le même contexte, ne le reprend pas (sinon ErrBusy et site restant).
	old := sitelock.Dir
	sitelock.Dir = t.TempDir()
	t.Cleanup(func() { sitelock.Dir = old })
	f := setup(t)
	dbs := &fakeDBs{}
	f.fake.Responses["wp core install"] = system.FakeResponse{Err: errors.New("wp: échec")}
	r := wpRequest()
	if v, err := f.c.ValidateWordPress(ctx, r, dbs); err != nil || len(v) > 0 {
		t.Fatalf("%v %v", v, err)
	}
	if _, err := f.c.CreateWordPress(ctx, r, dbs, ""); err == nil {
		t.Fatal("erreur attendue")
	}
	var n int
	f.db.QueryRow(`SELECT COUNT(*) FROM site`).Scan(&n)
	if n != 0 || len(dbs.deleted) != 1 {
		t.Fatalf("site restant %d, bases supprimées %v", n, dbs.deleted)
	}
	found := false
	for _, c := range f.fake.Calls {
		found = found || (c.Program == system.ProgRoot && strings.Join(c.Args, " ") == "account delete-home blogsite")
	}
	if !found {
		t.Fatal("compte du site non supprimé")
	}
}

func TestValidateWordPress(t *testing.T) {
	f := setup(t)
	r := wpRequest()
	if _, err := f.c.ValidateWordPress(ctx, r, &fakeDBs{noServer: true}); !errors.Is(err, databases.ErrNoServer) {
		t.Fatalf("serveur absent : %v", err)
	}
	r = wpRequest()
	r.Title, r.AdminUser, r.AdminEmail, r.AdminPassword = "", "ab", "pas-un-email", "x\ny"
	v, err := f.c.ValidateWordPress(ctx, r, &fakeDBs{})
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"siteTitle", "adminUserName", "adminEmail", "adminPassword"} {
		if len(v[field]) == 0 {
			t.Errorf("%s accepté : %v", field, v)
		}
	}
	f.db.Exec(`UPDATE vhost_template SET php_version = '7.4' WHERE name = 'WordPress'`)
	if _, err := f.c.ValidateWordPress(ctx, wpRequest(), &fakeDBs{}); err == nil || !strings.Contains(err.Error(), "7.4") {
		t.Fatalf("version PHP absente : %v", err)
	}
	if got := WordPressDomain("HTTPS://WWW.Ex.com"); got != "www.ex.com" {
		t.Fatal(got)
	}
}

// Q7 : la version PHP du modèle WordPress, installée mais retirée de la création des
// sites (Réglages > PHP, G-059), reste admise pour un site WordPress (L180) ; un site PHP
// ordinaire avec cette version reste refusé.
func TestWordPressTemplateVersionNotOffered(t *testing.T) {
	f := setup(t)
	f.db.Exec(`INSERT INTO config ("key", value) VALUES ('php_versions_disabled', '8.3')`)
	r := wpRequest()
	v, err := f.c.ValidateWordPress(ctx, r, &fakeDBs{})
	if err != nil || len(v) > 0 || r.PHPVersion != "8.3" {
		t.Fatalf("WordPress refusé : %v %v (PHP %q)", v, err, r.PHPVersion)
	}
	if _, err := f.c.CreateWordPress(ctx, r, &fakeDBs{}, ""); err != nil {
		t.Fatal(err)
	}
	php := Request{Type: site.TypePHP, Application: "Generic", DomainName: "c.com", SiteUser: "phpsite", PHPVersion: "8.3"}
	if v, err := f.c.Validate(ctx, &php); err != nil || len(v["phpVersion"]) != 1 {
		t.Fatalf("site PHP avec une version non proposée accepté : %v %v", v, err)
	}
}

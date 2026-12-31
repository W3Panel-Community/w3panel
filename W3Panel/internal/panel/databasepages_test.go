package panel

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/adminer"
	"w3panel/internal/databases"
	"w3panel/internal/fastcgi"
	"w3panel/internal/mysqladmin"
	"w3panel/internal/secret"
	"w3panel/internal/system"
)

type panelFakeAdmin struct{ ops []string }

func (f *panelFakeAdmin) HasDatabase(context.Context, string) (bool, error) { return false, nil }
func (f *panelFakeAdmin) CreateDatabase(_ context.Context, n string) error {
	f.ops = append(f.ops, "create db "+n)
	return nil
}
func (f *panelFakeAdmin) DropDatabase(_ context.Context, n string) error {
	f.ops = append(f.ops, "drop db "+n)
	return nil
}
func (f *panelFakeAdmin) CreateUser(_ context.Context, u, _, perm, d string) error {
	f.ops = append(f.ops, "create user "+u+" "+perm+" "+d)
	return nil
}
func (f *panelFakeAdmin) DropUser(_ context.Context, u, _ string) error {
	f.ops = append(f.ops, "drop user "+u)
	return nil
}
func (f *panelFakeAdmin) SuspendUser(_ context.Context, u string) error {
	f.ops = append(f.ops, "suspend user "+u)
	return nil
}
func (f *panelFakeAdmin) ReplaceUser(_ context.Context, u, _, perm, d string) error {
	f.ops = append(f.ops, "replace user "+u+" "+perm+" "+d)
	return nil
}
func (f *panelFakeAdmin) Close() error { return nil }

func (e *env) postForm(t *testing.T, path string, v url.Values) (*http.Response, string) {
	t.Helper()
	resp, err := e.c.PostForm(e.srv.URL+path, v)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	checkPageCSP(t, path, resp, string(b))
	return resp, string(b)
}

func formToken(t *testing.T, body, form string) string {
	t.Helper()
	m := regexp.MustCompile(`name="` + form + `\[_token\]" value="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("jeton du formulaire %s absent", form)
	}
	return m[1]
}

func TestDatabasePagesFlow(t *testing.T) {
	e := setup(t)
	c, _ := secret.New([]byte("app-secret"))
	fa := &panelFakeAdmin{}
	e.p.Databases = &databases.Service{DB: e.p.DB, Cipher: c, Now: time.Now, Open: func(context.Context, mysqladmin.Server) (databases.Admin, error) { return fa, nil }}
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.seedSite(t)
	enc, _ := c.Encrypt("root")
	e.p.DB.Exec(`UPDATE database_server SET password = ?`, enc)
	e.login(t, "admin", "admin123!")

	// Ajout d'une base : validation puis succès.
	_, body := e.get(t, "/site/www.example.test/database/new")
	tok := formToken(t, body, "site_database")
	if _, body := e.postForm(t, "/site/www.example.test/database/new", url.Values{"site_database[name]": {"exdbx"}, "site_database[userName]": {"shopuser"}, "site_database[userPassword]": {"secret123456"}, "site_database[_token]": {tok}}); !strings.Contains(body, "Database Name: This value is too short. It should have 6 characters or more.") {
		t.Fatal("validation du nom absente")
	}
	// Noms choisis librement (G-341, G-357) : champs vides, 6 à 12 caractères.
	for _, want := range []string{`name="site_database[name]"`, `minlength="6"`, `maxlength="12"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("formulaire de base : %q absent", want)
		}
	}
	if strings.Contains(body, "data-name-prefix") || strings.Contains(body, `value="example"`) {
		t.Fatal("préfixe encore proposé")
	}
	if _, body := e.postForm(t, "/site/www.example.test/database/new", url.Values{"site_database[name]": {"blogdatabase1"}, "site_database[userName]": {"exampleuser12"}, "site_database[userPassword]": {"secret123456"}, "site_database[_token]": {tok}}); !strings.Contains(body, "Database Name: This value is too long. It should have 12 characters or less.") ||
		!strings.Contains(body, "Database User Name: This value is too long.") || len(fa.ops) != 0 {
		t.Fatal("longueur acceptée")
	}
	resp, _ := e.postForm(t, "/site/www.example.test/database/new", url.Values{"site_database[name]": {"exblog"}, "site_database[userName]": {"exbloguser"}, "site_database[userPassword]": {"secret123456"}, "site_database[_token]": {tok}})
	if resp.Header.Get("Location") != "/site/www.example.test/databases" || strings.Join(fa.ops, ",") != "create db exblog,create user exbloguser rw exblog" {
		t.Fatalf("ajout : %s %v", resp.Header.Get("Location"), fa.ops)
	}
	_, body = e.get(t, "/site/www.example.test/databases")
	if !strings.Contains(body, "Database has been added.") || !strings.Contains(body, "exbloguser") {
		t.Fatal("liste après ajout")
	}

	// Ajout d'un utilisateur en lecture seule sur « exblog ».
	_, body = e.get(t, "/site/www.example.test/database/user/new")
	dbOpt := regexp.MustCompile(`<option value="(\d+)">exblog</option>`).FindStringSubmatch(body)[1]
	resp, _ = e.postForm(t, "/site/www.example.test/database/user/new", url.Values{"site_database_user[userName]": {"ExRead"}, "site_database_user[password]": {"secret456789"},
		"site_database_user[permissions]": {"ro"}, "site_database_user[database]": {dbOpt}, "site_database_user[_token]": {formToken(t, body, "site_database_user")}})
	if resp.StatusCode != 302 || !strings.Contains(strings.Join(fa.ops, ","), "create user exread ro exblog") {
		t.Fatalf("utilisateur : %d %v", resp.StatusCode, fa.ops)
	}

	// Modification.
	_, body = e.get(t, "/site/www.example.test/database/user/edit/exread")
	if !strings.Contains(body, `placeholder="••••••••789"`) || strings.Contains(body, "secret456") {
		t.Fatal("rappel du mot de passe de l'utilisateur SQL")
	}
	resp, _ = e.postForm(t, "/site/www.example.test/database/user/edit/exread", url.Values{"site_database_user_edit[password]": {"changed789xyz"},
		"site_database_user_edit[permissions]": {"rw"}, "site_database_user_edit[_token]": {formToken(t, body, "site_database_user_edit")}})
	if resp.StatusCode != 302 || !strings.Contains(strings.Join(fa.ops, ","), "replace user exread rw exblog") {
		t.Fatalf("modification : %d %v", resp.StatusCode, fa.ops)
	}

	// Suppression par le formulaire de la page (POST, jeton du formulaire, G-198) ; jeton faux refusé.
	_, body = e.get(t, "/site/www.example.test/databases")
	userDelURL, userDelTok := actionForm(body, "/site/www.example.test/database/user/delete/exread")
	if userDelURL == "" {
		t.Fatal("bouton de suppression absent")
	}
	if resp, _ := e.action(t, "/site/www.example.test/database/user/delete/exread", "faux"); resp.StatusCode != 403 {
		t.Fatal("jeton faux accepté")
	}
	if resp, _ := e.action(t, userDelURL, userDelTok); resp.Header.Get("Location") != "/site/www.example.test/databases" || !strings.HasSuffix(strings.Join(fa.ops, ","), "drop user exread") {
		t.Fatalf("suppression : %v", fa.ops)
	}
	dbDelURL, dbDelTok := actionForm(body, "/site/www.example.test/database/delete/exblog")
	if resp, _ := e.action(t, dbDelURL, dbDelTok); resp.StatusCode != 302 || !strings.Contains(strings.Join(fa.ops, ","), "drop db exblog,suspend user exbloguser") {
		t.Fatalf("suppression de base : %v", fa.ops)
	}
	freeUserPages(t, e, fa)
	// Utilisateur d'une autre base du serveur (site seedSite : shopuser) : appartient au site, visible ;
	// un nom inconnu du site renvoie à la liste des sites.
	if resp, _ := e.get(t, "/site/www.example.test/database/user/edit/inconnu"); resp.Header.Get("Location") != "/" {
		t.Fatal("utilisateur inconnu : retour à la liste attendu")
	}
}

func TestDeleteSiteFlow(t *testing.T) {
	e := setup(t)
	c, _ := secret.New([]byte("app-secret"))
	fa := &panelFakeAdmin{}
	fake := &system.Fake{}
	e.p.System, e.p.VhostDir, e.p.PHPDir = fake, t.TempDir(), t.TempDir()
	e.p.Databases = &databases.Service{DB: e.p.DB, Cipher: c, Now: time.Now, Open: func(context.Context, mysqladmin.Server) (databases.Admin, error) { return fa, nil }}
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.seedSite(t)
	enc, _ := c.Encrypt("root")
	e.p.DB.Exec(`UPDATE database_server SET password = ?`, enc)
	e.p.DB.Exec(`UPDATE site SET type = 'static'`)
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/site/www.example.test/settings")
	tok := formToken(t, body, "site_delete")
	// Domaine saisi différent : refus, rien n'est exécuté.
	if _, body := e.postForm(t, "/site/www.example.test/settings", url.Values{"site_delete[domainName]": {"autre.test"}, "site_delete[_token]": {tok}}); !strings.Contains(body, "Domain Name: This value is not valid.") || !strings.Contains(body, `data-dialog-show`) || !strings.Contains(body, `data-delete-site-error`) || len(changes(fake)) != 0 {
		t.Fatal("suppression sans confirmation exacte du domaine")
	}
	resp, _ := e.postForm(t, "/site/www.example.test/settings", url.Values{"site_delete[domainName]": {"www.example.test"}, "site_delete[_token]": {tok}})
	if resp.Header.Get("Location") != "/" {
		t.Fatalf("suppression : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if !strings.Contains(strings.Join(fa.ops, ","), "drop db shopdb,drop user shopuser") {
		t.Fatalf("bases : %v", fa.ops)
	}
	_, body = e.get(t, "/")
	if !strings.Contains(body, "Site has been deleted.") || strings.Contains(body, "www.example.test") {
		t.Fatal("liste des sites après suppression")
	}
	var ev string
	e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = 'SITE_DELETE'`).Scan(&ev)
	if !strings.Contains(ev, `"type":"static"`) {
		t.Fatalf("audit : %q", ev)
	}
}

// G-419 (R1 de l'audit d'architecture du 6 déc.) : secret applicatif illisible (Databases nil) :
// suppression refusée avant toute étape, comme l'API et wpanelctl. Avant, DeleteSite allait
// jusqu'à userdel et au retrait des fichiers, puis plantait sur la suppression des bases.
func TestDeleteSiteWithoutSecret(t *testing.T) {
	e := setup(t)
	fake := &system.Fake{}
	e.p.System, e.p.VhostDir, e.p.PHPDir = fake, t.TempDir(), t.TempDir()
	e.p.Databases = nil
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.seedSite(t)
	e.p.DB.Exec(`UPDATE site SET type = 'static'`)
	e.login(t, "admin", "admin123!")
	_, body := e.get(t, "/site/www.example.test/settings")
	tok := formToken(t, body, "site_delete")
	_, body = e.postForm(t, "/site/www.example.test/settings", url.Values{"site_delete[domainName]": {"www.example.test"}, "site_delete[_token]": {tok}})
	if !strings.Contains(body, "APP_SECRET") {
		t.Fatal("message d'erreur absent")
	}
	var n, events int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM site WHERE domain_name = 'www.example.test'`).Scan(&n)
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = 'SITE_DELETE'`).Scan(&events)
	if n != 1 || len(changes(fake)) != 0 || events != 0 {
		t.Fatalf("suppression sans secret : %d site(s), %d commande(s), %d événement(s)", n, len(changes(fake)), events)
	}
}

// Suppression d'un site réservée aux administrateurs et aux gestionnaires de sites (G-213,
// AG-31) : le rôle Utilisateur, même rattaché au site, n'a ni bloc ni fenêtre de suppression,
// et un envoi forcé du formulaire ne supprime rien ; le gestionnaire garde le bloc.
func TestDeleteSiteReservedToManagers(t *testing.T) {
	e := setup(t)
	fake := &system.Fake{}
	e.p.System, e.p.VhostDir, e.p.PHPDir = fake, t.TempDir(), t.TempDir()
	e.seedSite(t)
	e.p.DB.Exec(`UPDATE site SET type = 'static'`)
	bob := e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	e.addUser(t, "sam", "sam12345!", account.RoleSiteManager, false, "SSSSSSSSSSSSSSSS")
	var siteID int64
	e.p.DB.QueryRow(`SELECT id FROM site WHERE domain_name = 'www.example.test'`).Scan(&siteID)
	e.p.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, bob, siteID)

	e.login(t, "bob", "bob12345!")
	resp, body := e.get(t, "/site/www.example.test/settings")
	if resp.StatusCode != http.StatusOK || strings.Contains(body, "delete-site-dialog") || strings.Contains(body, "site_delete") {
		t.Fatalf("bloc de suppression montré au rôle Utilisateur : %d", resp.StatusCode)
	}
	// Envoi forcé avec le jeton d'un autre formulaire de la page : ignoré.
	tok := formToken(t, body, "site_domain_settings")
	e.postForm(t, "/site/www.example.test/settings", url.Values{"site_delete[domainName]": {"www.example.test"}, "site_delete[_token]": {tok}})
	var n int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM site WHERE domain_name = 'www.example.test'`).Scan(&n)
	if n != 1 || len(changes(fake)) != 0 {
		t.Fatalf("site supprimé par le rôle Utilisateur : %d site(s), %d commande(s)", n, len(changes(fake)))
	}

	e.login(t, "sam", "sam12345!")
	if _, body := e.get(t, "/site/www.example.test/settings"); !strings.Contains(body, "delete-site-dialog") || !strings.Contains(body, `name="site_delete[domainName]"`) {
		t.Fatal("bloc de suppression absent pour le gestionnaire")
	}
}

// PostgreSQL (G-052) : choix du moteur seulement si un serveur PostgreSQL est actif ; la base
// part sur ce serveur (pilote PostgreSQL) ; la page des bases montre le moteur et le serveur
// de chaque base, quel que soit le serveur actif ; « Manage » ouvre Adminer avec le pilote
// pgsql.
func TestDatabasePagesPostgreSQL(t *testing.T) {
	e := setup(t)
	c, _ := secret.New([]byte("app-secret"))
	fa := &panelFakeAdmin{}
	var engines []string
	e.p.Databases = &databases.Service{DB: e.p.DB, Cipher: c, Now: time.Now, Open: func(_ context.Context, sv mysqladmin.Server) (databases.Admin, error) {
		engines = append(engines, sv.Engine)
		return fa, nil
	}}
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.seedSite(t)
	enc, _ := c.Encrypt("root")
	e.p.DB.Exec(`UPDATE database_server SET password = ?`, enc)
	e.login(t, "admin", "admin123!")
	if _, body := e.get(t, "/site/www.example.test/database/new"); strings.Contains(body, `name="site_database[engine]"`) {
		t.Fatal("choix du moteur sans serveur PostgreSQL")
	}
	e.p.DB.Exec(`INSERT INTO database_server (created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, port)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 1, 0, 'PostgreSQL', '18.4', '127.0.0.1', 'w3panel', ?, 5432)`, enc)
	_, body := e.get(t, "/site/www.example.test/database/new")
	if !strings.Contains(body, `name="site_database[engine]"`) || !strings.Contains(body, `<option value="postgresql">PostgreSQL</option>`) {
		t.Fatal("choix du moteur absent")
	}
	tok := formToken(t, body, "site_database")
	resp, _ := e.postForm(t, "/site/www.example.test/database/new", url.Values{"site_database[engine]": {"postgresql"}, "site_database[name]": {"expgdb"},
		"site_database[userName]": {"expguser"}, "site_database[userPassword]": {"secret123456"}, "site_database[_token]": {tok}})
	if resp.Header.Get("Location") != "/site/www.example.test/databases" || len(engines) == 0 || engines[len(engines)-1] != "PostgreSQL" {
		t.Fatalf("base PostgreSQL : %s %v", resp.Header.Get("Location"), engines)
	}
	_, body = e.get(t, "/site/www.example.test/database/new")
	tok = formToken(t, body, "site_database")
	e.postForm(t, "/site/www.example.test/database/new", url.Values{"site_database[engine]": {"mysql"}, "site_database[name]": {"exmydb"},
		"site_database[userName]": {"exmyuser"}, "site_database[userPassword]": {"secret123456"}, "site_database[_token]": {tok}})
	_, body = e.get(t, "/site/www.example.test/databases")
	for _, want := range []string{`<span class="badge badge-primary">PostgreSQL</span>`, "127.0.0.1:5432", "expgdb", "exmydb", "127.0.0.1:3306"} {
		if !strings.Contains(body, want) {
			t.Errorf("page des bases : %q absent", want)
		}
	}
	// « Manage » : connexion automatique d'Adminer avec le pilote PostgreSQL (passerelle
	// configurée, jamais jointe ici : seule la redirection est vérifiée).
	e.p.Adminer = &adminer.Gateway{Client: &fastcgi.Client{Network: "unix", Addr: "/nonexistent.sock", DialTimeout: time.Second}, Script: "/usr/share/w3panel/adminer/index.php"}
	resp, _ = e.get(t, "/pma/www.example.test/expguser")
	if loc := resp.Header.Get("Location"); !strings.HasPrefix(loc, "/adminer/?pgsql=127.0.0.1%3A5432&username=expguser") {
		t.Fatalf("Adminer : %s", loc)
	}
}

// freeUserPages : G-465, l'utilisateur exbloguser, dont la base exblog vient d'être supprimée, reste
// dans la liste ; il retrouve une base par la page de modification ou à la création d'une base.
func freeUserPages(t *testing.T, e *env, fa *panelFakeAdmin) {
	t.Helper()
	const pages = "/site/www.example.test"
	_, body := e.get(t, pages+"/databases")
	for _, want := range []string{"exbloguser", "No database", "Deleted database: exblog"} {
		if !strings.Contains(body, want) {
			t.Fatalf("utilisateur sans base : %q absent de la liste", want)
		}
	}
	// Création d'une base : l'utilisateur est proposé, son mot de passe gardé.
	_, body = e.get(t, pages+"/database/new")
	if !strings.Contains(body, `<option value="exbloguser">exbloguser (exblog)</option>`) || !strings.Contains(body, `data-show-values="-new"`) {
		t.Fatal("utilisateur sans base non proposé")
	}
	tok := formToken(t, body, "site_database")
	fa.ops = nil
	resp, _ := e.postForm(t, pages+"/database/new", url.Values{"site_database[name]": {"exnews"}, "site_database[existingUser]": {"exbloguser"}, "site_database[userPassword]": {"proposed-by-page"}, "site_database[_token]": {tok}})
	if resp.StatusCode != 302 || strings.Join(fa.ops, ",") != "create db exnews,replace user exbloguser rw exnews" {
		t.Fatalf("base avec un utilisateur gardé : %d %v", resp.StatusCode, fa.ops)
	}
	// Supprimée, puis recréée sous le même nom sans rien choisir : utilisateur retrouvé, même si la
	// page a proposé un mot de passe.
	remove := func() {
		t.Helper()
		_, body := e.get(t, pages+"/databases")
		u, tok := actionForm(body, pages+"/database/delete/exnews")
		if resp, _ := e.action(t, u, tok); resp.StatusCode != 302 {
			t.Fatal("suppression de exnews")
		}
		fa.ops = nil
	}
	remove()
	resp, _ = e.postForm(t, pages+"/database/new", url.Values{"site_database[name]": {"exnews"}, "site_database[existingUser]": {"-new"}, "site_database[userPassword]": {"proposed-by-page"}, "site_database[_token]": {tok}})
	if resp.StatusCode != 302 || strings.Join(fa.ops, ",") != "create db exnews,replace user exbloguser rw exnews" {
		t.Fatalf("base recréée : %d %v", resp.StatusCode, fa.ops)
	}
	remove()
	// Autre nom sans utilisateur : refusé.
	if _, body := e.postForm(t, pages+"/database/new", url.Values{"site_database[name]": {"exwiki"}, "site_database[existingUser]": {"-new"}, "site_database[_token]": {tok}}); !strings.Contains(body, "Database User Name: This value should not be blank.") || len(fa.ops) != 0 {
		t.Fatalf("base sans utilisateur acceptée : %v", fa.ops)
	}
	// Page de l'utilisateur : rattaché à une base du site, mot de passe laissé vide gardé.
	resp, _ = e.postForm(t, pages+"/database/new", url.Values{"site_database[name]": {"exwiki"}, "site_database[existingUser]": {"-new"}, "site_database[userName]": {"exwikiuser"}, "site_database[userPassword]": {"secret123456"}, "site_database[_token]": {tok}})
	if resp.StatusCode != 302 {
		t.Fatal("création de exwiki")
	}
	_, body = e.get(t, pages+"/database/user/edit/exbloguser")
	m := regexp.MustCompile(`<option value="(\d+)"[^>]*>exwiki</option>`).FindStringSubmatch(body)
	if m == nil || !strings.Contains(body, "This user was kept when its database exnews was deleted.") || !strings.Contains(body, `placeholder="••••••••456"`) {
		t.Fatal("page d'un utilisateur sans base")
	}
	fa.ops = nil
	resp, _ = e.postForm(t, pages+"/database/user/edit/exbloguser", url.Values{"site_database_user_edit[database]": {m[1]}, "site_database_user_edit[permissions]": {"ro"}, "site_database_user_edit[_token]": {formToken(t, body, "site_database_user_edit")}})
	if resp.Header.Get("Location") != pages+"/databases" || strings.Join(fa.ops, ",") != "replace user exbloguser ro exwiki" {
		t.Fatalf("rattachement : %d %v", resp.StatusCode, fa.ops)
	}
	if _, body := e.get(t, pages+"/databases"); strings.Contains(body, "Deleted database:") {
		t.Fatal("utilisateur encore sans base")
	}
}

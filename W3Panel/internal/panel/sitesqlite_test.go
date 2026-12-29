package panel

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/fcgi"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"w3panel/internal/account"
	"w3panel/internal/adminer"
	"w3panel/internal/sitesqlite"
	"w3panel/internal/system"
)

// sqliteToken : jeton CSRF des formulaires des bases SQLite (fenêtre de liaison).
func sqliteToken(t *testing.T, body string) string {
	t.Helper()
	m := regexp.MustCompile(`<input type="hidden" name="_token" value="([^"]+)">\s*<input type="hidden" name="action" value="link">`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("fenêtre de liaison d'une base SQLite absente")
	}
	return m[1]
}

// inspectRunner : faux exécuteur dont le contrôle des bases SQLite répond out (changé par
// l'essai entre deux requêtes).
type inspectRunner struct {
	*system.Fake
	out atomic.Value
}

func (r *inspectRunner) Run(ctx context.Context, c system.Cmd) (system.Result, error) {
	res, err := r.Fake.Run(ctx, c)
	if c.Name == sitesqlite.InspectCommand {
		res.Stdout = []byte(r.out.Load().(string))
	}
	return res, err
}

// sqliteFPM : faux PHP-FPM de l'Adminer SQLite du compte « example » (renvoie les paramètres
// reçus) ; l'extension SQLite3 est présente.
func sqliteFPM(t *testing.T) {
	t.Helper()
	run := t.TempDir()
	old := adminer.SQLiteRunDir
	adminer.SQLiteRunDir = run
	t.Cleanup(func() { adminer.SQLiteRunDir = old })
	os.MkdirAll(filepath.Join(run, "example"), 0o755)
	ln, err := net.Listen("unix", adminer.SQLiteSocket("example"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go fcgi.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		env := fcgi.ProcessEnv(r)
		env["SOCKET"] = "sqlite"
		_ = json.NewEncoder(w).Encode(env)
	}))
	etc := t.TempDir()
	os.MkdirAll(filepath.Join(etc, "8.4", "mods-available"), 0o755)
	os.WriteFile(filepath.Join(etc, "8.4", "mods-available", "sqlite3.ini"), nil, 0o644)
	link := filepath.Join(t.TempDir(), "php-fpm")
	os.Symlink("/usr/sbin/php-fpm8.4", link)
	oldLink, oldEtc := sitesqlite.FPMLink, sitesqlite.PHPConfDir
	sitesqlite.FPMLink, sitesqlite.PHPConfDir = link, etc
	t.Cleanup(func() { sitesqlite.FPMLink, sitesqlite.PHPConfDir = oldLink, oldEtc })
}

// Bases SQLite liées : un client du site lie un fichier (chemin réel gardé), le voit dans
// Databases et Database Users, l'ouvre dans l'Adminer SQLite de son site (lancé à la liaison),
// puis le délie (dernière base : Adminer SQLite arrêté). Le fichier n'est jamais touché :
// aucune commande d'écriture sous le compte du site.
func TestSiteSQLiteFlow(t *testing.T) {
	e := setup(t)
	e.adminerSetup(t)
	sqliteFPM(t)
	fake := &inspectRunner{Fake: &system.Fake{}}
	setInspect := func(s string) { fake.out.Store(s) }
	setInspect("ok\t2048\thtdocs/app/data.sqlite\x00")
	e.p.System = fake
	uid := e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	siteID := int64(1)
	if _, err := e.p.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, ?)`, uid, siteID); err != nil {
		t.Fatal(err)
	}
	e.login(t, "bob", "bob12345!")

	_, body := e.get(t, "/site/www.example.test/databases")
	if !strings.Contains(body, `data-backend="/site/www.example.test/file-manager/backend/files"`) || !strings.Contains(body, `data-extensions=".sqlite,.sqlite3,.db"`) {
		t.Fatal("explorateur de la fenêtre absent")
	}
	tok := sqliteToken(t, body)
	link := func(file string) string {
		t.Helper()
		resp, _ := e.postForm(t, "/site/www.example.test/databases/sqlite", url.Values{"_token": {tok}, "action": {"link"}, "file": {file}})
		if resp.StatusCode != 302 || resp.Header.Get("Location") != "/site/www.example.test/databases" {
			t.Fatalf("liaison %q : %d %s", file, resp.StatusCode, resp.Header.Get("Location"))
		}
		_, page := e.get(t, "/site/www.example.test/databases")
		return page
	}

	// Lien vers la base (chemin choisi) : c'est le chemin réel qui est lié.
	page := link("/htdocs/current.db")
	if !strings.Contains(page, "The SQLite database data.sqlite has been linked.") {
		t.Fatalf("liaison : %s", page)
	}
	var path, by string
	if err := e.p.DB.QueryRow(`SELECT path, created_by FROM w3panel_site_sqlite WHERE site_id = ?`, siteID).Scan(&path, &by); err != nil || path != "htdocs/app/data.sqlite" || by != "bob" {
		t.Fatalf("ligne : %q %q %v", path, by, err)
	}
	var check *system.Cmd
	enabled := false
	for _, c := range fake.Snapshot() {
		if c.Name == sitesqlite.InspectCommand && check == nil {
			check = &c
		}
		if c.Program == system.ProgRoot && strings.Join(c.Args, " ") == "service enable-now w3panel-adminer-sqlite@example" {
			enabled = true
		}
		if c.As == "example" && c.Name != sitesqlite.InspectCommand {
			t.Errorf("commande sous le compte du site autre que le contrôle : %+v", c)
		}
	}
	if check == nil || check.As != "example" || check.Program != system.ProgBash || strings.Join(check.Args[3:], "|") != "/home/example|htdocs/current.db" {
		t.Fatalf("contrôle : %+v", check)
	}
	if !enabled {
		t.Fatalf("Adminer SQLite non lancé : %v", fake.Names())
	}
	for _, want := range []string{`<span class="badge badge-primary">SQLite3</span>`, "htdocs/app/data.sqlite", "2.0 KiB",
		`href="/site/www.example.test/databases/sqlite/1/adminer"`, `<span class="badge badge-gray ms-1">Site account</span>`} {
		if !strings.Contains(page, want) {
			t.Errorf("page : %q absent", want)
		}
	}

	// Refus : déjà liée, extension, contenu, hors du site ; messages sans chemin du serveur.
	for file, want := range map[string]string{
		"/htdocs/app/data.sqlite": "This database is already linked.",
		"/htdocs/index.php":       "Choose a .sqlite, .sqlite3 or .db file of the site.",
		"/../../etc/x.db":         "Choose a .sqlite, .sqlite3 or .db file of the site.",
	} {
		if p := link(file); !strings.Contains(p, want) {
			t.Errorf("%s : %q absent", file, want)
		}
	}
	for state, want := range map[string]string{
		"notsqlite\t12\t":   "This file is not a SQLite 3 database.",
		"outside\t0\t":      "This file is not inside the site.",
		"missing\t0\t":      "The file was not found.",
		"readonly\t9\tx.db": "The site account cannot modify this file.",
	} {
		setInspect(state + "\x00")
		p := link("/htdocs/other.db")
		if !strings.Contains(p, want) || strings.Contains(p, "/home/example") {
			t.Errorf("%q : %q absent ou chemin du serveur affiché", state, want)
		}
	}
	// État recalculé à l'affichage : fichier disparu, plus de lien vers Adminer.
	setInspect("missing\t0\t\x00")
	_, page = e.get(t, "/site/www.example.test/databases")
	if !strings.Contains(page, `<span class="badge badge-red" title="The file was not found.">Not found</span>`) || strings.Contains(page, "/databases/sqlite/1/adminer") {
		t.Error("état « introuvable » non affiché")
	}

	// Ouverture dans Adminer : base de retour, Adminer SQLite du site, sans mot de passe.
	setInspect("ok\t2048\thtdocs/app/data.sqlite\x00")
	resp, _ := e.get(t, "/site/www.example.test/databases/sqlite/1/adminer")
	want := adminer.AutoLoginURL(adminer.DriverSQLite, "", adminer.Target{User: "example", Database: "/home/example/htdocs/app/data.sqlite"})
	if resp.StatusCode != 302 || resp.Header.Get("Location") != want {
		t.Fatalf("ouverture : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, body = e.get(t, want)
	env := map[string]string{}
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	if env["SOCKET"] != "sqlite" || env["W3PANEL_ADMINER_DRIVER"] != "sqlite" || env["W3PANEL_ADMINER_SERVER"] != "" ||
		env["W3PANEL_ADMINER_USER"] != "example" || env["W3PANEL_ADMINER_DB"] != "/home/example/htdocs/app/data.sqlite" || env["W3PANEL_ADMINER_PASSWORD"] != "" {
		t.Fatalf("paramètres : %v", env)
	}
	// Base d'un autre site ou inconnue : retour à l'onglet, rien d'ouvert.
	if resp, _ := e.get(t, "/site/www.example.test/databases/sqlite/99/adminer"); resp.StatusCode != 302 || resp.Header.Get("Location") != "/site/www.example.test/databases" {
		t.Errorf("base inconnue : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}

	// Déliaison : la ligne part, le fichier reste ; dernière base : Adminer SQLite arrêté ;
	// Adminer ne sert plus la base.
	resp, _ = e.postForm(t, "/site/www.example.test/databases/sqlite", url.Values{"_token": {tok}, "action": {"unlink"}, "id": {"1"}})
	if resp.StatusCode != 302 {
		t.Fatalf("déliaison : %d", resp.StatusCode)
	}
	_, page = e.get(t, "/site/www.example.test/databases")
	if !strings.Contains(page, "The SQLite database data.sqlite has been unlinked. The file was not changed.") {
		t.Error("message de déliaison absent")
	}
	stopped := false
	for _, c := range fake.Snapshot() {
		if c.Program == system.ProgRoot && strings.Join(c.Args, " ") == "service disable-now w3panel-adminer-sqlite@example" {
			stopped = true
		}
	}
	if !stopped {
		t.Error("Adminer SQLite non arrêté après la dernière déliaison")
	}
	if resp, _ := e.get(t, want); resp.StatusCode != 302 || resp.Header.Get("Location") != "/" {
		t.Errorf("Adminer après déliaison : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// Extension SQLite3 absente du PHP d'Adminer : la liaison se fait sans lancer l'Adminer SQLite
// (il devrait être relancé après l'installation de l'extension) ; l'ouverture donne le paquet
// à installer.
func TestSiteSQLiteMissingExtension(t *testing.T) {
	e := setup(t)
	e.adminerSetup(t)
	sqliteFPM(t)
	os.Remove(filepath.Join(sitesqlite.PHPConfDir, "8.4", "mods-available", "sqlite3.ini"))
	fake := &inspectRunner{Fake: &system.Fake{}}
	fake.out.Store("ok\t10\thtdocs/a.db\x00")
	e.p.System = fake
	// Client du site : seul rôle qui ouvre l'Adminer SQLite (ARC2-037).
	uid := e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	if _, err := e.p.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, 1)`, uid); err != nil {
		t.Fatal(err)
	}
	e.login(t, "bob", "bob12345!")
	_, body := e.get(t, "/site/www.example.test/databases")
	e.postForm(t, "/site/www.example.test/databases/sqlite", url.Values{"_token": {sqliteToken(t, body)}, "action": {"link"}, "file": {"/htdocs/a.db"}})
	for _, c := range fake.Snapshot() {
		if c.Program == system.ProgRoot {
			t.Errorf("commande root sans l'extension : %v", c.Args)
		}
	}
	resp, _ := e.get(t, "/site/www.example.test/databases/sqlite/1/adminer")
	_, page := e.get(t, "/site/www.example.test/databases")
	if resp.Header.Get("Location") != "/site/www.example.test/databases" || !strings.Contains(page, "The SQLite3 extension of PHP is missing on the server (package php8.4-sqlite3).") {
		t.Errorf("ouverture sans l'extension : %s", resp.Header.Get("Location"))
	}
}

// Site d'un autre client : ni liaison, ni ouverture.
func TestSiteSQLiteOtherClient(t *testing.T) {
	e := setup(t)
	e.adminerSetup(t)
	e.p.System = &system.Fake{}
	e.addUser(t, "eve", "eve12345!", account.RoleUser, false, "EEEEEEEEEEEEEEEE")
	e.p.DB.Exec(`INSERT INTO w3panel_site_sqlite (site_id, path, created_at) VALUES (1, 'htdocs/a.db', '2026-12-05 00:00:00')`)
	e.login(t, "eve", "eve12345!")
	for _, path := range []string{"/site/www.example.test/databases", "/site/www.example.test/databases/sqlite/1/adminer"} {
		if resp, _ := e.get(t, path); resp.StatusCode != 302 || resp.Header.Get("Location") != "/" {
			t.Errorf("%s : %d %s", path, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	if resp, _ := e.postForm(t, "/site/www.example.test/databases/sqlite", url.Values{"action": {"unlink"}, "id": {"1"}}); resp.StatusCode != 302 && resp.StatusCode != 403 {
		t.Errorf("déliaison : %d", resp.StatusCode)
	}
	var n int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM w3panel_site_sqlite`).Scan(&n)
	if n != 1 || len(e.p.System.(*system.Fake).Snapshot()) != 0 {
		t.Errorf("liaison touchée par un autre client : %d", n)
	}
}

// ARC2-037 : l'Adminer SQLite d'un site tourne sous le compte Linux du site, et sa réponse est
// servie sur l'origine du panneau. Elle n'est jamais servie à un compte qui voit tous les
// sites : ni lien dans l'onglet, ni ouverture, ni relais, pour l'administrateur comme pour le
// gestionnaire. Lier et délier leur restent ouverts.
func TestSiteSQLiteAdminerClientOnly(t *testing.T) {
	for _, role := range []string{account.RoleAdmin, account.RoleSiteManager} {
		t.Run(role, func(t *testing.T) {
			e := setup(t)
			e.adminerSetup(t)
			sqliteFPM(t)
			fake := &inspectRunner{Fake: &system.Fake{}}
			fake.out.Store("ok\t10\thtdocs/a.db\x00")
			e.p.System = fake
			e.addUser(t, "chef", "chef12345!", role, false, "CCCCCCCCCCCCCCCC")
			e.login(t, "chef", "chef12345!")
			_, body := e.get(t, "/site/www.example.test/databases")
			resp, _ := e.postForm(t, "/site/www.example.test/databases/sqlite", url.Values{"_token": {sqliteToken(t, body)}, "action": {"link"}, "file": {"/htdocs/a.db"}})
			if resp.StatusCode != 302 {
				t.Fatalf("liaison : %d", resp.StatusCode)
			}
			_, page := e.get(t, "/site/www.example.test/databases")
			if !strings.Contains(page, "a.db") || strings.Contains(page, "/databases/sqlite/1/adminer") || !strings.Contains(page, MsgSQLiteClientOnly) {
				t.Errorf("onglet : lien d'ouverture présent ou note absente : a.db=%v lien=%v note=%v", strings.Contains(page, "a.db"), strings.Contains(page, "/databases/sqlite/1/adminer"), strings.Contains(page, MsgSQLiteClientOnly))
			}
			before := len(fake.Snapshot())
			resp, _ = e.get(t, "/site/www.example.test/databases/sqlite/1/adminer")
			if resp.StatusCode != 302 || resp.Header.Get("Location") != "/site/www.example.test/databases" {
				t.Fatalf("ouverture : %d %s", resp.StatusCode, resp.Header.Get("Location"))
			}
			if n := len(fake.Snapshot()); n != before {
				t.Errorf("ouverture refusée : %d commande(s) lancée(s)", n-before)
			}
			// Rien n'a été mémorisé : /adminer/ ne joint pas le répondeur du site.
			_, body = e.get(t, adminer.AutoLoginURL(adminer.DriverSQLite, "", adminer.Target{User: "example", Database: "/home/example/htdocs/a.db"}))
			if strings.Contains(body, `"SOCKET":"sqlite"`) {
				t.Error("réponse de l'Adminer SQLite du site servie à un compte qui voit tous les sites")
			}
		})
	}
}

// ARC2-037 : le rôle est revérifié à chaque requête relayée. Un client qui a ouvert une base
// puis devient gestionnaire ne reçoit plus la réponse du répondeur du site.
func TestSiteSQLiteAdminerRoleRechecked(t *testing.T) {
	e := setup(t)
	e.adminerSetup(t)
	sqliteFPM(t)
	fake := &inspectRunner{Fake: &system.Fake{}}
	fake.out.Store("ok\t10\thtdocs/a.db\x00")
	e.p.System = fake
	uid := e.addUser(t, "bob", "bob12345!", account.RoleUser, false, "BBBBBBBBBBBBBBBB")
	if _, err := e.p.DB.Exec(`INSERT INTO user_sites (user_id, site_id) VALUES (?, 1)`, uid); err != nil {
		t.Fatal(err)
	}
	e.p.DB.Exec(`INSERT INTO w3panel_site_sqlite (site_id, path, created_at) VALUES (1, 'htdocs/a.db', '2026-12-29 00:00:00')`)
	e.login(t, "bob", "bob12345!")
	resp, _ := e.get(t, "/site/www.example.test/databases/sqlite/1/adminer")
	want := resp.Header.Get("Location")
	if _, body := e.get(t, want); !strings.Contains(body, `"SOCKET":"sqlite"`) {
		t.Fatalf("client : Adminer SQLite non servi (%s)", body)
	}
	if _, err := e.p.DB.Exec(`UPDATE user SET role = ? WHERE id = ?`, account.RoleSiteManager, uid); err != nil {
		t.Fatal(err)
	}
	resp, body := e.get(t, want)
	if strings.Contains(body, `"SOCKET":"sqlite"`) || resp.StatusCode != 302 || resp.Header.Get("Location") != "/" {
		t.Errorf("après le changement de rôle : %d %s %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
}

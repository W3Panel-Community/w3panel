package cli

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/alerts"
	"w3panel/internal/backup"
	"w3panel/internal/cloud"
	"w3panel/internal/databases"
	"w3panel/internal/hostadmin"
	"w3panel/internal/leftovers"
	"w3panel/internal/monitor"
	"w3panel/internal/mysqladmin"
	"w3panel/internal/notify"
	"w3panel/internal/pagecache"
	"w3panel/internal/remotebackup"
	"w3panel/internal/secret"
	"w3panel/internal/siteops"
	"w3panel/internal/system"
)

type maint struct {
	*harness
	run *system.Fake
	env func(caller string) *Env
	cwd string
	// sqlOps : comptes créés et supprimés sur le faux serveur SQL.
	sqlOps *[]string
}

func newMaint(t *testing.T) *maint {
	t.Helper()
	h := newHarness(t)
	m := &maint{harness: h, run: &system.Fake{Responses: map[string]system.FakeResponse{}}, cwd: "/home/alice/htdocs/www.a.test"}
	c, _ := secret.New([]byte("app-secret"))
	enc, _ := c.Encrypt("s3cr\"et")
	for _, q := range []string{
		`INSERT INTO database_server (id, created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, port) VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 1, 1, 'MySQL', '8.0', '127.0.0.1', 'root', '` + enc + `', 3306)`,
		`INSERT INTO site (id, created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache) VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'www.a.test', 'public', 'alice', 0, '', 0, 1)`,
		`INSERT INTO site (id, created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache) VALUES (2, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'b.test', 'public', 'bob', 0, '', 0, 0)`,
		`INSERT INTO ssh_user (site_id, created_at, updated_at, user_name) VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'alice-ssh')`,
		`INSERT INTO ssh_user (site_id, created_at, updated_at, user_name) VALUES (2, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'bob-ssh')`,
		`INSERT INTO "database" (site_id, database_server_id, created_at, updated_at, name) VALUES (1, 1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'shop')`,
	} {
		if _, err := h.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	// Faux serveur SQL : un vrai serveur ne doit jamais être contacté par les tests (C57).
	m.sqlOps = &[]string{}
	dbs := &databases.Service{DB: h.db, Cipher: c, Now: time.Now, Open: func(context.Context, mysqladmin.Server) (databases.Admin, error) {
		return &recordingAdmin{ops: m.sqlOps}, nil
	}}
	ops := &siteops.Ops{DB: h.db, Run: m.run, VhostDir: "/etc/nginx/sites-enabled", PHPRoot: "/etc/php", Now: time.Now}
	m.env = func(caller string) *Env {
		return &Env{In: strings.NewReader(""), DB: h.db, Caller: caller, Now: func() time.Time { return h.now }, Registry: Registry(), AppName: "W3Panel CLI",
			Databases: dbs, Ops: ops, Host: &hostadmin.Service{Run: m.run, BasicAuthFile: filepath.Join(t.TempDir(), "credentials"), BcryptCost: 4},
			Dumps: &backup.Dumps{DB: h.db, Databases: dbs, Run: m.run}, PageCache: &pagecache.Service{Ops: ops},
			Getwd: func() (string, error) { return m.cwd, nil }}
	}
	return m
}

func (m *maint) exec(caller string, args ...string) (int, string) {
	var out bytes.Buffer
	e := m.env(caller)
	e.Out, e.Err = &out, &out
	return Run(ctx, e, args), out.String()
}

func (m *maint) count(q string, args ...any) int {
	var n int
	m.db.QueryRow(q, args...).Scan(&n)
	return n
}

func TestSiteDeleteCommand(t *testing.T) {
	m := newMaint(t)
	if code, out := m.exec("root", "site:delete", "--domainName=nope.test", "--force"); code != 1 || out != "Site \"nope.test\" does not exist.\n" {
		t.Fatalf("%d %q", code, out)
	}
	if code, out := m.exec("root", "site:delete", "--domainName=b.test"); code != 1 || !strings.Contains(out, "confirmation required, use --force") || m.count(`SELECT COUNT(*) FROM site`) != 2 {
		t.Fatalf("sans --force : %d %q", code, out)
	}
	if code, _ := m.exec("bob", "site:delete", "--domainName=b.test", "--force"); code != 1 {
		t.Fatal("commande accessible à un utilisateur de site")
	}
	if code, out := m.exec("wpanel", "site:delete", "--domainName=b.test", "--force"); code != 0 || out != "Site b.test has been deleted.\n" {
		t.Fatalf("%d %q", code, out)
	}
	if m.count(`SELECT COUNT(*) FROM site WHERE domain_name = 'b.test'`) != 0 || m.count(`SELECT COUNT(*) FROM event WHERE event_name = 'SITE_DELETE'`) != 1 {
		t.Fatal("site ou audit")
	}
	names := strings.Join(m.run.Names(), ",")
	if !strings.Contains(names, "userdel bob") || !strings.Contains(names, "userdel bob-ssh") {
		t.Fatalf("commandes : %s", names)
	}
}

func TestDeleteAllSitesContinuesAfterFailure(t *testing.T) {
	m := newMaint(t)
	m.db.Exec(`DELETE FROM "database"`)
	m.run.Responses["userdel alice-ssh"] = system.FakeResponse{Err: errors.New("échec")}
	code, out := m.exec("wpanel", "wpanel:delete:sites")
	if code != 1 || !strings.Contains(out, "échec") || !strings.Contains(out, "Site b.test has been deleted.") {
		t.Fatalf("%d %q", code, out)
	}
	if m.count(`SELECT COUNT(*) FROM site`) != 1 {
		t.Fatal("le site en échec a été retiré de la base ou l'autre est resté")
	}
	if code, _ := m.exec("root", "wpanel:delete:sites"); code != 1 {
		t.Fatal("commande accessible au profil root")
	}
}

func TestBasicAuthCommands(t *testing.T) {
	m := newMaint(t)
	if code, out := m.exec("root", "wpanel:enable:basic-auth", "--userName=a:b", "--password=pw"); code != 1 || out != "userName: This value is not valid.\n" {
		t.Fatalf("%d %q", code, out)
	}
	if code, out := m.exec("root", "wpanel:enable:basic-auth", "--userName=admin", "--password=  "); code != 1 || !strings.Contains(out, `"--password" option requires a value`) {
		t.Fatalf("%d %q", code, out)
	}
	if len(m.run.Calls) != 0 {
		t.Fatal("commande lancée malgré une saisie refusée")
	}
	if code, out := m.exec("root", "wpanel:enable:basic-auth", "--userName=admin", "--password=pw"); code != 0 || out != "Basic Auth has been enabled.\n" {
		t.Fatalf("%d %q", code, out)
	}
	var content string
	for _, c := range m.run.Calls {
		if c.Stdin != nil && strings.HasPrefix(string(c.Stdin), "admin:$2a$04$") {
			content = string(c.Stdin)
		}
	}
	if content == "" || strings.Contains(content, "pw\n") {
		t.Fatalf("fichier d'identifiants non écrit : %+v", m.run.Calls)
	}
	// Fichier absent : rien à supprimer, succès.
	if code, out := m.exec("root", "wpanel:disable:basic-auth"); code != 0 || out != "Basic Auth has been disabled.\n" {
		t.Fatalf("%d %q", code, out)
	}
	if code, _ := m.exec("wpanel", "wpanel:disable:basic-auth"); code != 1 {
		t.Fatal("commande accessible au profil wpanel")
	}
	if m.count(`SELECT COUNT(*) FROM event WHERE event_name IN ('ADMIN_BASIC_AUTH_ENABLE', 'ADMIN_BASIC_AUTH_DISABLE')`) != 2 {
		t.Fatal("audit")
	}
}

func TestDBExportImportAccess(t *testing.T) {
	m := newMaint(t)
	for _, c := range []struct {
		caller  string
		code    int
		message string
	}{
		{"bob", 1, ""},     // utilisateur d'un autre site : refus muet (PHP)
		{"bob-ssh", 1, ""}, // utilisateur SSH d'un autre site
		{"mallory", 1, ""}, // compte inconnu
		{"alice", 0, "Database shop has been exported.\n"},
		{"alice-ssh", 0, "Database shop has been exported.\n"},
		{"root", 0, "Database shop has been exported.\n"},
	} {
		m.run.Calls = nil
		code, out := m.exec(c.caller, "db:export", "--databaseName=shop", "--file=dump.sql.gz")
		if code != c.code || out != c.message {
			t.Errorf("%s : %d %q", c.caller, code, out)
		}
		if c.code != 0 && len(m.run.Calls) != 0 {
			t.Errorf("%s : commande lancée malgré le refus", c.caller)
		}
	}
	if code, out := m.exec("alice", "db:export", "--databaseName=nope", "--file=x.sql"); code != 1 || out != "Database \"nope\" does not exist.\n" {
		t.Fatalf("%d %q", code, out)
	}
	if code, _ := m.exec("wpanel", "db:export", "--databaseName=shop", "--file=x.sql"); code != 1 {
		t.Fatal("commande accessible au profil wpanel")
	}
}

func TestDBExportCommand(t *testing.T) {
	m := newMaint(t)
	if code, _ := m.exec("alice", "db:export", "--databaseName=shop", "--file=backups/../dump.sql.gz"); code != 0 {
		t.Fatal(code)
	}
	c := m.run.Calls[len(m.run.Calls)-1]
	if c.Program != system.ProgDBExport || c.As != system.AsRoot || strings.Join(c.Args, " ") != "shop /home/alice/htdocs/www.a.test/dump.sql.gz alice gz" {
		t.Fatalf("%+v", c)
	}
	if !strings.Contains(string(c.Stdin), `password="s3cr\"et"`) || strings.Contains(strings.Join(c.Args, " "), "s3cr") {
		t.Fatalf("identifiants : %q", c.Stdin)
	}
	m.run.Calls = nil
	code, out := m.exec("root", "db:export", "--databaseName=shop", "--file=/root/dump.sql")
	if code != 1 || out != "The file must be located in /home/alice/.\n" || len(m.run.Calls) != 0 {
		t.Fatalf("%d %q %v", code, out, m.run.Names())
	}
}

func TestDBImportCommand(t *testing.T) {
	m := newMaint(t)
	m.run.Responses["test -r"] = system.FakeResponse{Err: &system.Error{Name: "test -r", Code: 1}}
	code, out := m.exec("alice-ssh", "db:import", "--databaseName=shop", "--file=/etc/shadow")
	if code != 1 || out != "File \"/etc/shadow\" does not exist.\n" {
		t.Fatalf("%d %q", code, out)
	}
	if c := m.run.Calls[0]; c.As != "alice" || strings.Join(c.Args, " ") != "-r /etc/shadow" || len(m.run.Calls) != 1 {
		t.Fatalf("lecture contrôlée sous une autre identité : %+v", m.run.Calls)
	}
	delete(m.run.Responses, "test -r")
	m.run.Calls = nil
	if code, out := m.exec("alice", "db:import", "--databaseName=shop", "--file=dump.sql.gz"); code != 0 || out != "Import into database shop was successful.\n" {
		t.Fatalf("%d %q", code, out)
	}
	c := m.run.Calls[1]
	if c.Program != system.ProgDBImport || c.As != system.AsRoot || strings.Join(c.Args, " ") != "shop /home/alice/htdocs/www.a.test/dump.sql.gz alice gz" || !strings.Contains(string(c.Stdin), "[client]") {
		t.Fatalf("%+v", c)
	}
	// Compte temporaire limité à la base, supprimé après l'import (audit AC-2).
	if !strings.Contains(string(c.Stdin), `user="lpimport-`) || strings.Contains(string(c.Stdin), `user="root"`) {
		t.Fatalf("identifiants de l'import :\n%s", c.Stdin)
	}
	if ops := *m.sqlOps; len(ops) != 2 || !strings.HasPrefix(ops[0], "create lpimport-") || !strings.HasSuffix(ops[0], " rw shop") || ops[1] != "drop "+strings.Fields(ops[0])[1] {
		t.Fatalf("compte temporaire : %v", ops)
	}
	if m.count(`SELECT COUNT(*) FROM event WHERE event_name = 'SITE_DATABASE_IMPORT'`) != 1 {
		t.Fatal("audit")
	}
}

// TestDBImportPartialReported : G-063 (essai sur la VM Ubuntu 26.04). Le client SQL en
// --force sautait les instructions en erreur et l'import passait pour réussi. Le script
// répond désormais 3 avec les messages du client : la CLI le signale, sans événement
// d'import réussi, et le compte temporaire est quand même supprimé.
func TestDBImportPartialReported(t *testing.T) {
	m := newMaint(t)
	m.run.Responses["import dans shop"] = system.FakeResponse{Err: &system.Error{Name: "import dans shop", Code: 3, Stderr: "ERROR at line 2: Not allowed in the sandbox mode\n"}}
	code, out := m.exec("alice", "db:import", "--databaseName=shop", "--file=dump.sql.gz")
	if code != 1 || out != "Import into database shop was incomplete: some statements failed: ERROR at line 2: Not allowed in the sandbox mode\n" {
		t.Fatalf("%d %q", code, out)
	}
	if m.count(`SELECT COUNT(*) FROM event WHERE event_name = 'SITE_DATABASE_IMPORT'`) != 0 {
		t.Fatal("import partiel journalisé comme réussi")
	}
	if ops := *m.sqlOps; len(ops) != 2 || !strings.HasPrefix(ops[1], "drop ") {
		t.Fatalf("compte temporaire : %v", ops)
	}
	// Autre échec du script : message d'origine, inchangé.
	m.run.Responses["import dans shop"] = system.FakeResponse{Err: &system.Error{Name: "import dans shop", Code: 1, Stderr: "gzip: stdin: not in gzip format"}}
	if code, out := m.exec("alice", "db:import", "--databaseName=shop", "--file=dump.sql.gz"); code != 1 || strings.Contains(out, "incomplete") || !strings.Contains(out, "not in gzip format") {
		t.Fatalf("%d %q", code, out)
	}
}

// TestImportScriptsReportClientErrors : G-063. Bloc « compte rendu » des deux scripts d'import
// exécuté avec un faux client : messages renvoyés sur la sortie d'erreur, code 3 si le client
// a sauté des instructions en erreur, code du client sinon ; sortie standard intacte.
func TestImportScriptsReportClientErrors(t *testing.T) {
	if _, err := os.Stat("/usr/bin/bash"); err != nil {
		t.Skip("bash absent")
	}
	for _, c := range []struct {
		script, client string
		code           int
		stderr         string
	}{
		{"w3panel-db-import", `printf 'ok\n'`, 0, ""},
		{"w3panel-db-import", `printf 'ok\n'; printf 'ERROR at line 2: Not allowed in the sandbox mode\n' >&2`, 3, "ERROR at line 2: Not allowed in the sandbox mode\n"},
		{"w3panel-db-import", `printf 'ok\n'; printf 'ERROR 1064 (42000) at line 3: You have an error\n' >&2`, 3, "ERROR 1064 (42000) at line 3: You have an error\n"},
		{"w3panel-db-import", `printf 'ok\n'; printf 'gzip: stdin: unexpected end of file\n' >&2; return 1`, 1, "gzip: stdin: unexpected end of file\n"},
		{"w3panel-pg-import", `printf 'ok\n'; printf 'psql:<stdin>:1: NOTICE:  table "t" does not exist, skipping\n' >&2`, 0, "psql:<stdin>:1: NOTICE:  table \"t\" does not exist, skipping\n"},
		{"w3panel-pg-import", `printf 'ok\n'; printf 'psql:<stdin>:3: ERROR:  syntax error at or near "x"\n' >&2`, 3, "psql:<stdin>:3: ERROR:  syntax error at or near \"x\"\n"},
	} {
		b, err := os.ReadFile(filepath.Join("..", "..", "packaging", "libexec", c.script))
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		i, j := strings.Index(s, "# --- compte rendu du client ---"), strings.Index(s, "# --- fin du compte rendu ---")
		if i < 0 || j < i || !strings.Contains(s[:i], "run_import() {") {
			t.Fatalf("%s : compte rendu introuvable", c.script)
		}
		probe := "set -o pipefail\nrun_import() { " + c.client + "; }\n" + s[i:j]
		cmd := exec.Command("/usr/bin/bash", "-c", probe)
		var stdout, stderr strings.Builder
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err = cmd.Run()
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		if code != c.code || stdout.String() != "ok\n" || stderr.String() != c.stderr {
			t.Errorf("%s %q : code %d, sortie %q, erreurs %q", c.script, c.client, code, stdout.String(), stderr.String())
		}
	}
}

func TestPermissionsReset(t *testing.T) {
	m := newMaint(t)
	if code, out := m.exec("alice", "system:permissions:reset", "--directories=770", "--files=660", "--path=.."); code != 1 || out != "Not Allowed!\n" {
		t.Fatalf("%d %q", code, out)
	}
	if code, out := m.exec("alice", "system:permissions:reset", "--directories=u+rwx", "--files=660", "--path=."); code != 1 || !strings.Contains(out, `"--directories" option must be an octal mode`) {
		t.Fatalf("%d %q", code, out)
	}
	for _, caller := range []string{"root", "mallory", ""} {
		if code, out := m.exec(caller, "system:permissions:reset", "--directories=770", "--files=660", "--path=."); code != 0 || out != "" {
			t.Fatalf("%q : %d %q", caller, code, out)
		}
	}
	if len(m.run.Calls) != 0 {
		t.Fatal("commande lancée pour un appelant sans site")
	}

	m.run.Responses["realpath"] = system.FakeResponse{Result: system.Result{Stdout: []byte("/home/alice/htdocs/www.a.test\n")}}
	if code, out := m.exec("alice", "system:permissions:reset", "--directories=770", "--files=0660", "--path=."); code != 0 || out != "Permissions have been reset.\n" {
		t.Fatalf("%d %q", code, out)
	}
	calls := m.run.Snapshot()
	if len(calls) != 4 || calls[0].As != "alice" || calls[0].Args[len(calls[0].Args)-1] != "/home/alice/htdocs/www.a.test" {
		t.Fatalf("%+v", calls)
	}
	// Propriétaires par w3panel-chown-tree, relativement au dossier personnel (audit AE-6).
	if c := calls[1]; c.Program != system.ProgChownTree || c.As != system.AsRoot || strings.Join(c.Args, " ") != "alice alice alice htdocs/www.a.test" || c.Timeout != PermissionsTimeout {
		t.Fatalf("chown : %+v", c)
	}
	if c := calls[2]; c.Program != system.ProgFind || c.As != "alice" || !strings.Contains(strings.Join(c.Args, " "), "-P /home/alice/htdocs/www.a.test -type d -exec /usr/bin/chmod 770") {
		t.Fatalf("chmod : %+v", c)
	}
	if c := calls[3]; c.As != "alice" || !strings.Contains(strings.Join(c.Args, " "), "-type f -exec /usr/bin/chmod 0660") {
		t.Fatalf("chmod : %+v", c)
	}

	// Utilisateur SSH : propriétaire <ssh>:<site>, dossier de son site accepté.
	m.run.Calls = nil
	if code, _ := m.exec("alice-ssh", "system:permissions:reset", "--directories=770", "--files=660", "--path=/home/alice/htdocs/www.a.test"); code != 0 {
		t.Fatal(code)
	}
	if c := m.run.Calls[1]; strings.Join(c.Args, " ") != "alice-ssh alice alice htdocs/www.a.test" || m.run.Calls[2].As != "alice-ssh" {
		t.Fatalf("%+v", m.run.Calls)
	}

	// Lien vers l'extérieur (chemin réel hors des dossiers) : rien, code 0.
	m.run.Calls = nil
	m.run.Responses["realpath"] = system.FakeResponse{Result: system.Result{Stdout: []byte("/etc\n")}}
	if code, out := m.exec("alice", "system:permissions:reset", "--directories=770", "--files=660", "--path=link"); code != 0 || out != "" || len(m.run.Calls) != 1 {
		t.Fatalf("%d %q %v", code, out, m.run.Names())
	}
	// Dossier voisin au nom prolongé (/home/alice2) : refusé.
	m.run.Calls = nil
	m.run.Responses["realpath"] = system.FakeResponse{Result: system.Result{Stdout: []byte("/home/alice2/x\n")}}
	if code, _ := m.exec("alice", "system:permissions:reset", "--directories=770", "--files=660", "--path=/home/alice2/x"); code != 0 || len(m.run.Calls) != 1 {
		t.Fatalf("%d %v", code, m.run.Names())
	}
	// Chemin absent dans le dossier autorisé : message du PHP.
	m.run.Responses["realpath"] = system.FakeResponse{Err: &system.Error{Name: "realpath", Code: 1}}
	if code, out := m.exec("alice", "system:permissions:reset", "--directories=770", "--files=660", "--path=missing"); code != 1 || out != "Path \"/home/alice/htdocs/www.a.test/missing\" does not exist.\n" {
		t.Fatalf("%d %q", code, out)
	}
	if code, _ := m.exec("wpanel", "system:permissions:reset", "--directories=770", "--files=660", "--path=."); code != 1 {
		t.Fatal("commande accessible au profil wpanel")
	}
}

// Purge du cache de pages (todo_cache-nginx.md) par l'utilisateur du site : site entier ou adresses
// du site, par w3panel-root ; ancien nom varnish-cache:purge gardé ; rien pour un compte SSH,
// un site statique, un cache absent ou coupé.
func TestCachePurgeCommand(t *testing.T) {
	m := newMaint(t)
	purges := func() []string {
		var out []string
		for _, c := range m.run.Calls {
			if len(c.Args) > 1 && c.Args[0] == "cache" && c.Args[1] == "purge" {
				out = append(out, strings.Join(c.Args[2:], " "))
			}
		}
		m.run.Calls = nil
		return out
	}
	// Cache absent, puis coupé : rien, code 0.
	if code, out := m.exec("alice", "cache:purge", "--purge=all"); code != 0 || out != "" || len(purges()) != 0 {
		t.Fatalf("cache absent : %d %q", code, out)
	}
	if err := pagecache.Insert(ctx, m.db, 1, &pagecache.Settings{Controller: "wordpress", Token: strings.Repeat("ab", 32), Lifetime: 60}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if code, out := m.exec("alice", "cache:purge", "--purge=all"); code != 0 || out != "" || len(purges()) != 0 {
		t.Fatalf("cache coupé : %d %q", code, out)
	}
	m.db.Exec(`UPDATE w3panel_site_page_cache SET enabled = 1`)
	for _, name := range []string{"cache:purge", "varnish-cache:purge"} {
		if code, out := m.exec("alice", name, "--purge=all"); code != 0 || out != "Page Cache has been purged.\n" {
			t.Fatalf("%s : %d %q", name, code, out)
		}
		if p := purges(); len(p) != 1 || p[0] != "www.a.test" {
			t.Fatalf("%s : %v", name, p)
		}
	}
	if code, _ := m.exec("alice", "cache:purge", "--purge=https://www.a.test/page.html?x=1, https://a.test/"); code != 0 {
		t.Fatal(code)
	}
	if p := purges(); len(p) != 2 || p[0] != "www.a.test www.a.test /page.html?x=1" || p[1] != "www.a.test a.test /" {
		t.Fatalf("pages : %v", p)
	}
	for _, v := range []string{"https://other.test/", "my-tag"} {
		if code, out := m.exec("alice", "cache:purge", "--purge="+v); code != 1 || out != "purge: This value is not valid.\n" || len(purges()) != 0 {
			t.Fatalf("%s : %d %q", v, code, out)
		}
	}
	for _, caller := range []string{"alice-ssh", "bob"} {
		if code, out := m.exec(caller, "cache:purge", "--purge=all"); code != 0 || out != "" || len(purges()) != 0 {
			t.Fatalf("%s : %d %q", caller, code, out)
		}
	}
	if code, _ := m.exec("root", "cache:purge", "--purge=all"); code != 1 {
		t.Fatal("commande accessible au profil root")
	}
}

// Les deux scripts d'export et d'import refusent les arguments invalides avant de lire
// l'entrée standard ou de lancer une commande (code 2).
func TestDumpScriptsRejectBadArguments(t *testing.T) {
	bash, err := os.Stat("/usr/bin/bash")
	if err != nil || bash.IsDir() {
		t.Skip("bash absent")
	}
	me, err := user.Current()
	if err != nil || me.Uid == "0" {
		t.Skip("compte courant inconnu ou root")
	}
	home := "/home/" + me.Username + "/x.sql"
	for _, script := range []string{"w3panel-db-export", "w3panel-db-import"} {
		path := filepath.Join("..", "..", "packaging", "libexec", script)
		for _, args := range [][]string{
			{"shop"},
			{"-shop", "/home/alice/x.sql", "alice", "plain"},
			{"shop;id", "/home/alice/x.sql", "alice", "plain"},
			{"shop", "/home/alice/x.sql", "root", "plain"},
			{"shop", "/home/alice/x.sql", "Alice", "plain"},
			{"shop", home, me.Username, "zip"},
			{"shop", "relative.sql", me.Username, "plain"},
			{"shop", "/home/" + me.Username + "/../x.sql", me.Username, "pl\nain"},
			{"shop", "/home/alice/x.sql", "w3panel-test-no-such-user", "plain"},
		} {
			cmd := exec.Command("/usr/bin/bash", append([]string{path}, args...)...)
			cmd.Stdin = strings.NewReader("[client]\npassword=x\n")
			out, err := cmd.CombinedOutput()
			var ee interface{ ExitCode() int }
			if !errors.As(err, &ee) || ee.ExitCode() != 2 {
				t.Errorf("%s %v : %v %s", script, args, err, out)
			}
		}
	}
}

func TestRemoteBackupCreateCommand(t *testing.T) {
	m := newMaint(t)
	if code, out := m.exec("wpanel", "remote-backup:create", "--delay=true"); code != 1 || out != "Remote backup is not available.\n" {
		t.Fatalf("%d %q", code, out)
	}
	rb := &remotebackup.Service{DB: m.db, System: m.run, Now: time.Now, LockFile: filepath.Join(t.TempDir(), "lock")}
	run := func(caller string) (int, string) {
		var out bytes.Buffer
		e := m.env(caller)
		e.Out, e.Err, e.RemoteBackup = &out, &out, rb
		return Run(ctx, e, []string{"remote-backup:create", "--delay=true"}), out.String()
	}
	if code, out := run("wpanel"); code != 0 || out != "" || len(m.run.Calls) != 0 {
		t.Fatalf("sans configuration : %d %q", code, out)
	}
	m.db.Exec(`INSERT INTO config ("key", value) VALUES ('remote_backup_storage_provider', 'custom-rclone'), ('remote_backup_enabled', '1'), ('remote_backup_storage_directory', 'backups'), ('remote_backup_retention_period', '7')`)
	m.run.Responses["sauvegarde distante de www.a.test"] = system.FakeResponse{Err: errors.New("quota")}
	m.run.Responses["rclone ls"] = system.FakeResponse{Result: system.Result{Stdout: []byte("[]")}}
	if code, out := run("wpanel"); code != 1 || !strings.Contains(out, "1 failure") {
		t.Fatalf("échec non signalé : %d %q", code, out)
	}
	if code, _ := run("root"); code != 1 {
		t.Fatal("commande accessible au profil root")
	}
	// G-267 (LP-AUDIT-148) : verrou pris par une autre sauvegarde ou une restauration :
	// sauvegarde sautée, notifiée.
	unlock, err := system.LockFile(ctx, rb.LockFile, true, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	m.db.Exec(`DELETE FROM notification`)
	if code, out := run("wpanel"); code != 1 || !strings.Contains(out, "already running") {
		t.Fatalf("verrou pris : %d %q", code, out)
	}
	var subject string
	m.db.QueryRow(`SELECT subject FROM notification`).Scan(&subject)
	if subject != RemoteBackupSkippedSubject {
		t.Fatalf("sauvegarde sautée non notifiée : %q", subject)
	}
}

// G-267 (LP-AUDIT-016) : tasks:check, profil wpanel ; premier passage sans alerte.
func TestTasksCheckCommand(t *testing.T) {
	m := newMaint(t)
	host := t.TempDir()
	paths := leftovers.Paths{GroupFile: filepath.Join(host, "group"), HomeRoot: filepath.Join(host, "home"), VhostDir: filepath.Join(host, "sites-enabled"), CronDir: filepath.Join(host, "cron.d"), PanelGID: -1}
	os.WriteFile(paths.GroupFile, []byte("w3panel-sites:x:980:alice,bob\n"), 0o644)
	defer func(old func() leftovers.Paths) { leftoverPaths = old }(leftoverPaths)
	leftoverPaths = func() leftovers.Paths { return paths }
	var out bytes.Buffer
	e := m.env("wpanel")
	e.Out, e.Err = &out, &out
	// Premier passage : aucune tâche en retard ; seul l'avertissement « rien hors du serveur »
	// (LP-AUDIT-205 : ni sauvegarde distante ni instantanés automatiques réglés).
	if code := Run(ctx, e, []string{"tasks:check"}); code != 0 || out.String() != "No backup outside this server\n" {
		t.Fatalf("premier passage : %d %q", code, out.String())
	}
	// OPS-01 (G-371) : compte et vhost restés sans site après une création interrompue :
	// notification d'avertissement qui les nomme ; rien n'est supprimé.
	os.WriteFile(paths.GroupFile, []byte("w3panel-sites:x:980:alice,bob,ghost\n"), 0o644)
	os.MkdirAll(paths.VhostDir, 0o755)
	vhost := filepath.Join(paths.VhostDir, "ghost.conf")
	os.WriteFile(vhost, []byte("server {}\n"), 0o640)
	old := m.now.Add(-2 * time.Hour)
	os.Chtimes(vhost, old, old)
	out.Reset()
	if code := Run(ctx, e, []string{"tasks:check"}); code != 0 || !strings.Contains(out.String(), LeftoversSubject) || !strings.Contains(out.String(), "ghost") {
		t.Fatalf("restes : %d %q", code, out.String())
	}
	var sev int
	var msg string
	if err := m.db.QueryRow(`SELECT severity, message FROM notification WHERE subject = ?`, LeftoversSubject).Scan(&sev, &msg); err != nil || sev != notify.SeverityWarning || !strings.Contains(msg, vhost) || !strings.Contains(msg, "ghost") {
		t.Fatalf("notification des restes : %v %d %q", err, sev, msg)
	}
	if _, err := os.Stat(vhost); err != nil {
		t.Error("vhost supprimé par l'inventaire")
	}
	e = m.env("root")
	e.Out, e.Err = &out, &out
	if code := Run(ctx, e, []string{"tasks:check"}); code != 1 {
		t.Fatal("commande accessible au profil root")
	}
}

type cliStubCloud struct{ created int }

func (s *cliStubCloud) Check(context.Context) error                         { return nil }
func (s *cliStubCloud) DefaultName(context.Context) (string, error)         { return "web1", nil }
func (s *cliStubCloud) Snapshots(context.Context) ([]cloud.Snapshot, error) { return nil, nil }
func (s *cliStubCloud) Delete(context.Context, string) (*cloud.Snapshot, error) {
	return nil, nil
}
func (s *cliStubCloud) Create(context.Context, string, bool) (string, error) {
	s.created++
	return "x", nil
}
func (s *cliStubCloud) Clean(context.Context, time.Time) error { return nil }

func TestCloudSnapshotCommands(t *testing.T) {
	m := newMaint(t)
	stub := &cliStubCloud{}
	specs := cloud.Specs(nil)
	for _, sp := range specs {
		sp.New = func([]string, string) cloud.Provider { return stub }
	}
	run := func(caller string, args ...string) (int, string) {
		var out bytes.Buffer
		e := m.env(caller)
		e.Out, e.Err, e.Cloud, e.CloudSpecs = &out, &out, &cloud.Service{DB: m.db, Now: time.Now}, specs
		return Run(ctx, e, args), out.String()
	}
	if code, out := run("wpanel", "hetzner:snapshot:create", "--frequency=abc"); code != 1 || !strings.Contains(out, `"--frequency" option must be a number of hours`) {
		t.Fatalf("%d %q", code, out)
	}
	m.db.Exec(`INSERT INTO config ("key", value) VALUES ('cloud', 'vultr'), ('hetzner_api_token', 't'), ('hetzner_automatic_snapshots', '1'), ('hetzner_snapshots_frequency', '3')`)
	if code, _ := run("wpanel", "hetzner:snapshot:create", "--frequency=3"); code != 0 || stub.created != 0 {
		t.Fatal("lancée sur une machine Vultr")
	}
	m.db.Exec(`UPDATE config SET value = 'hetzner' WHERE "key" = 'cloud'`)
	if code, _ := run("wpanel", "hetzner:snapshot:create", "--frequency=6"); code != 0 || stub.created != 0 {
		t.Fatal("lancée pour une autre fréquence")
	}
	if code, out := run("wpanel", "hetzner:snapshot:create", "--frequency=3"); code != 0 || out != "" || stub.created != 1 {
		t.Fatalf("%d %q %d", code, out, stub.created)
	}
	if code, _ := run("root", "hetzner:snapshot:create", "--frequency=3"); code != 1 {
		t.Fatal("commande accessible au profil root")
	}
	// AWS (aws:image:create) et GCE : même tâche, déclenchée par leurs propres clés.
	m.db.Exec(`UPDATE config SET value = 'aws' WHERE "key" = 'cloud'`)
	m.db.Exec(`INSERT INTO config ("key", value) VALUES ('aws_access_key', 'AKIA'), ('aws_secret_access_key', 's'), ('aws_automatic_images', '1'), ('aws_images_frequency', '24'),
		('gce_service_account_keys', '{}'), ('gce_automatic_snapshots', '1'), ('gce_snapshots_frequency', '1')`)
	if code, _ := run("wpanel", "aws:image:create", "--frequency=24"); code != 0 || stub.created != 2 {
		t.Fatal("aws:image:create", stub.created)
	}
	if code, _ := run("wpanel", "gce:snapshot:create", "--frequency=1"); code != 0 || stub.created != 2 {
		t.Fatal("gce:snapshot:create lancée sur une machine AWS")
	}
	m.db.Exec(`UPDATE config SET value = 'gce' WHERE "key" = 'cloud'`)
	if code, _ := run("wpanel", "gce:snapshot:create", "--frequency=1"); code != 0 || stub.created != 3 {
		t.Fatal("gce:snapshot:create", stub.created)
	}
}

// recordingAdmin : faux serveur SQL qui note les comptes créés et supprimés.
type recordingAdmin struct{ ops *[]string }

func (r *recordingAdmin) HasDatabase(context.Context, string) (bool, error) { return true, nil }
func (r *recordingAdmin) CreateDatabase(context.Context, string) error      { return nil }
func (r *recordingAdmin) DropDatabase(context.Context, string) error        { return nil }
func (r *recordingAdmin) CreateUser(_ context.Context, u, _, perm, d string) error {
	*r.ops = append(*r.ops, "create "+u+" "+perm+" "+d)
	return nil
}
func (r *recordingAdmin) DropUser(_ context.Context, u, _ string) error {
	*r.ops = append(*r.ops, "drop "+u)
	return nil
}
func (r *recordingAdmin) SuspendUser(_ context.Context, u string) error {
	*r.ops = append(*r.ops, "suspend "+u)
	return nil
}
func (r *recordingAdmin) ReplaceUser(context.Context, string, string, string, string) error {
	return nil
}
func (r *recordingAdmin) Close() error { return nil }

// TestDBImportScriptSandboxed : le script d'import lance le client SQL sous l'identité du
// site, en « --sandbox », jamais en root (audit AC-2).
func TestDBImportScriptSandboxed(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "packaging", "libexec", "w3panel-db-import"))
	if err != nil {
		t.Fatal(err)
	}
	script := string(b)
	if !strings.Contains(script, `| /usr/sbin/runuser -u "$user" -- /usr/bin/bash -c '`) ||
		!strings.Contains(script, `exec /usr/bin/mariadb --defaults-extra-file=/dev/fd/3 "${ssl[@]}" --sandbox "$2" -- "$1" 3< <(`) {
		t.Fatal("client SQL hors sandbox ou en root")
	}
	// "$2" : l'une des deux options écrites dans le script, jamais une valeur reçue (G-464).
	if !strings.Contains(script, "\noptions=--force\n[ -z \"$strict\" ] || options=--default-character-set=utf8mb4\n") ||
		strings.Count(script, "options=") != 2 || !strings.Contains(script, `w3panel-db-import "$db" "$options" 3< <(`) {
		t.Fatal("option du client SQL venue d'ailleurs que du script")
	}
	// Les tubes rouverts par le client sont créés par le shell de l'utilisateur, pas
	// par root (un tube de root, en 0600, ne se rouvre pas sous une autre identité).
	if strings.Contains(script, `-- /usr/bin/mariadb`) {
		t.Fatal("client SQL lancé directement avec un tube créé par root")
	}
	if strings.Contains(script, "| /usr/bin/mysql") || strings.Contains(script, "| /usr/bin/mariadb") {
		t.Fatal("client SQL lancé en root")
	}
}

// TestDBScriptsSplitCA : les scripts de dump et d'import séparent les options [client] du
// certificat d'autorité qui les suit (L93) ; sans certificat, tout reste dans les options.
func TestDBScriptsSplitCA(t *testing.T) {
	if _, err := os.Stat("/usr/bin/bash"); err != nil {
		t.Skip("bash absent")
	}
	opts := "[client]\nhost=\"db\"\npassword=\"a-----BEGIN b\"\n"
	ca := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n"
	for _, script := range []string{"w3panel-db-export", "w3panel-db-import"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "packaging", "libexec", script))
		if err != nil {
			t.Fatal(err)
		}
		s := string(b)
		i, j := strings.Index(s, "input=$(/usr/bin/cat)"), strings.Index(s, "# --- fin du découpage ---")
		if i < 0 || j < i {
			t.Fatalf("%s : découpage introuvable", script)
		}
		probe := s[i:j] + "printf 'CFG<%s>\\nCA<%s>' \"$cfg\" \"$ca\"\n"
		for _, c := range []struct{ in, cfg, ca string }{
			{opts + ca, strings.TrimSuffix(opts, "\n"), strings.TrimSuffix(ca, "\n")},
			{opts, strings.TrimSuffix(opts, "\n"), ""},
		} {
			cmd := exec.Command("/usr/bin/bash", "-c", probe)
			cmd.Stdin = strings.NewReader(c.in)
			out, err := cmd.Output()
			if want := "CFG<" + c.cfg + ">\nCA<" + c.ca + ">"; err != nil || string(out) != want {
				t.Errorf("%s : %v\n%s\nattendu :\n%s", script, err, out, want)
			}
		}
	}
}

// Dossier de l'appelant transmis par wpanelctlWrapper (G-062) : chemin absolu seulement,
// sinon dossier courant.
func TestWorkingDirectoryFromWrapper(t *testing.T) {
	e := &Env{}
	t.Setenv("WPANELCTL_PWD", "/home/shop/htdocs/../backups")
	if got, err := e.workingDirectory(); err != nil || got != "/home/shop/backups" {
		t.Errorf("WPANELCTL_PWD : %q %v", got, err)
	}
	wd, _ := os.Getwd()
	for _, v := range []string{"", "relatif/x"} {
		t.Setenv("WPANELCTL_PWD", v)
		if got, _ := e.workingDirectory(); got != wd {
			t.Errorf("%q : %q au lieu du dossier courant", v, got)
		}
	}
}

// G-265 (LP-AUDIT-142) : remote-backup:key-file (lancée par w3panel-setup après la copie de
// la clé) : chemin hors de /root/.config/rclone/keys refusé ; sans sauvegarde SFTP par clé,
// rien n'est changé ; sinon le réglage est mis à jour.
func TestRemoteBackupKeyFile(t *testing.T) {
	h := newHarness(t)
	if code, out, errOut := h.run("root", "", false, "remote-backup:key-file", "--path=/root/.ssh/id_ed25519"); code != 1 || !strings.Contains(out+errOut, "/root/.config/rclone/keys/") {
		t.Fatalf("clé de root : %d %q %q", code, out, errOut)
	}
	if code, out, _ := h.run("root", "", false, "remote-backup:key-file", "--path=/root/.config/rclone/keys/backup"); code != 0 || !strings.Contains(out, "nothing changed") {
		t.Fatalf("sans sauvegarde SFTP : %d %q", code, out)
	}
	for k, v := range map[string]string{"storage_provider": "sftp", "authentication_method": "key", "key_file": "/root/.ssh/backup"} {
		h.db.Exec(`INSERT INTO config ("key", value) VALUES (?, ?)`, "remote_backup_"+k, v)
	}
	if code, out, errOut := h.run("root", "", false, "remote-backup:key-file", "--path=/root/.config/rclone/keys/backup"); code != 0 {
		t.Fatalf("mise à jour : %d %q %q", code, out, errOut)
	}
	var got string
	h.db.QueryRow(`SELECT value FROM config WHERE "key" = 'remote_backup_key_file'`).Scan(&got)
	if got != "/root/.config/rclone/keys/backup" {
		t.Fatalf("réglage : %q", got)
	}
	if code, _, _ := h.run("wpanel", "", false, "remote-backup:key-file", "--path=/root/.config/rclone/keys/backup"); code != 1 {
		t.Fatal("commande ouverte au compte wpanel")
	}
}

// G-267 (LP-AUDIT-014, 015) : monitor:check, profil wpanel ; un service en échec est signalé.
func TestMonitorCheckCommand(t *testing.T) {
	m := newMaint(t)
	var out bytes.Buffer
	e := m.env("wpanel")
	e.Out, e.Err = &out, &out
	e.Monitor = &monitor.Checker{
		Statfs:  func(string) (monitor.Usage, error) { return monitor.Usage{Blocks: 100, BlocksFree: 50}, nil },
		Meminfo: func() (monitor.Memory, error) { return monitor.Memory{TotalKiB: 100, AvailableKiB: 50}, nil },
		UnitState: func(u string) (string, string, error) {
			return "loaded", map[bool]string{true: "failed", false: "active"}[u == "nginx"], nil
		},
		PHPVersions: func() []string { return nil },
	}
	if code := Run(ctx, e, []string{"monitor:check"}); code != 0 || !strings.Contains(out.String(), "Service not running: nginx") {
		t.Fatalf("%d %q", code, out.String())
	}
	e = m.env("root")
	e.Out, e.Err = &out, &out
	if code := Run(ctx, e, []string{"monitor:check"}); code != 1 {
		t.Fatal("commande accessible au profil root")
	}
}

// LP-AUDIT-188 : panneau (seul émetteur des alertes) arrêté : monitor:check envoie lui-même les
// alertes en attente (le curseur commun des alertes avance).
func TestMonitorCheckDispatchesWhenPanelDown(t *testing.T) {
	m := newMaint(t)
	var out bytes.Buffer
	e := m.env("wpanel")
	e.Out, e.Err = &out, &out
	c, _ := secret.New([]byte("app-secret"))
	e.Alerts = &alerts.Service{DB: m.db, Cipher: c, Host: "srv1", Now: time.Now}
	e.Monitor = &monitor.Checker{
		Statfs:  func(string) (monitor.Usage, error) { return monitor.Usage{Blocks: 100, BlocksFree: 50}, nil },
		Meminfo: func() (monitor.Memory, error) { return monitor.Memory{TotalKiB: 100, AvailableKiB: 50}, nil },
		UnitState: func(u string) (string, string, error) {
			return "loaded", map[bool]string{true: "failed", false: "active"}[u == "w3panel"], nil
		},
		UnitEnabled: func(u string) bool { return u == "w3panel" },
		LoadAvg:     func() (float64, error) { return 0.1, nil },
		OOMKills:    func() (uint64, error) { return 0, nil },
		PHPVersions: func() []string { return nil },
	}
	if code := Run(ctx, e, []string{"monitor:check"}); code != 0 || !strings.Contains(out.String(), "Service not running: w3panel") {
		t.Fatalf("%d %q", code, out.String())
	}
	var cursor string
	m.db.QueryRow(`SELECT value FROM config WHERE "key" = ?`, alerts.CursorKey).Scan(&cursor)
	if cursor == "" {
		t.Fatal("alertes en attente non traitées par monitor:check")
	}
}

package sitestaging

import (
	"bytes"
	"compress/gzip"

	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"w3panel/internal/databases"
	"w3panel/internal/module"
	"w3panel/internal/sqlserver"
	"w3panel/internal/system"
)

// Essais contre de vrais serveurs jetables et un vrai WordPress, seulement s'ils sont désignés :
//
//	W3PANEL_TEST_MYSQL, W3PANEL_TEST_PG       hôte:port:utilisateur:mot de passe
//	W3PANEL_TEST_PG_BIN                       dossier de pg_dump et de psql
//	W3PANEL_TEST_WP                           dossier d'un WordPress téléchargé, jamais modifié
//
// Les bases créées portent des noms fixes et sont supprimées. mysqldump, mariadb et wp : ceux de la
// machine, avec les options des scripts de packaging/libexec.

// realServer prépare la fixture avec les vrais serveurs SQL et le vrai wp-cli.
func realServer(t *testing.T) fixture {
	t.Helper()
	f := setup(t)
	f.Databases.Open = databases.OpenReal
	for i, name := range []string{"W3PANEL_TEST_MYSQL", "W3PANEL_TEST_PG"} {
		p := strings.SplitN(os.Getenv(name), ":", 4)
		if len(p) != 4 {
			continue
		}
		enc, err := f.Databases.Cipher.Encrypt(p[3])
		if err != nil {
			t.Fatal(err)
		}
		f.exec(`UPDATE database_server SET host = ?, port = ?, user_name = ?, password = ? WHERE id = ?`, p[0], p[1], p[2], enc, i+1)
	}
	f.m.real = f.realCommand
	return f
}

// realCommand lance la vraie commande ; les chemins de /home sont ceux du dossier temporaire.
func (f fixture) realCommand(c system.Cmd, out io.Writer) (int, error) {
	var errb bytes.Buffer
	run := func(cmd *exec.Cmd, in io.Reader, out io.Writer) (int, error) {
		cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, &errb
		err := cmd.Run()
		if bad := strings.Contains(errb.String(), "ERROR"); err != nil || (bad && c.Program != system.ProgWp) {
			if slices.Contains(c.OKCodes, cmd.ProcessState.ExitCode()) {
				return cmd.ProcessState.ExitCode(), nil
			}
			return 1, fmt.Errorf("%s : %v : %s", c.Name, err, errb.String())
		}
		return 0, nil
	}
	if c.Program == system.ProgWp {
		args := slices.Clone(c.Args)
		args[0] = strings.Replace(args[0], "=/home/", "="+f.m.path("/home")+"/", 1)
		return run(exec.Command("wp", args...), bytes.NewReader(c.Stdin), out)
	}
	base, file := c.Args[0], f.m.path(c.Args[1])
	var client func(program string, args ...string) *exec.Cmd
	if c.Program == system.ProgPGExport || c.Program == system.ProgPGImport {
		l := strings.Split(string(c.Stdin), "\n") // hôte, port, utilisateur, mot de passe
		client = func(program string, args ...string) *exec.Cmd {
			cmd := exec.Command(filepath.Join(os.Getenv("W3PANEL_TEST_PG_BIN"), program), append(args, "--no-password", "-h", l[0], "-p", l[1], "-U", l[2], "-d", base)...)
			cmd.Env = append(os.Environ(), "PGPASSWORD="+l[3], "PGSSLMODE=disable")
			return cmd
		}
	} else {
		opts := filepath.Join(f.t.TempDir(), "client.cnf")
		if err := os.WriteFile(opts, c.Stdin, 0o600); err != nil {
			return 1, err
		}
		client = func(program string, args ...string) *exec.Cmd {
			return exec.Command(program, append(append([]string{"--defaults-extra-file=" + opts}, args...), "--", base)...)
		}
	}
	switch c.Program {
	case system.ProgDBExport, system.ProgPGExport:
		cmd := client("mysqldump", "--force", "--opt", "--single-transaction", "--quick")
		if c.Program == system.ProgPGExport {
			cmd = client("pg_dump", "--no-owner", "--no-privileges", "--clean", "--if-exists", "--format=plain")
		}
		w, err := os.Create(file)
		if err != nil {
			return 1, err
		}
		defer w.Close()
		zw := gzip.NewWriter(w)
		defer zw.Close()
		return run(cmd, nil, zw)
	}
	r, err := os.Open(file)
	if err != nil {
		return 1, err
	}
	defer r.Close()
	zr, err := gzip.NewReader(r)
	if err != nil {
		return 1, err
	}
	if c.Program == system.ProgPGImport {
		return run(client("psql", "-X", "-q", "-v", "ON_ERROR_STOP=0"), zr, io.Discard)
	}
	return run(client("mariadb", "--force"), zr, io.Discard)
}

// addReal crée une base de la production et son utilisateur ; tout est supprimé à la fin, Staging
// compris.
func (f fixture) addReal(siteID int64, family, name, user string) {
	f.t.Helper()
	v, err := f.Databases.AddDatabaseCollate(ctx, family, siteID, name, user, prodPassword, "")
	if err != nil || len(v) > 0 {
		f.t.Fatalf("base %s : %v %v", name, v, err)
	}
	server := int64(1)
	if family == sqlserver.FamilyPostgreSQL {
		server = 2
	}
	f.t.Cleanup(func() {
		sv, err := f.Databases.ServerByID(ctx, server)
		if err != nil {
			f.t.Fatal(err)
		}
		a, err := databases.OpenReal(ctx, sv.Server)
		if err != nil {
			f.t.Fatal(err)
		}
		defer a.Close()
		for _, p := range []string{"staging-", ""} {
			_ = a.DropUser(ctx, p+user, p+name)
			_ = a.DropDatabase(ctx, p+name)
		}
	})
}

// as lance des requêtes sous un utilisateur SQL d'un site et rend la sortie, sans en-tête.
func (f fixture) as(siteID int64, database, queries string) string {
	f.t.Helper()
	conns, err := f.Databases.SiteConnections(ctx, siteID)
	if err != nil {
		f.t.Fatal(err)
	}
	i := slices.IndexFunc(conns, func(c databases.SiteConnection) bool { return c.Database == database })
	if i < 0 {
		f.t.Fatalf("%s : pas de connexion", database)
	}
	c := conns[i]
	port := fmt.Sprint(c.Server.Port)
	cmd := exec.Command("mariadb", "--no-defaults", "-h", c.Server.Host, "-P", port, "-u", c.User, "-N", "-B", database)
	if c.Server.Family() == sqlserver.FamilyPostgreSQL {
		cmd = exec.Command(filepath.Join(os.Getenv("W3PANEL_TEST_PG_BIN"), "psql"), "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-h", c.Server.Host, "-p", port, "-U", c.User, "-d", database)
	}
	cmd.Env = append(os.Environ(), "MYSQL_PWD="+c.Password, "PGPASSWORD="+c.Password, "PGSSLMODE=disable")
	cmd.Stdin = strings.NewReader(queries)
	out, err := cmd.CombinedOutput()
	if err != nil {
		f.t.Fatalf("%s : %v : %s", database, err, out)
	}
	return strings.TrimSpace(string(out))
}

func need(t *testing.T, names ...string) {
	t.Helper()
	for _, n := range names {
		if os.Getenv(n) == "" {
			t.Skip(n + " non défini : aucun serveur touché")
		}
	}
}

// Bases avec vues, déclencheurs et procédures : copiées, utilisables par l'utilisateur SQL du
// Staging, vidées de ses ajouts par une actualisation et remises par un retour arrière. Une
// écriture en Staging ne touche jamais la production.
func TestRealDatabases(t *testing.T) {
	for _, tc := range []struct{ family, env, objects string }{
		{sqlserver.FamilyMySQL, "W3PANEL_TEST_MYSQL", `CREATE TABLE produits (id INT AUTO_INCREMENT PRIMARY KEY, nom VARCHAR(50)) DEFAULT CHARSET=utf8mb4; CREATE TABLE journal (nom VARCHAR(50));
			CREATE VIEW noms AS SELECT nom FROM produits;
			DELIMITER //
			CREATE TRIGGER trace AFTER INSERT ON produits FOR EACH ROW BEGIN INSERT INTO journal VALUES (NEW.nom); END//
			DELIMITER ;
			INSERT INTO produits (nom) VALUES ('café'), ('DEFINER=` + "`a`@`%`" + `');`},
		{sqlserver.FamilyPostgreSQL, "W3PANEL_TEST_PG", `CREATE TABLE produits (id serial PRIMARY KEY, nom text); CREATE TABLE journal (nom text);
			CREATE VIEW noms AS SELECT nom FROM produits;
			CREATE FUNCTION tracer() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN INSERT INTO journal VALUES (NEW.nom); RETURN NEW; END $$;
			CREATE TRIGGER trace AFTER INSERT ON produits FOR EACH ROW EXECUTE FUNCTION tracer();
			INSERT INTO produits (nom) VALUES ('café'), ('DEFINER=` + "`a`@`%`" + `');`},
	} {
		t.Run(tc.family, func(t *testing.T) {
			need(t, tc.env)
			if tc.family == sqlserver.FamilyPostgreSQL {
				need(t, "W3PANEL_TEST_PG_BIN")
			}
			f := realServer(t)
			id := f.site("php", "Generic", "example.com", map[string]string{"index.php": "x"})
			f.addReal(id, tc.family, "stgtestdb", "stgtestus")
			f.as(id, "stgtestdb", tc.objects)
			const all = "SELECT COUNT(*) FROM noms; SELECT COUNT(*) FROM journal; SELECT nom FROM produits ORDER BY id;"
			prod := f.as(id, "stgtestdb", all)
			if want := "2\n2\ncafé\nDEFINER=`a`@`%`"; prod != want {
				t.Fatalf("production : %q", prod)
			}
			res, err := f.Create(ctx, createRequest(id))
			if err != nil {
				t.Fatal(err)
			}
			const stg = "staging-stgtestdb"
			if got := f.as(res.StagingID, stg, all); got != prod {
				t.Fatalf("copie : %q", got)
			}
			// Vue et déclencheur utilisables ; table ajoutée en Staging.
			if got := f.as(res.StagingID, stg, "INSERT INTO produits (nom) VALUES ('essai'); CREATE TABLE ajout (i INT); "+all); !strings.HasPrefix(got, "3\n3\n") {
				t.Fatalf("Staging : %q", got)
			}
			if got := f.as(id, "stgtestdb", all); got != prod {
				t.Fatalf("production modifiée : %q", got)
			}
			// Import en échec : le Staging revient comme avant, vue et déclencheur compris.
			r := module.StagingRefresh{ProductionID: id, StagingID: res.StagingID}
			fail := true
			f.m.setHook(func(c system.Cmd) error {
				if fail && (c.Program == system.ProgDBImport || c.Program == system.ProgPGImport) {
					fail = false
					return fmt.Errorf("import coupé")
				}
				return nil
			})
			if _, err := f.Refresh(ctx, r); err == nil || !strings.Contains(err.Error(), "import coupé") || strings.Contains(err.Error(), "put back") {
				t.Fatalf("%v", err)
			}
			if got := f.as(res.StagingID, stg, "INSERT INTO ajout VALUES (1); INSERT INTO produits (nom) VALUES ('bis'); "+all); !strings.HasPrefix(got, "4\n4\n") {
				t.Fatalf("retour arrière : %q", got)
			}
			if _, err := f.Refresh(ctx, r); err != nil {
				t.Fatal(err)
			}
			if got := f.as(res.StagingID, stg, all); got != prod {
				t.Fatalf("actualisation : %q", got)
			}
			if got := f.as(res.StagingID, stg, "SELECT COUNT(*) FROM information_schema.tables WHERE table_name = 'ajout';"); got != "0" {
				t.Fatalf("table du Staging encore là : %s", got)
			}
			if got := f.as(id, "stgtestdb", all); got != prod {
				t.Fatalf("production modifiée : %q", got)
			}
		})
	}
}

// WordPress installé par wp-cli, simple puis en réseau de sites : le Staging répond à sa propre
// adresse avec sa propre base, la production garde la sienne.
func TestRealWordPress(t *testing.T) {
	for _, network := range []bool{false, true} {
		t.Run(map[bool]string{false: "simple", true: "réseau"}[network], func(t *testing.T) {
			need(t, "W3PANEL_TEST_MYSQL", "W3PANEL_TEST_WP")
			f := realServer(t)
			id := f.site("php", "WordPress", "example.com", nil)
			f.addReal(id, sqlserver.FamilyMySQL, "stgwpdb", "stgwpus")
			root := "/home/example/htdocs/example.com"
			if err := os.MkdirAll(f.m.path("/home/example/htdocs"), 0o755); err != nil {
				t.Fatal(err)
			}
			if out, err := exec.Command("cp", "-r", os.Getenv("W3PANEL_TEST_WP"), f.m.path(root)).CombinedOutput(); err != nil {
				t.Fatalf("%v %s", err, out)
			}
			wp := func(root string, args ...string) string {
				t.Helper()
				var errb bytes.Buffer
				cmd := exec.Command("wp", append([]string{"--path=" + f.m.path(root), "--skip-plugins", "--skip-themes"}, args...)...)
				cmd.Stderr = &errb
				out, err := cmd.Output()
				if err != nil {
					t.Fatalf("wp %v : %v : %s", args, err, errb.String())
				}
				return strings.TrimSpace(string(out))
			}
			conns, err := f.Databases.SiteConnections(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			host := fmt.Sprintf("%s:%d", conns[0].Server.Host, conns[0].Server.Port)
			wp(root, "config", "create", "--dbhost="+host, "--dbname=stgwpdb", "--dbuser=stgwpus", "--dbpass="+prodPassword, "--dbprefix=px_")
			install := []string{"core", "install"}
			if network {
				install = []string{"core", "multisite-install"}
			}
			wp(root, append(install, "--url=https://example.com", "--title=Essai", "--admin_user=essai", "--admin_password=Essai-1234567", "--admin_email=info@example.com", "--skip-email")...)
			if network {
				wp(root, "site", "create", "--slug=shop", "--email=info@example.com")
			}
			post := wp(root, "post", "create", "--post_status=publish", "--post_title=Lien", "--porcelain",
				`--post_content=<a href="https://example.com/a">a</a> https:\/\/example.com\/b info@example.com https://www.example.com/c`)
			wp(root, "option", "add", "serialise", `{"u":"https://example.com/long/chemin","d":"/home/example/htdocs/example.com/x"}`, "--format=json")
			guid := wp(root, "post", "get", post, "--field=guid")
			state := func() string {
				return f.as(id, "stgwpdb", "SELECT option_name, option_value FROM px_options WHERE option_name IN ('home', 'siteurl', 'serialise') ORDER BY 1; SELECT post_content FROM px_posts;")
			}
			before, config := state(), wp(root, "config", "list", "--format=json")

			res, err := f.Create(ctx, createRequest(id))
			if err != nil {
				t.Fatal(err)
			}
			if !res.WordPress || len(res.Warnings) > 0 {
				t.Fatalf("%+v", res)
			}
			const staging = "/home/staging-example/htdocs/staging.example.com"
			check := func() {
				t.Helper()
				for _, c := range []struct {
					want string
					args []string
				}{
					{"https://staging.example.com", []string{"option", "get", "home"}},
					{"https://staging.example.com", []string{"option", "get", "siteurl"}},
					{`{"u":"https:\/\/staging.example.com\/long\/chemin","d":"\/home\/staging-example\/htdocs\/staging.example.com\/x"}`, []string{"option", "get", "serialise", "--format=json"}},
					{`<a href="https://staging.example.com/a">a</a> https:\/\/staging.example.com\/b info@example.com https://staging.example.com/c`, []string{"post", "get", post, "--field=content"}},
					{guid, []string{"post", "get", post, "--field=guid"}},
					{"staging-stgwpdb", []string{"config", "get", "DB_NAME"}},
					{"staging", []string{"config", "get", "WP_ENVIRONMENT_TYPE"}},
				} {
					if got := wp(staging, c.args...); got != c.want {
						t.Errorf("wp %v : %s", c.args, got)
					}
				}
				if network {
					if got := wp(staging, "site", "list", "--field=url"); strings.Contains(got, "//example.com") || !strings.Contains(got, "//staging.example.com/shop/") {
						t.Errorf("sites du réseau : %s", got)
					}
					if got := wp(staging, "option", "get", "home", "--url=staging.example.com/shop"); !strings.HasSuffix(got, "//staging.example.com/shop") {
						t.Errorf("second site : %s", got)
					}
				}
				if state() != before || wp(root, "config", "list", "--format=json") != config {
					t.Error("production modifiée")
				}
			}
			check()
			wp(staging, "option", "update", "home", "https://essai.example.org")
			if _, err := f.Refresh(ctx, module.StagingRefresh{ProductionID: id, StagingID: res.StagingID}); err != nil {
				t.Fatal(err)
			}
			check()
		})
	}
}

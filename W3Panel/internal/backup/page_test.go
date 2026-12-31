package backup

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"w3panel/internal/databases"
	"w3panel/internal/mysqladmin"
	"w3panel/internal/sqlserver"
	"w3panel/internal/system"
)

// machine lance pour de vrai les commandes de fichiers, /home étant un dossier temporaire ; les
// scripts d'export et d'import passent par script.
type machine struct {
	t      *testing.T
	root   string
	bsdtar string
	script func(c system.Cmd) (int, string)

	mu    sync.Mutex
	calls []system.Cmd
}

func (m *machine) path(p string) string { return m.root + p }

func (m *machine) Run(ctx context.Context, c system.Cmd) (system.Result, error) {
	m.mu.Lock()
	m.calls = append(m.calls, c)
	m.mu.Unlock()
	if c.As == system.AsRoot {
		code, msg := m.script(c)
		if code != 0 {
			return system.Result{Code: code}, &system.Error{Name: c.Name, Code: code, Stderr: msg}
		}
		return system.Result{}, nil
	}
	args := slices.Clone(c.Args)
	for i, a := range args {
		a = strings.Replace(a, "of=/home/", "of="+m.path("/home/"), 1)
		if strings.HasPrefix(a, "/home/") {
			a = m.path(a)
		}
		args[i] = a
	}
	program := c.Program
	if program == system.ProgBsdtar {
		program = m.bsdtar
	}
	cmd := exec.CommandContext(ctx, program, args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if c.Output != nil {
		cmd.Stdout = c.Output
	}
	if c.Input != nil {
		cmd.Stdin = c.Input
	}
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return system.Result{Code: ee.ExitCode()}, &system.Error{Name: c.Name, Code: ee.ExitCode(), Stderr: errb.String()}
	}
	if err != nil {
		return system.Result{Code: -1}, &system.Error{Name: c.Name, Code: -1, Err: err}
	}
	return system.Result{Stdout: out.Bytes()}, nil
}

// clean vérifie qu'il ne reste rien du dossier de travail.
func (m *machine) clean() {
	m.t.Helper()
	left, _ := filepath.Glob(m.path("/home/*/tmp/*"))
	if len(left) > 0 {
		m.t.Errorf("dossier de travail laissé : %v", left)
	}
}

func (m *machine) names() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for _, c := range m.calls {
		if c.As == system.AsRoot {
			out = append(out, c.Name)
		}
	}
	return strings.Join(out, ",")
}

type pageAdmin struct{}

func (pageAdmin) HasDatabase(context.Context, string) (bool, error)                 { return true, nil }
func (pageAdmin) CreateDatabase(context.Context, string) error                      { return nil }
func (pageAdmin) DropDatabase(context.Context, string) error                        { return nil }
func (pageAdmin) CreateUser(context.Context, string, string, string, string) error  { return nil }
func (pageAdmin) DropUser(context.Context, string, string) error                    { return nil }
func (pageAdmin) SuspendUser(context.Context, string) error                         { return nil }
func (pageAdmin) ReplaceUser(context.Context, string, string, string, string) error { return nil }
func (pageAdmin) Close() error                                                      { return nil }

// pageConn : base simulée, dont le contenu est objects.
type pageConn struct {
	objects  *[][]any
	executed *[]string
}

func (c pageConn) Query(context.Context, string, int, int) (sqlserver.QueryResult, error) {
	return sqlserver.QueryResult{Rows: *c.objects}, nil
}
func (c pageConn) Execute(_ context.Context, q string) (int64, error) {
	*c.executed = append(*c.executed, q)
	return 0, nil
}
func (c pageConn) Close() error { return nil }

type pageFixture struct {
	*Dumps
	m        *machine
	objects  [][]any
	executed []string
	imported string
}

func newPage(t *testing.T) *pageFixture {
	t.Helper()
	b, _ := fixture(t)
	f := &pageFixture{m: &machine{t: t, root: t.TempDir(), bsdtar: os.Getenv("W3PANEL_TEST_BSDTAR")}}
	if f.m.bsdtar == "" {
		f.m.bsdtar = system.ProgBsdtar
	}
	f.m.script = func(c system.Cmd) (int, string) {
		if c.Program == system.ProgDBImport {
			f.imported = f.gunzip(c.Args[1])
		}
		return 0, ""
	}
	b.Databases.Open = func(context.Context, mysqladmin.Server) (databases.Admin, error) { return pageAdmin{}, nil }
	b.Databases.OpenData = func(context.Context, sqlserver.Server, string, bool) (databases.DataConn, error) {
		return pageConn{&f.objects, &f.executed}, nil
	}
	f.Dumps = &Dumps{DB: b.DB, Databases: b.Databases, Run: f.m}
	return f
}

func (f *pageFixture) gunzip(file string) string {
	b, err := os.ReadFile(f.m.path(file))
	if err != nil {
		f.m.t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		f.m.t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		f.m.t.Fatal(err)
	}
	return string(out)
}

func gz(s string) string {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = io.WriteString(zw, s)
	zw.Close()
	return b.String()
}

var shop = &Target{Database: "shop", ServerID: 1, SiteUser: "alice"}

const smallDump = "DROP TABLE IF EXISTS `clients`;\nCREATE TABLE `clients` (id int);\n/*!50001 CREATE ALGORITHM=UNDEFINED */\n/*!50013 DEFINER=`x`@`%` SQL SECURITY DEFINER */\n/*!50001 VIEW `v` AS select 1 */;\n"

// Fichier .sql ou .gz : importé en mode strict, sans clause DEFINER, dossier de travail retiré.
func TestUpload(t *testing.T) {
	f := newPage(t)
	for _, tc := range []struct{ format, body string }{{FormatSQL, smallDump}, {FormatGzip, gz(smallDump)}} {
		f.imported, f.m.calls = "", nil
		f.objects = [][]any{{"relation", "", "autre", "TABLE"}}
		received := false
		if err := f.Upload(t.Context(), 1, shop, tc.format, strings.NewReader(tc.body), func() { received = true }); err != nil {
			t.Fatalf("%s : %v", tc.format, err)
		}
		if want := strings.Replace(smallDump, "DEFINER=`x`@`%` ", "", 1); f.imported != want || !received {
			t.Errorf("%s : importé %q", tc.format, f.imported)
		}
		if got := f.m.names(); got != "dump de shop,import dans shop" {
			t.Errorf("%s : %s", tc.format, got)
		}
		last := f.m.calls[len(f.m.calls)-2]
		if last.Program != system.ProgDBImport || last.Args[len(last.Args)-1] != "strict" || len(f.executed) != 0 {
			t.Errorf("%s : %v, %v", tc.format, last.Args, f.executed)
		}
		if !strings.HasSuffix(f.m.calls[slices.IndexFunc(f.m.calls, func(c system.Cmd) bool { return c.Program == system.ProgDBExport })].Args[1], "_import.sql.gz") {
			t.Errorf("%s : copie sans suffixe", tc.format)
		}
		f.m.clean()
	}
}

// Une seule table déjà présente, sous une autre casse : rien n'est sauvegardé ni importé.
func TestUploadRefusesExisting(t *testing.T) {
	f := newPage(t)
	f.objects = [][]any{{"relation", "", "Clients", "TABLE"}, {"trigger", "", "v", ""}}
	err := f.Upload(t.Context(), 1, shop, FormatSQL, strings.NewReader(smallDump), func() {})
	var e ErrDumpExists
	if !errors.As(err, &e) || strings.Join(e.Names, ",") != "clients" || f.m.names() != "" {
		t.Errorf("%v, commandes %q", err, f.m.names())
	}
	f.m.clean()
}

func TestUploadRefusesBadFiles(t *testing.T) {
	big := maxDumpSQL
	defer func() { maxDumpSQL = big }()
	maxDumpSQL = 1 << 20
	f := newPage(t)
	for name, tc := range map[string]struct {
		format, body string
		want         error
	}{
		"vide":           {FormatSQL, "", ErrDumpEmpty},
		"sans table":     {FormatSQL, "INSERT INTO a VALUES (1);", ErrDumpEmpty},
		"gz faux":        {FormatGzip, smallDump, ErrDumpUnreadable},
		"gz vide":        {FormatGzip, "", ErrDumpUnreadable},
		"gz coupé":       {FormatGzip, gz(smallDump)[:60], ErrDumpUnreadable},
		"gz abîmé":       {FormatGzip, gz(smallDump)[:len(gz(smallDump))-8] + "xxxxxxxx", ErrDumpUnreadable},
		"trop de SQL":    {FormatGzip, gz(smallDump + strings.Repeat("-- x\n", 1<<18)), ErrDumpTooLarge},
		"format inconnu": {"tar", smallDump, ErrDumpUnreadable},
	} {
		if err := f.Upload(t.Context(), 1, shop, tc.format, strings.NewReader(tc.body), func() { t.Errorf("%s : reçu", name) }); !errors.Is(err, tc.want) {
			t.Errorf("%s : %v, attendu %v", name, err, tc.want)
		}
		if f.m.names() != "" {
			t.Errorf("%s : %s", name, f.m.names())
		}
		f.m.clean()
	}
}

// Import en échec : ce qu'il a créé est retiré, vues d'abord, et rien d'autre.
func TestUploadUndoesFailedImport(t *testing.T) {
	f := newPage(t)
	f.objects = [][]any{{"relation", "", "autre", "TABLE"}, {"relation", "", "ancienne", "VIEW"}}
	f.m.script = func(c system.Cmd) (int, string) {
		if c.Program == system.ProgDBImport {
			f.objects = append(f.objects, []any{"relation", "", "cli`ents", "TABLE"}, []any{"relation", "", "v", "VIEW"}, []any{"trigger", "", "t", ""})
			return partialImportCode, "ERROR 1064 (42000) at line 3"
		}
		return 0, ""
	}
	err := f.Upload(t.Context(), 1, shop, FormatSQL, strings.NewReader(smallDump), func() {})
	var e ErrDumpFailed
	if !errors.As(err, &e) || e.Undo != nil || e.Backup == "" || !strings.Contains(e.Error(), "line 3") {
		t.Fatalf("%#v", err)
	}
	if got := strings.Join(f.executed, "|"); got != "SET SESSION foreign_key_checks = 0;\nDROP VIEW IF EXISTS `v`;\nDROP TABLE IF EXISTS `cli``ents`;" {
		t.Error(got)
	}
	f.m.clean()
}

// Écriture impossible (quota) : erreur rendue, lecture arrêtée.
func TestUploadWriteFailure(t *testing.T) {
	f := newPage(t)
	run := f.Run
	f.Run = runnerFunc(func(ctx context.Context, c system.Cmd) (system.Result, error) {
		if c.Program == system.ProgDd {
			return system.Result{Code: 1}, &system.Error{Name: c.Name, Code: 1, Stderr: "dd: quota"}
		}
		return run.Run(ctx, c)
	})
	big := smallDump + strings.Repeat("INSERT INTO `clients` VALUES (1);\n", 1<<16)
	if err := f.Upload(t.Context(), 1, shop, FormatSQL, strings.NewReader(big), func() {}); err == nil || !strings.Contains(err.Error(), "quota") {
		t.Error(err)
	}
	f.m.clean()
}

type runnerFunc func(context.Context, system.Cmd) (system.Result, error)

func (r runnerFunc) Run(ctx context.Context, c system.Cmd) (system.Result, error) { return r(ctx, c) }

func TestUploadZip(t *testing.T) {
	f := newPage(t)
	if _, err := os.Stat(f.m.bsdtar); err != nil {
		t.Skip("bsdtar absent")
	}
	var options []string
	zip := func(files ...string) string {
		dir := t.TempDir()
		for _, n := range files {
			os.MkdirAll(filepath.Dir(filepath.Join(dir, n)), 0o755)
			os.WriteFile(filepath.Join(dir, n), []byte(smallDump), 0o644)
		}
		if out, err := exec.Command(f.m.bsdtar, slices.Concat(options, []string{"-a", "-c", "-f", dir + "/x.zip", "-C", dir}, files)...).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		b, _ := os.ReadFile(dir + "/x.zip")
		return string(b)
	}
	good := zip("dossier/é [1].SQL", "__MACOSX/._x.sql", "lisez-moi.txt")
	options = []string{"--options", "zip:encryption=traditional", "--passphrase", "secret"}
	secret := zip("a.sql")
	options = nil
	for name, tc := range map[string]struct {
		body string
		want error
	}{
		"un fichier": {good, nil},
		"deux":       {zip("a.sql", "b.sql"), ErrDumpArchive},
		"aucun":      {zip("a.txt"), ErrDumpArchive},
		"pas un zip": {smallDump, ErrDumpArchive},
		"chiffré":    {secret, ErrDumpUnreadable},
	} {
		f.imported = ""
		err := f.Upload(t.Context(), 1, shop, FormatZip, strings.NewReader(tc.body), func() {})
		if !errors.Is(err, tc.want) || (tc.want == nil) != (f.imported != "") {
			t.Errorf("%s : %v, importé %q", name, err, f.imported)
		}
		f.m.clean()
	}
}

func TestDownload(t *testing.T) {
	f := newPage(t)
	f.m.script = func(c system.Cmd) (int, string) {
		if err := os.WriteFile(f.m.path(c.Args[1]), []byte("contenu"), 0o644); err != nil {
			t.Error(err)
		}
		return 0, ""
	}
	var out bytes.Buffer
	var size int64
	if err := f.Download(t.Context(), shop, func(n int64) io.Writer { size = n; return &out }); err != nil || out.String() != "contenu" || size != 7 {
		t.Errorf("%v, %q, %d", err, out.String(), size)
	}
	f.m.clean()
	f.m.script = func(system.Cmd) (int, string) { return 1, "boum" }
	if err := f.Download(t.Context(), shop, func(int64) io.Writer { t.Error("envoi commencé"); return &out }); err == nil {
		t.Error("échec perdu")
	}
	f.m.clean()
}

func TestDumpFormat(t *testing.T) {
	for name, want := range map[string]string{"a.sql": "sql", "A.SQL.GZ": "gz", "a.b.zip": "zip", "sql": "", "a.sql.bz2": "", "": ""} {
		if got := DumpFormat(name); got != want {
			t.Errorf("%s : %q", name, got)
		}
	}
}

// realScript lance le vrai script de packaging/libexec avec les vrais clients : seuls le changement
// d'identité, le contrôle du compte et /home sont remplacés.
func (m *machine) realScript(c system.Cmd) (int, string) {
	b, err := os.ReadFile("../../packaging/libexec/" + filepath.Base(c.Program))
	if err != nil {
		m.t.Fatal(err)
	}
	runuser := filepath.Join(m.root, "runuser")
	os.WriteFile(runuser, []byte("#!/bin/bash\nwhile [ \"$1\" != -- ]; do shift; done; shift; exec \"$@\"\n"), 0o755)
	text := strings.NewReplacer("/usr/sbin/runuser", runuser, `/usr/bin/id -u -- "$user"`, "echo 1234", `/usr/bin/id -nG -- "$user"`, "echo w3panel-sites",
		"case $file in /home/", "case $file in "+m.root+"/home/", "/usr/bin/psql", os.Getenv("W3PANEL_TEST_PG_BIN")+"/psql", "/usr/bin/pg_dump", os.Getenv("W3PANEL_TEST_PG_BIN")+"/pg_dump").Replace(string(b))
	args := slices.Clone(c.Args)
	args[1] = m.path(args[1])
	cmd := exec.Command("bash", append([]string{"-c", text, c.Program}, args...)...)
	cmd.Stdin = bytes.NewReader(c.Stdin)
	var errb bytes.Buffer
	cmd.Stderr = &errb
	_ = cmd.Run()
	return cmd.ProcessState.ExitCode(), strings.TrimSpace(errb.String())
}

// Aller et retour avec de vrais serveurs jetables (W3PANEL_TEST_MYSQL, W3PANEL_TEST_PG, comme
// internal/sitestaging) : dump téléchargé, refusé tant que ses tables existent, importé dans une
// base vide, vue et déclencheur utilisables ; import en échec défait.
func TestRealDumps(t *testing.T) {
	for _, tc := range []struct{ family, env, schema, broken string }{
		{sqlserver.FamilyMySQL, "W3PANEL_TEST_MYSQL", "CREATE TABLE clients (id INT AUTO_INCREMENT PRIMARY KEY, nom VARCHAR(50)) DEFAULT CHARSET=utf8mb4; CREATE TABLE achats (id INT, client INT, FOREIGN KEY (client) REFERENCES clients (id));" +
			"CREATE VIEW noms AS SELECT nom FROM clients; CREATE TRIGGER trace AFTER INSERT ON clients FOR EACH ROW INSERT INTO achats VALUES (1, NEW.id);",
			"CREATE TABLE casse (a int); CREATE TABLE casse2 (a int, FOREIGN KEY (a) REFERENCES absente (a)); CREATE PROCEDURE p() SELECT 1; INSERT INTO nulle_part VALUES (1); CREATE TABLE apres (a int);"},
		{sqlserver.FamilyPostgreSQL, "W3PANEL_TEST_PG", "CREATE TABLE clients (id serial PRIMARY KEY, nom text); CREATE TABLE achats (id int, client int REFERENCES clients (id));" +
			"CREATE VIEW noms AS SELECT nom FROM clients; CREATE FUNCTION tracer() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN INSERT INTO achats VALUES (1, NEW.id); RETURN NEW; END $$;" +
			"CREATE TRIGGER trace AFTER INSERT ON clients FOR EACH ROW EXECUTE FUNCTION tracer();",
			"CREATE TYPE couleur AS ENUM ('a'); CREATE TABLE casse (a couleur); INSERT INTO nulle_part VALUES (1);"},
	} {
		t.Run(tc.family, func(t *testing.T) {
			p := strings.SplitN(os.Getenv(tc.env), ":", 4)
			if len(p) != 4 {
				t.Skip(tc.env + " non défini : aucun serveur touché")
			}
			if tc.family == sqlserver.FamilyPostgreSQL && os.Getenv("W3PANEL_TEST_PG_BIN") == "" {
				t.Skip("W3PANEL_TEST_PG_BIN non défini : pas de pg_dump ni de psql")
			}
			f := newPage(t)
			f.m.script = f.m.realScript
			f.Databases.Open, f.Databases.OpenData = nil, nil
			enc, err := f.Databases.Cipher.Encrypt(p[3])
			if err != nil {
				t.Fatal(err)
			}
			engine := map[string]string{sqlserver.FamilyMySQL: "MariaDB", sqlserver.FamilyPostgreSQL: "PostgreSQL"}[tc.family]
			if _, err := f.DB.Exec(`UPDATE database_server SET engine = ?, host = ?, port = ?, user_name = ?, password = ?`, engine, p[0], p[1], p[2], enc); err != nil {
				t.Fatal(err)
			}
			add := func(name string) *Target {
				if v, err := f.Databases.AddDatabaseOn(t.Context(), tc.family, 1, name, name+"u", "Secret12345678"); err != nil || len(v) > 0 {
					t.Fatalf("%s : %v %v", name, v, err)
				}
				t.Cleanup(func() {
					if err := f.Databases.DeleteDatabase(context.Background(), 1, name); err != nil {
						t.Error(err)
					}
				})
				return &Target{Database: name, ServerID: 1, SiteUser: "alice"}
			}
			from, to := add("dumpsrc"), add("dumpdst")
			load := func(tg *Target, sql string) error {
				return f.Upload(t.Context(), 1, tg, FormatSQL, strings.NewReader(sql), func() {})
			}
			if err := load(from, tc.schema+"INSERT INTO clients (nom) VALUES ('café ; DROP TABLE clients;'), ('l''autre');"); err != nil {
				t.Fatal(err)
			}
			var dump bytes.Buffer
			if err := f.Download(t.Context(), from, func(int64) io.Writer { return &dump }); err != nil || dump.Len() == 0 {
				t.Fatal(err)
			}
			body := dump.Bytes()
			upload := func(tg *Target) error {
				return f.Upload(t.Context(), 1, tg, FormatGzip, bytes.NewReader(body), func() {})
			}
			var exists ErrDumpExists
			if err := upload(from); !errors.As(err, &exists) || !slices.Contains(exists.Names, "clients") {
				t.Fatalf("base pleine : %v", err)
			}
			if err := upload(to); err != nil {
				t.Fatalf("base vide : %v", err)
			}
			query := func(q string) string {
				t.Helper()
				res, err := f.Databases.QueryData(t.Context(), 1, to.Database, q, 100, 1<<20)
				if err != nil {
					t.Fatal(err)
				}
				return fmt.Sprint(res.Rows)
			}
			if got := query("SELECT nom FROM noms ORDER BY nom"); got != "[[café ; DROP TABLE clients;] [l'autre]]" {
				t.Error(got)
			}
			if _, err := f.Databases.ExecuteData(t.Context(), 1, to.Database, "INSERT INTO clients (nom) VALUES ('nouveau')"); err != nil {
				t.Error(err)
			}
			if got := query("SELECT COUNT(*) FROM achats"); got != "[[3]]" {
				t.Errorf("déclencheur : %s achats", got)
			}
			before, err := f.Databases.Contents(t.Context(), 1, to.Database)
			if err != nil {
				t.Fatal(err)
			}
			var failed ErrDumpFailed
			if err := load(to, tc.broken); !errors.As(err, &failed) || failed.Undo != nil || failed.Backup == "" || !strings.Contains(err.Error(), "nulle_part") && !strings.Contains(err.Error(), "casse2") {
				t.Fatalf("import en échec : %v", err)
			}
			if _, err := os.Stat(f.m.path(failed.Backup)); err != nil {
				t.Error(err)
			}
			after, err := f.Databases.Contents(t.Context(), 1, to.Database)
			if err != nil {
				t.Fatal(err)
			}
			if fmt.Sprint(after) != fmt.Sprint(before) {
				t.Errorf("restes de l'import :\n%v\n%v", before, after)
			}
			// Rejouable : rien ne traîne (type, procédure).
			if err := load(to, strings.Replace(tc.broken, "INSERT INTO nulle_part VALUES (1);", "", 1)); err != nil && tc.family == sqlserver.FamilyPostgreSQL {
				t.Error(err)
			}
			f.m.clean()
		})
	}
}

package panel

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/backup"
	"w3panel/internal/databases"
	"w3panel/internal/mysqladmin"
	"w3panel/internal/secret"
	"w3panel/internal/sqldump"
	"w3panel/internal/sqlserver"
	"w3panel/internal/system"
)

// dumpRunner : commandes du dump simulées ; dd consomme le fichier, l'import peut échouer.
type dumpRunner struct {
	fail     bool
	programs []string
}

func (d *dumpRunner) Run(_ context.Context, c system.Cmd) (system.Result, error) {
	d.programs = append(d.programs, c.Program)
	switch c.Program {
	case system.ProgDd:
		_, err := io.Copy(io.Discard, c.Input)
		return system.Result{}, err
	case system.ProgFind:
		return system.Result{Stdout: []byte("7")}, nil
	case system.ProgCat:
		_, err := io.WriteString(c.Output, "contenu")
		return system.Result{}, err
	case system.ProgDBImport:
		if d.fail {
			return system.Result{Code: 3}, &system.Error{Name: c.Name, Code: 3, Stderr: "ERROR 1064 (42000) at line 2"}
		}
	}
	return system.Result{}, nil
}

func (d *dumpRunner) ran(program string) bool {
	return strings.Contains(strings.Join(d.programs, " "), program)
}

type dumpConn struct{ rows [][]any }

func (c dumpConn) Query(context.Context, string, int, int) (sqlserver.QueryResult, error) {
	return sqlserver.QueryResult{Rows: c.rows}, nil
}
func (dumpConn) Execute(context.Context, string) (int64, error) { return 0, nil }
func (dumpConn) Close() error                                   { return nil }

func (e *env) sendDump(t *testing.T, path, token, name, content string) (*http.Response, string) {
	t.Helper()
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	if token != "" {
		_ = mw.WriteField("_token", token)
	}
	if name != "" {
		w, _ := mw.CreateFormFile("dump", name)
		_, _ = io.WriteString(w, content)
	}
	mw.Close()
	resp, err := e.c.Post(e.srv.URL+path, mw.FormDataContentType(), &b)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(body)
}

func TestDatabaseDumpPages(t *testing.T) {
	e := setup(t)
	c, _ := secret.New([]byte("app-secret"))
	run := &dumpRunner{}
	conn := &dumpConn{rows: [][]any{{"relation", "", "clients", "TABLE"}}}
	e.p.System = run
	e.p.Databases = &databases.Service{DB: e.p.DB, Cipher: c, Now: time.Now,
		Open:     func(context.Context, mysqladmin.Server) (databases.Admin, error) { return &panelFakeAdmin{}, nil },
		OpenData: func(context.Context, sqlserver.Server, string, bool) (databases.DataConn, error) { return conn, nil }}
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "ABCDEFGHIJKLMNOP")
	e.seedSite(t)
	enc, _ := c.Encrypt("root")
	if _, err := e.p.DB.Exec(`UPDATE database_server SET password = ?`, enc); err != nil {
		t.Fatal(err)
	}
	// Utilisateurs SQL du jeu d'essai : mots de passe d'une autre clé, indéchiffrables ici.
	if _, err := e.p.DB.Exec(`DELETE FROM database_user`); err != nil {
		t.Fatal(err)
	}
	if v, err := e.p.Databases.AddDatabase(t.Context(), 1, "dumpdb", "dumpuser", "secret123456"); err != nil || len(v) > 0 {
		t.Fatal(v, err)
	}
	e.login(t, "admin", "admin123!")
	const page, base = "/site/www.example.test/databases", "/site/www.example.test/database/dump/dumpdb"
	_, body := e.get(t, page)
	for _, want := range []string{`action="` + base + `/download"`, `action="` + base + `/import"`, `id="database-dump-dumpdb"`, `data-max-bytes="1073741824"`} {
		if !strings.Contains(body, want) {
			t.Errorf("%q absent", want)
		}
	}
	m := regexp.MustCompile(`/download"[^>]*><input type="hidden" name="_token" value="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("jeton absent")
	}
	token := m[1]

	// Téléchargement : jeton exigé, fichier nommé, événement noté.
	if resp, _ := e.postForm(t, base+"/download", url.Values{"_token": {"faux"}}); resp.StatusCode != http.StatusForbidden || len(run.programs) != 0 {
		t.Error("téléchargement sans jeton", resp.StatusCode)
	}
	resp, body := e.postForm(t, base+"/download", url.Values{"_token": {token}})
	if body != "contenu" || !regexp.MustCompile(`^attachment; filename=dumpdb_\d{4}-\d\d-\d\d\.sql\.gz$`).MatchString(resp.Header.Get("Content-Disposition")) || resp.ContentLength != 7 {
		t.Errorf("%q %v", body, resp.Header)
	}
	if resp, _ := e.postForm(t, "/site/www.example.test/database/dump/autre/download", url.Values{"_token": {token}}); resp.Header.Get("Location") != "/" {
		t.Error("base inconnue", resp.StatusCode)
	}

	flash := func() string { _, b := e.get(t, page); return b }
	run.programs = nil
	if resp, _ := e.sendDump(t, base+"/import", "", "a.sql", "CREATE TABLE a (x int);"); resp.StatusCode != http.StatusForbidden || len(run.programs) != 0 {
		t.Error("import sans jeton", resp.StatusCode)
	}
	for _, tc := range []struct{ name, content, want string }{
		{"a.txt", "CREATE TABLE a (x int);", "Choose a .sql, .gz or .zip file."},
		{"", "", "Choose a .sql, .gz or .zip file."},
		{"a.sql", "SELECT 1;", "this dump creates no table"},
		{"a.sql.gz", "CREATE TABLE a (x int);", "this file could not be read"},
		{"a.sql", "DROP TABLE IF EXISTS `clients`; CREATE TABLE `clients` (x int); CREATE TABLE b (x int);", "the database already contains clients."},
		{"a.sql", "USE `<b>`; CREATE TABLE a (x int);", "not allowed here: USE &lt;b&gt;"},
	} {
		if resp, _ := e.sendDump(t, base+"/import", token, tc.name, tc.content); resp.Header.Get("Location") != page {
			t.Errorf("%s : %d", tc.want, resp.StatusCode)
		}
		if b := flash(); !strings.Contains(b, tc.want) {
			t.Errorf("message absent : %q", tc.want)
		}
	}
	if run.ran(system.ProgDBImport) || run.ran(system.ProgDBExport) {
		t.Fatal("base touchée par un dump refusé")
	}

	// Plus de 4 Mio (limite des autres formulaires du panneau).
	var big bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&big, gzip.NoCompression)
	_, _ = io.WriteString(zw, "CREATE TABLE a (x int);\n"+strings.Repeat("INSERT INTO a VALUES (1);\n", 250_000))
	zw.Close()
	e.sendDump(t, base+"/import", token, "a.sql.gz", big.String())
	if b := flash(); !strings.Contains(b, "The dump has been imported into the database dumpdb.") || !run.ran(system.ProgDBExport) || !run.ran(system.ProgDBImport) {
		t.Fatal("import absent", run.programs)
	}
	run.fail = true
	e.sendDump(t, base+"/import", token, "a.sql", "CREATE TABLE a (x int);")
	if b := flash(); !strings.Contains(b, "everything it had created was removed:") || !strings.Contains(b, "at line 2") {
		t.Error("échec non expliqué")
	}
	for event, want := range map[string]int{EventDatabaseDumpDownload: 1, EventDatabaseDumpImport: 2} {
		var n int
		if err := e.p.DB.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = ?`, event).Scan(&n); err != nil || n != want {
			t.Errorf("%s : %d événements %v", event, n, err)
		}
	}
	if len(dumpTransfers.active) != 0 {
		t.Error("place gardée")
	}
}

func TestDumpSlots(t *testing.T) {
	var free []func()
	for i := range int64(maxDumpTransfers) {
		f, ok := acquireDump(i + 1)
		if !ok {
			t.Fatal(i)
		}
		free = append(free, f)
		if _, ok := acquireDump(1); ok {
			t.Fatal("deux places pour un compte")
		}
	}
	if _, ok := acquireDump(99); ok {
		t.Fatal("place de trop")
	}
	for _, f := range free {
		f()
	}
}

func TestIsDumpImport(t *testing.T) {
	for path, want := range map[string]bool{"/site/a.test/database/dump/shop/import": true, "/site/a.test/database/dump/shop/download": false,
		"/site/a.test/database/dump/shop/import/x": false, "/site/a.test/databases": false, "/admin/x/database/dump/shop/import": false} {
		if isDumpImport(path) != want {
			t.Error(path)
		}
	}
}

func TestDumpFailureMessages(t *testing.T) {
	names := strings.Split(strings.Repeat("t ", 12)+"t", " ")
	if _, p := dumpFailure(backup.ErrDumpExists{Names: names}); !strings.HasSuffix(p["%names%"], "t… (+3)") {
		t.Error(p)
	}
	for _, err := range []error{&http.MaxBytesError{Limit: 1}, backup.ErrDumpTooLarge, backup.ErrDumpArchive, backup.ErrDumpUnreadable, backup.ErrDumpEmpty, backup.ErrDumpBackup,
		&sqldump.ForbiddenError{Statement: "x"}, backup.ErrDumpFailed{Err: errors.New("x"), Undo: errors.New("y")}} {
		if msg, _ := dumpFailure(fmt.Errorf("autour : %w", err)); msg == "" {
			t.Errorf("%T sans message", err)
		}
	}
	if _, p := dumpFailure(backup.ErrDumpFailed{Err: backup.ErrPartialImport{Database: "shop", Messages: "ERROR 1146: no table"}}); p["%errorMessage%"] != "ERROR 1146: no table" {
		t.Error(p)
	}
	if msg, _ := dumpFailure(errors.New("autre")); msg != "" {
		t.Error(msg)
	}
}

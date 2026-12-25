package host

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/databases"
	"w3panel/internal/site"
	"w3panel/internal/sitelock"
	"w3panel/internal/system"
)

// diskRunner lance vraiment les commandes d'un site, /home/ étant remplacé par un dossier
// temporaire ; curl est remplacé par une copie de archive.
type diskRunner struct {
	root, archive string
	cmds          []system.Cmd
}

func (d *diskRunner) Run(ctx context.Context, c system.Cmd) (system.Result, error) {
	d.cmds = append(d.cmds, c)
	if c.As != "demosite" || !system.UserPrograms()[c.Program] {
		return system.Result{}, fmt.Errorf("%s lancé en %q", c.Program, c.As)
	}
	args := make([]string, len(c.Args))
	for i, a := range c.Args {
		args[i] = strings.ReplaceAll(strings.ReplaceAll(a, "/home/", d.root+"/home/"), "/usr/bin/php8.3", d.root+"/php")
	}
	if c.Program == system.ProgCurl {
		for i, a := range args {
			if a == "-o" {
				b, _ := os.ReadFile(d.archive)
				return system.Result{}, os.WriteFile(args[i+1], b, 0o644)
			}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.Program, args...)
	cmd.WaitDelay = time.Second
	cmd.Stdin = bytes.NewReader(c.Stdin)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	_ = cmd.Run()
	res := system.Result{Stdout: bytes.ReplaceAll(out.Bytes(), []byte(d.root), nil), Code: cmd.ProcessState.ExitCode()}
	if c.MaxOutput > 0 && len(res.Stdout) > c.MaxOutput {
		res.Stdout, res.Truncated = res.Stdout[:c.MaxOutput], true
	}
	if ctx.Err() == context.DeadlineExceeded {
		return res, &system.Error{Name: c.Name, TimedOut: true}
	}
	for _, ok := range append([]int{0}, c.OKCodes...) {
		if res.Code == ok {
			return res, nil
		}
	}
	return res, &system.Error{Name: c.Name, Code: res.Code, Stderr: errOut.String()}
}

type fakeDatabases struct{ sql string }

func (f *fakeDatabases) ActiveServerFor(_ context.Context, family string) (*databases.Server, error) {
	if family == "postgresql" {
		return nil, databases.ErrNoServer
	}
	sv := &databases.Server{}
	sv.Host, sv.Port = "127.0.0.1", 3306
	return sv, nil
}
func (f *fakeDatabases) UniqueNamesFor(_ context.Context, _, db, user string) (string, string, error) {
	return db + "01", user + "01", nil
}
func (f *fakeDatabases) AddDatabaseOn(context.Context, string, int64, string, string, string) (databases.Violations, error) {
	return nil, nil
}
func (f *fakeDatabases) ExecuteData(_ context.Context, _ int64, name, sql string) (int64, error) {
	if name != "demodb01" {
		return 0, databases.ErrNotFound
	}
	f.sql = sql
	return 3, nil
}

type siteWorld struct {
	*world
	disk  *diskRunner
	dbs   *fakeDatabases
	job   string
	dir   string // dossier du site, sur le disque
	base  string // /v1/sites/<id>
	mails []string
	web   int
}

// siteSetup : tâche de l'utilisateur, avec son site, et toutes les permissions sur les sites.
func siteSetup(t *testing.T, user int64) *siteWorld {
	t.Helper()
	old := sitelock.Dir
	sitelock.Dir = t.TempDir()
	w := &siteWorld{world: setup(t), disk: &diskRunner{root: t.TempDir()}, dbs: &fakeDatabases{}}
	t.Cleanup(func() { sitelock.Dir = old })
	perms, _ := json.Marshal([]string{"sites.create", "site.databases.create", "site.databases.execute", "site.archive.deploy", "site.files.read", "site.files.write", "site.php.run", "sites.assign", "mail.send"})
	if _, err := w.DB.Exec(`UPDATE w3panel_extmodule SET permissions = ?, archive_hosts = '["dl.example.com","cdn.example.com"]'`, string(perms)); err != nil {
		t.Fatal(err)
	}
	w.Runner = w.disk
	w.Databases = func() (Databases, error) { return w.dbs, nil }
	w.WebAccess = func(ctx context.Context, s *site.Site) error { w.web++; return nil }
	w.SendMail = func(_ context.Context, to, subject, text string) error {
		w.mails = append(w.mails, to+"|"+subject+"|"+text)
		return nil
	}
	w.job = w.open(user)
	st, out := w.call("POST", "/v1/sites", newSite, "W3P-Job-Id: "+w.job)
	if st != 200 || out["directory"] != "/home/demosite/htdocs/www.demo.test" {
		t.Fatalf("création : %d %v", st, out)
	}
	w.base = fmt.Sprintf("/v1/sites/%v", out["id"])
	w.dir = w.disk.root + "/home/demosite/htdocs/www.demo.test"
	if err := errors.Join(os.MkdirAll(w.dir, 0o750), os.MkdirAll(w.disk.root+"/home/demosite/tmp", 0o750)); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *siteWorld) do(method, path, body string) (int, map[string]any) {
	w.t.Helper()
	return w.call(method, w.base+path, body, "W3P-Job-Id: "+w.job)
}

func (w *siteWorld) ok(method, path, body string) map[string]any {
	w.t.Helper()
	st, out := w.do(method, path, body)
	if st != 200 {
		w.t.Fatalf("%s %s : %d %v", method, path, st, out)
	}
	return out
}

func (w *siteWorld) refused(want, method, path, body string) {
	w.t.Helper()
	if st, out := w.do(method, path, body); st == 200 || code(out) != want {
		w.t.Errorf("%s %s %s : %d %v, %s attendu", method, path, body, st, out, want)
	}
}

func mode(t *testing.T, p string) string {
	t.Helper()
	st, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%o", st.Mode().Perm())
}

func content(s string) string {
	return `{"content":"` + base64.StdEncoding.EncodeToString([]byte(s)) + `"`
}

func TestSiteFiles(t *testing.T) {
	w := siteSetup(t, 2)
	w.ok("PUT", "/files/a/b/conf.php", content("<?php\x00 é")+`,"mode":"400"}`)
	if got := mode(t, w.dir+"/a/b/conf.php") + mode(t, w.dir+"/a/b"); got != "400750" {
		t.Errorf("modes : %s", got)
	}
	if out := w.ok("GET", "/files/a/b/conf.php", ""); out["content"] != base64.StdEncoding.EncodeToString([]byte("<?php\x00 é")) {
		t.Errorf("relu : %v", out)
	}
	w.ok("PUT", "/files/vide", `{}`)
	if out := w.ok("GET", "/files/vide", ""); out["content"] != "" || mode(t, w.dir+"/vide") != "640" {
		t.Errorf("fichier vide : %v", out)
	}
	big := bytes.Repeat([]byte("a"), maxFile)
	w.ok("PUT", "/files/big", content(string(big))+`}`)
	w.ok("GET", "/files/big", "")
	if err := os.WriteFile(w.dir+"/big", append(big, 'b'), 0o640); err != nil {
		t.Fatal(err)
	}
	w.refused(codeTooLarge, "GET", "/files/big", "")
	w.refused(codeTooLarge, "PUT", "/files/big", content(string(big)+"b")+`}`)

	// Rien hors du dossier du site, même par un lien.
	outside := w.disk.root + "/home/demosite/secret"
	if err := errors.Join(os.WriteFile(outside, []byte("s"), 0o640), os.Symlink(outside, w.dir+"/lien"), os.Symlink(filepath.Dir(outside), w.dir+"/haut")); err != nil {
		t.Fatal(err)
	}
	w.refused(codeDenied, "GET", "/files/lien", "")
	w.refused(codeDenied, "PUT", "/files/haut/x", `{}`)
	w.refused(codeDenied, "DELETE", "/files/haut/secret", "")
	w.refused(codeDenied, "POST", "/chmod", `{"path":"lien","mode":"600"}`)
	for _, p := range []string{"%2e%2e/secret", "a%2f..%2f..%2fsecret", "%2fetc/passwd", "a%0ab", "%2e"} {
		w.refused(codeInvalid, "GET", "/files/"+p, "")
	}
	w.refused(codeNotFound, "GET", "/files/absent", "")
	w.refused(codeNotFound, "GET", "/files/a", "")
	for _, m := range []string{"777", "644", "660", "4750", "0640", "300", "x"} {
		w.refused(codeInvalid, "PUT", "/files/x", `{"mode":"`+m+`"}`)
		w.refused(codeInvalid, "POST", "/chmod", `{"path":"a","recursive":true,"dirs":"750","files":"`+m+`"}`)
	}
	// Un lien est remplacé ou supprimé lui-même, jamais sa cible.
	w.ok("PUT", "/files/lien", content("n")+`}`)
	w.ok("DELETE", "/files/haut", "")
	if b, _ := os.ReadFile(outside); string(b) != "s" {
		t.Errorf("cible du lien modifiée : %q", b)
	}

	w.ok("POST", "/chmod", `{"path":"a","recursive":true,"dirs":"700","files":"600"}`)
	if got := mode(t, w.dir+"/a/b/conf.php") + mode(t, w.dir+"/a/b"); got != "600700" {
		t.Errorf("arborescence : %s", got)
	}
	w.ok("POST", "/chmod", `{"path":"a/b/conf.php","mode":"440"}`)
	if got := mode(t, w.dir+"/a/b/conf.php"); got != "440" {
		t.Errorf("fichier : %s", got)
	}
	w.ok("DELETE", "/files/a?recursive=true", "")
	if _, err := os.Stat(w.dir + "/a"); !os.IsNotExist(err) {
		t.Error("dossier non supprimé")
	}
	w.refused(codeInvalid, "DELETE", "/files/", "")
}

func TestSitePHP(t *testing.T) {
	w := siteSetup(t, 1)
	stub := "#!/bin/sh\necho \"$(basename \"$PWD\") $*\"; echo erreur >&2; [ \"$2\" = lent ] && sleep 5; exit 3\n"
	if err := errors.Join(os.WriteFile(w.disk.root+"/php", []byte(stub), 0o755), os.MkdirAll(w.dir+"/install", 0o750), os.WriteFile(w.dir+"/install/s.php", nil, 0o640)); err != nil {
		t.Fatal(err)
	}
	out := w.ok("POST", "/php", `{"dir":"install","script":"s.php","args":["a b","$(id)"]}`)
	if out["exitCode"] != 3.0 || out["output"] != "install ./s.php a b $(id)\nerreur\n" {
		t.Errorf("script : %v", out)
	}
	w.refused(codeUnavailable, "POST", "/php", `{"dir":"install","script":"s.php","args":["lent"],"timeout":1}`)
	w.refused(codeNotFound, "POST", "/php", `{"script":"absent.php"}`)
	w.refused(codeInvalid, "POST", "/php", `{"script":"../s.php"}`)
	w.refused(codeInvalid, "POST", "/php", `{"script":"install/s.php","timeout":601}`)
	if n := w.count(`SELECT COUNT(*) FROM event WHERE event_name = 'EXTMODULE_PHP_RUN' AND event_data LIKE '%install/s.php%'`); n != 2 {
		t.Errorf("%d lancements au journal", n)
	}
	if w.count(`SELECT COUNT(*) FROM event WHERE event_data LIKE '%$(id)%'`) != 0 {
		t.Error("arguments au journal d'audit")
	}
}

func dialTo(addr string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
}

// tgz : archive de fichiers en 666, dans un dossier de tête.
func tgz(t *testing.T, names ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	a := tar.NewWriter(z)
	for _, n := range names {
		if err := a.WriteHeader(&tar.Header{Name: n, Mode: 0o666, Size: 1, Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		a.Write([]byte("x"))
	}
	if err := errors.Join(a.Close(), z.Close()); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestSiteArchive(t *testing.T) {
	w := siteSetup(t, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a.tar.gz":
			http.Redirect(rw, r, "https://cdn.example.com/final.tar.gz", http.StatusFound)
		case "/evil":
			http.Redirect(rw, r, "https://evil.example.net/x", http.StatusFound)
		case "/plain":
			http.Redirect(rw, r, "http://cdn.example.com/final.tar.gz", http.StatusFound)
		case "/404":
			http.NotFound(rw, r)
		}
	}))
	defer srv.Close()
	addr, _ := url.Parse(srv.URL)
	w.HTTP = srv.Client()
	tr := w.HTTP.Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.InsecureSkipVerify = true
	tr.DialContext = dialTo(addr.Host)
	w.HTTP.Transport = tr

	b := tgz(t, "top/index.php", "top/sub/f.txt")
	w.disk.archive = filepath.Join(t.TempDir(), "a")
	if err := os.WriteFile(w.disk.archive, b, 0o600); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(b)
	sum := hex.EncodeToString(h[:])
	const a = `{"url":"https://dl.example.com/a.tar.gz","dir":"app","strip":1`
	w.refused(codeChecksum, "POST", "/archive", a+`,"sha256":"`+strings.Repeat("0", 64)+`"}`)
	if _, err := os.Stat(w.dir + "/app"); !os.IsNotExist(err) {
		t.Error("archive extraite malgré l'empreinte")
	}
	for _, body := range []string{a + `}`, a + `,"sha256":"` + sum + `"}`} {
		if out := w.ok("POST", "/archive", body); out["sha256"] != sum {
			t.Errorf("empreinte : %v", out)
		}
	}
	if got := mode(t, w.dir+"/app/index.php") + mode(t, w.dir+"/app/sub") + mode(t, w.dir+"/app/sub/f.txt"); got != "640750640" {
		t.Errorf("modes : %s", got)
	}
	var curl []string
	for _, c := range w.disk.cmds {
		if c.Program == system.ProgCurl {
			curl = c.Args
		}
	}
	if s := strings.Join(curl, " "); !strings.HasSuffix(s, " -- https://cdn.example.com/final.tar.gz") || strings.Contains(s, "L") || !strings.Contains(s, "--max-filesize 209715200") {
		t.Errorf("curl : %s", s)
	}
	w.refused(codeHost, "POST", "/archive", `{"url":"https://evil.example.net/x"}`)
	w.refused(codeHost, "POST", "/archive", `{"url":"https://dl.example.com/evil"}`)
	w.refused(codeInvalid, "POST", "/archive", `{"url":"https://dl.example.com/plain"}`)
	w.refused(codeInvalid, "POST", "/archive", `{"url":"http://dl.example.com/a.tar.gz"}`)
	w.refused(codeUnavailable, "POST", "/archive", `{"url":"https://dl.example.com/404"}`)
	w.refused(codeInvalid, "POST", "/archive", a+`,"sha256":"ABC"}`)
	if err := os.WriteFile(w.disk.archive, []byte("pas une archive"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.refused(codeInvalid, "POST", "/archive", a+`}`)
	if left, _ := filepath.Glob(w.disk.root + "/home/demosite/tmp/*"); len(left) != 0 {
		t.Errorf("archives laissées : %v", left)
	}
}

func TestSiteDatabase(t *testing.T) {
	w := siteSetup(t, 1)
	const in = `{"engine":"mysql","dbPrefix":"demodb","userPrefix":"demous"}`
	out := w.ok("POST", "/databases", in)
	pw, _ := out["password"].(string)
	if out["name"] != "demodb01" || out["user"] != "demous01" || out["host"] != "127.0.0.1" || out["port"] != 3306.0 || len(pw) != 24 {
		t.Errorf("base : %v", out)
	}
	if out := w.ok("POST", "/databases/demodb01/execute", `{"sql":"UPDATE secret_value"}`); out["rows"] != 3.0 || w.dbs.sql != "UPDATE secret_value" {
		t.Errorf("SQL : %v %q", out, w.dbs.sql)
	}
	if w.count(`SELECT COUNT(*) FROM event WHERE event_name IN ('EXTMODULE_DATABASE_CREATE', 'EXTMODULE_SQL_EXECUTE')`) != 2 ||
		w.count(`SELECT COUNT(*) FROM event WHERE event_data LIKE '%secret_value%' OR event_data LIKE '%'||?||'%'`, pw) != 0 {
		t.Error("journal d'audit")
	}
	w.refused(codeNotFound, "POST", "/databases/autre/execute", `{"sql":"x"}`)
	w.refused(codeInvalid, "POST", "/databases", strings.Replace(in, "mysql", "postgresql", 1))
	w.refused(codeInvalid, "POST", "/databases", strings.Replace(in, "mysql", "oracle", 1))
	w.refused(codeInvalid, "POST", "/databases", strings.Replace(in, "demodb", "a-b;", 1))
}

func TestSiteClientMail(t *testing.T) {
	w := siteSetup(t, 1)
	const mail = `{"subject":"Votre site","text":"Bonjour\nà vous"}`
	w.refused(codeInvalid, "POST", "/mail", mail) // pas encore de client
	w.refused(codeInvalid, "POST", "/client", `{"clientId":2}`)
	w.ok("POST", "/client", `{"clientId":3}`)
	w.refused(codeInvalid, "POST", "/mail", `{"subject":"a\nBcc: x@y.test","text":"b"}`)
	for range maxMails {
		w.ok("POST", "/mail", mail)
	}
	w.refused(codeRate, "POST", "/mail", mail)
	want := strings.ToLower(account.RoleUser) + "@a.test|Votre site|Bonjour\nà vous"
	if len(w.mails) != 3 || w.mails[0] != want {
		t.Errorf("e-mails : %q", w.mails)
	}
	// Un gestionnaire de sites ne rattache pas de client.
	siteSetup(t, 2).refused(codeDenied, "POST", "/client", `{"clientId":3}`)
}

// Site verrouillé pendant la tâche, fermé aux autres tâches, rendu à la fin.
func TestSiteBounds(t *testing.T) {
	w := siteSetup(t, 1)
	ctx := context.Background()
	busy := func() bool {
		unlock, err := sitelock.Lock(ctx, "demosite", 0)
		if err == nil {
			unlock()
		}
		return errors.Is(err, sitelock.ErrBusy)
	}
	if !busy() {
		t.Error("site non verrouillé pendant la tâche")
	}
	other := w.open(1)
	if st, out := w.call("PUT", w.base+"/files/x", `{}`, "W3P-Job-Id: "+other); code(out) != codeSite {
		t.Errorf("site d'une autre tâche : %d %v", st, out)
	}
	if st, out := w.call("GET", w.base+"/files/x", ""); code(out) != codeJobRequired {
		t.Errorf("sans tâche : %d %v", st, out)
	}
	w.ok("PUT", "/files/x", `{}`)
	if st, _ := w.call("POST", "/v1/jobs/"+w.job+"/finish", `{}`); st != 200 || busy() || w.web != 1 {
		t.Errorf("fin : %d, verrouillé %v, accès de nginx reposé %d fois", st, busy(), w.web)
	}
	w.refused(codeJobRequired, "PUT", "/files/x", `{}`)
}

// Échec : le site est retiré sous le verrou de la tâche, puis le verrou est rendu.
func TestSiteUndoUnlocks(t *testing.T) {
	w := siteSetup(t, 1)
	if st, _ := w.call("POST", "/v1/jobs/"+w.job+"/finish", `{"error":{"code":"X","text":"y"}}`); st != 200 {
		t.Fatal(st)
	}
	if v := w.waitState(w.job, StateFailed); v.UndoFailed || w.count(`SELECT COUNT(*) FROM site`) != 0 {
		t.Errorf("site non retiré : %+v", v)
	}
	unlock, err := sitelock.Lock(context.Background(), "demosite", time.Second)
	if err != nil {
		t.Fatalf("verrou gardé : %v", err)
	}
	unlock()
}

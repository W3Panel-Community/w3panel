package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/extmanage"
	"w3panel/internal/extmodule"
	"w3panel/internal/module"
	"w3panel/internal/siteops"
	"w3panel/internal/system"
)

const extTestManifest = `{"manifest_version":1,"id":"demo","name":"Demo","description":{"en":"Demo."},"version":"1.2.0",` +
	`"min_w3panel_version":"0.51.0","architecture":["amd64"],"protocol":{"min":1,"max":1},"ui":{"min":1,"max":1},` +
	`"entrypoint":"bin/demo","permissions":[]}`

// extTestSocket : module « demo » 1.2.0 qui répond sur un socket Unix.
func extTestSocket(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"protocol":1,"id":"demo","version":"1.2.0"}`)
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return path
}

// extTestPackage : paquet d'essai du module « demo » en version 1.2.0.
func extTestPackage(t *testing.T) []byte {
	t.Helper()
	files := [][2]string{
		{"module.json", extTestManifest},
		{"bin/demo", "x"}, {"lang/en.json", `{}`},
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range files {
		tw.WriteHeader(&tar.Header{Name: f[0], Typeflag: tar.TypeReg, Size: int64(len(f[1])), Mode: 0o644})
		tw.Write([]byte(f[1]))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// Lot O2 : module:external:* lisent le paquet pour son identifiant et sa version, puis passent
// tout à « w3panel-root extmodule » ; sans catalogue, --allow-unsigned est exigé ; root seul.
func TestExtModuleCommands(t *testing.T) {
	h := newHarness(t)
	dir := t.TempDir()
	pkg := filepath.Join(dir, "demo.tar.gz")
	os.WriteFile(pkg, extTestPackage(t), 0o644)
	os.WriteFile(filepath.Join(dir, "index.json"), []byte(`{"index_version":1}`), 0o644)
	os.WriteFile(filepath.Join(dir, "index.json.sig"), []byte("c2ln\n"), 0o644)
	fake := &system.Fake{Responses: map[string]system.FakeResponse{"extmodule logs": {Result: system.Result{Stdout: []byte("<info>ligne</info>\n")}}}}
	reg := &module.Registry{}
	socket := extTestSocket(t)
	// Code installé, tel que root l'écrit : relu après un retour arrière.
	code := filepath.Join(dir, extmodule.CurrentLink("demo"))
	os.MkdirAll(code, 0o755)
	os.WriteFile(filepath.Join(code, "module.json"), []byte(extTestManifest), 0o644)
	run := func(caller string, args ...string) (int, string) {
		var out, errw bytes.Buffer
		e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: h.db, Caller: caller, Now: time.Now, AppName: "W3Panel CLI",
			Registry: Registry(), Modules: reg, Ops: &siteops.Ops{DB: h.db, Run: fake, Now: time.Now},
			ExtModules: &extmanage.Manager{DB: h.db, Run: fake, Now: time.Now, FSRoot: dir, Client: &extmanage.Client{Socket: func(string) string { return socket }}}}
		return Run(ctx, e, args), out.String() + errw.String()
	}
	last := func() system.Cmd { return fake.Calls[len(fake.Calls)-1] }

	if code, out := run("root", "module:external:install", "--file="+pkg); code != 1 || !strings.Contains(out, "--allow-unsigned") || len(fake.Calls) != 0 {
		t.Fatalf("sans catalogue ni option : %d %q", code, out)
	}
	if code, out := run("root", "module:external:install", "--file="+pkg, "--index="+filepath.Join(dir, "index.json")); code != 1 || !strings.Contains(out, "go together") {
		t.Fatalf("catalogue sans signature : %d %q", code, out)
	}
	if code, out := run("root", "module:external:install", "--file="+filepath.Join(dir, "index.json"), "--allow-unsigned"); code != 1 || !strings.Contains(out, "Invalid package") || len(fake.Calls) != 0 {
		t.Fatalf("paquet invalide : %d %q", code, out)
	}
	if code, out := run("root", "module:external:install", "--file="+pkg, "--allow-unsigned"); code != 0 || out != "Module \"demo\" 1.2.0 has been installed.\n" {
		t.Fatalf("install : %d %q", code, out)
	}
	c := last()
	if c.Program != system.ProgRoot || c.As != system.AsRoot || strings.Join(c.Args, " ") != "extmodule install demo 1.2.0" ||
		!bytes.HasPrefix(c.Stdin, []byte("W3PMOD1 0 0\n\x1f\x8b")) {
		t.Errorf("appel : %+v", c.Args)
	}
	if code, out := run("root", "module:external:update", "--file="+pkg, "--index="+filepath.Join(dir, "index.json"), "--signature="+filepath.Join(dir, "index.json.sig")); code != 0 || !strings.Contains(out, "updated to version 1.2.0") {
		t.Fatalf("update : %d %q", code, out)
	}
	if c := last(); strings.Join(c.Args, " ") != "extmodule update demo 1.2.0" || !bytes.HasPrefix(c.Stdin, []byte("W3PMOD1 19 5\n{\"index_version\":1}c2ln\n\x1f\x8b")) {
		t.Errorf("update : %v %q", c.Args, c.Stdin[:40])
	}
	// L'installation est notée en base, comme par la page Modules (lot O3).
	var version, previous string
	if err := h.db.QueryRow(`SELECT version, previous_version FROM w3panel_extmodule WHERE id = 'demo'`).Scan(&version, &previous); err != nil || version != "1.2.0" || previous != "1.2.0" {
		t.Fatalf("base : %q %q %v", version, previous, err)
	}
	for _, tc := range []struct{ args, want string }{
		{"module:external:rollback --name=demo", "extmodule rollback demo"},
		{"module:external:remove --name=demo", "extmodule remove demo"},
		{"module:external:remove --name=demo --purge", "extmodule remove demo --purge"},
		{"module:external:start --name=demo", "extmodule start demo"},
		{"module:external:stop --name=demo", "extmodule stop demo"},
		{"module:external:logs --name=demo", "extmodule logs demo 200"},
		{"module:external:logs --name=demo --lines=20", "extmodule logs demo 20"},
	} {
		if code, out := run("root", strings.Fields(tc.args)...); code != 0 {
			t.Errorf("%s : %d %q", tc.args, code, out)
		}
		if got := strings.Join(last().Args, " "); got != tc.want {
			t.Errorf("%s : %q", tc.args, got)
		}
	}
	// Journal rendu tel quel.
	if _, out := run("root", "module:external:logs", "--name=demo"); out != "<info>ligne</info>\n" {
		t.Errorf("journal : %q", out)
	}
	n := len(fake.Calls)
	if code, _ := run("root", "module:external:remove", "--name=git"); code != 1 || len(fake.Calls) != n {
		t.Error("identifiant réservé passé à root")
	}
	if code, _ := run("wpanel", "module:external:start", "--name=demo"); code == 0 || len(fake.Calls) != n {
		t.Error("module:external:start permis à wpanel")
	}
}

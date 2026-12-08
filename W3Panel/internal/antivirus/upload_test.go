package antivirus

import (
	"bytes"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"w3panel/internal/system"
)

// uploadFixture : mode mémorisé et socket du démon dans un dossier temporaire.
type uploadFixture struct {
	u    *UploadScanner
	run  *system.Fake
	logs *bytes.Buffer
	dir  string
}

func newUploadFixture(t *testing.T, mode string, daemon bool) *uploadFixture {
	t.Helper()
	dir := t.TempDir()
	f := &uploadFixture{run: &system.Fake{Responses: map[string]system.FakeResponse{}}, logs: &bytes.Buffer{}, dir: dir}
	if mode != "" {
		os.WriteFile(filepath.Join(dir, "mode"), []byte(mode+"\n"), 0o644)
	}
	sock := filepath.Join(dir, "clamd.sock")
	if daemon {
		l, err := net.Listen("unix", sock)
		if err != nil {
			t.Skip("socket Unix impossible :", err)
		}
		t.Cleanup(func() { l.Close() })
	}
	f.u = &UploadScanner{Run: f.run, Log: slog.New(slog.NewTextHandler(f.logs, nil)), Socket: sock, Mode: filepath.Join(dir, "mode")}
	return f
}

func (f *uploadFixture) respond(code int, out string, err error) {
	f.run.Responses["antivirus : analyse d'un envoi"] = system.FakeResponse{Result: system.Result{Code: code, Stdout: []byte(out)}, Err: err}
}

// Antivirus désactivé (ou mode inconnu) : aucune analyse, rien dans le journal ; démon arrêté ou
// fichier trop gros : envoi non analysé, noté ; aucune commande lancée.
func TestUploadScanSkipped(t *testing.T) {
	for _, mode := range []string{"", "off", "turbo"} {
		f := newUploadFixture(t, mode, true)
		if r := f.u.Scan(ctx, "ua", []byte("x")); r.Skipped != SkipDisabled || len(f.run.Calls) != 0 {
			t.Errorf("mode %q : %+v %v", mode, r, f.run.Names())
		}
		if f.u.ScanUpload(ctx, "ua", []byte("x")) != "" || f.logs.Len() != 0 {
			t.Errorf("mode %q : journal %s", mode, f.logs)
		}
	}
	f := newUploadFixture(t, ModePermanent, false)
	if sig := f.u.ScanUpload(ctx, "ua", []byte("x")); sig != "" || len(f.run.Calls) != 0 || !strings.Contains(f.logs.String(), "raison="+SkipDaemon) {
		t.Errorf("démon arrêté : %q %v %s", sig, f.run.Names(), f.logs)
	}
	// Un fichier ordinaire à la place du socket ne compte pas.
	os.WriteFile(filepath.Join(f.dir, "clamd.sock"), nil, 0o644)
	if r := f.u.Scan(ctx, "ua", []byte("x")); r.Skipped != SkipDaemon {
		t.Errorf("faux socket : %+v", r)
	}
	f = newUploadFixture(t, ModeOnDemand, true)
	if r := f.u.Scan(ctx, "ua", make([]byte, UploadMaxScan+1)); r.Skipped != SkipTooLarge || len(f.run.Calls) != 0 {
		t.Errorf("trop gros : %+v %v", r, f.run.Names())
	}
}

// Démon chargé : contenu passé à clamdscan sur l'entrée standard, sous l'identité du site ;
// code 1 : signature lue (réduite aux caractères des noms de ClamAV) ; erreur : non analysé.
func TestUploadScan(t *testing.T) {
	f := newUploadFixture(t, ModeOnDemand, true)
	if r := f.u.Scan(ctx, "ua", []byte("propre")); r != (UploadResult{}) {
		t.Fatalf("propre : %+v", r)
	}
	c := f.run.Calls[0]
	if c.Program != system.ProgClamdScan || c.As != "ua" || string(c.Stdin) != "propre" || !slices.Equal(c.OKCodes, []int{0, 1}) ||
		!slices.Equal(c.Args, []string{"--config-file=/etc/w3panel/clamav/clamdscan.conf", "--no-summary", "--infected", "--stdout", "-"}) {
		t.Fatalf("commande : %+v", c)
	}
	for out, want := range map[string]string{
		"stream: Eicar-Test-Signature FOUND\n":          "Eicar-Test-Signature",
		"stream: Php.Webshell<script>-1 FOUND\n":        "Php.Webshellscript-1",
		"stream: YARA.php_shell.UNOFFICIAL FOUND\n":     "YARA.php_shell.UNOFFICIAL",
		"WARNING: quelque chose\nstream: Sig:1 FOUND\n": "Sig:1",
		"illisible\n": "unknown",
		"stream: " + strings.Repeat("A", 300) + " FOUND\n": strings.Repeat("A", 200),
	} {
		f.respond(1, out, nil)
		if r := f.u.Scan(ctx, "ua", []byte("x")); r.Signature != want || r.Skipped != "" {
			t.Errorf("%q : %+v", out, r)
		}
	}
	f.respond(2, "", &system.Error{Name: "antivirus : analyse d'un envoi", Code: 2})
	if sig := f.u.ScanUpload(ctx, "ua", []byte("x")); sig != "" || !strings.Contains(f.logs.String(), "raison="+SkipError) {
		t.Errorf("erreur : %q %s", sig, f.logs)
	}
	// Compte refusé par le contrôle des commandes : pas de commande.
	n := len(f.run.Calls)
	if r := f.u.Scan(ctx, "root", []byte("x")); r.Skipped != SkipError || len(f.run.Calls) != n {
		t.Errorf("root : %+v", r)
	}
	if _, err := system.ClamdScanStream("wpanel", nil); err == nil {
		t.Error("wpanel accepté")
	}
}

package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"w3panel/internal/siteops"
	"w3panel/internal/system"
)

// G-268 : site:limits affiche les limites par défaut, les change (tranche utilisateur limitée,
// limites enregistrées), refuse une valeur hors des bornes ; profil root seulement.
func TestSiteLimitsCommand(t *testing.T) {
	w := newWebAccessHarness(t)
	run := &system.Fake{Responses: map[string]system.FakeResponse{}}
	exec := func(caller string, args ...string) (int, string) {
		var out bytes.Buffer
		e := &Env{Out: &out, Err: &out, In: strings.NewReader(""), DB: w.h.db, Caller: caller, Now: func() time.Time { return w.h.now }, Registry: Registry(),
			AppName: "W3Panel CLI", Ops: &siteops.Ops{DB: w.h.db, Run: run, Now: func() time.Time { return w.h.now }}}
		return Run(ctx, e, args), out.String()
	}
	if code, out := exec("root", "site:limits", "--domainName=a.test"); code != 0 || !strings.Contains(out, "memory 1024 MiB, CPU 100 % of a core, 200 processes, disk unlimited.") || !strings.Contains(out, "Default limits") {
		t.Fatalf("affichage : %d %q", code, out)
	}
	if code, out := exec("root", "site:limits", "--domainName=a.test", "--memory=2048", "--cpu=150"); code != 0 || !strings.Contains(out, "memory 2048 MiB, CPU 150 % of a core, 200 processes, disk unlimited (applied).") {
		t.Fatalf("changement : %d %q", code, out)
	}
	found := false
	for _, c := range run.Snapshot() {
		found = found || strings.Join(c.Args, " ") == "account site-limits example 2048 150 200"
	}
	if !found {
		t.Fatalf("tranche utilisateur non limitée : %v", run.Names())
	}
	if code, out := exec("root", "site:limits", "--domainName=a.test", "--memory=64"); code != 1 || !strings.Contains(out, "limits out of range") {
		t.Fatalf("hors bornes : %d %q", code, out)
	}
	// Seuil de disque (G-301) : posé par w3panel-root, limite dure affichée ; hors bornes refusé.
	if code, out := exec("root", "site:limits", "--domainName=a.test", "--disk=10240"); code != 0 || !strings.Contains(out, "disk 10240 MiB (hard limit 11264 MiB) (applied).") {
		t.Fatalf("disque : %d %q", code, out)
	}
	found = false
	for _, c := range run.Snapshot() {
		found = found || strings.Join(c.Args, " ") == "quota set example 10240"
	}
	if !found {
		t.Fatalf("seuil de disque non posé : %v", run.Names())
	}
	if code, out := exec("root", "site:limits", "--domainName=a.test", "--disk=100"); code != 1 || !strings.Contains(out, "limits out of range") {
		t.Fatalf("disque hors bornes : %d %q", code, out)
	}
	if code, out := exec("root", "site:limits", "--domainName=a.test", "--reset", "--disk=0"); code != 1 || !strings.Contains(out, "--disk") {
		t.Fatalf("--reset avec --disk : %d %q", code, out)
	}
	if code, _ := exec("wpanel", "site:limits", "--domainName=a.test"); code != 1 {
		t.Fatal("commande accessible au profil wpanel")
	}
}

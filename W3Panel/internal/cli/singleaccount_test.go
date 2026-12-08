package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/siteops"
	"w3panel/internal/system"
)

// site:single-account:* (G-242, lot 3) : la conversion elle-même est essayée dans
// internal/siteusers ; ici, les sorties, la simulation et l'enchaînement avec l'accès de nginx.
func TestSingleAccountCommands(t *testing.T) {
	w := newWebAccessHarness(t)
	// b.test, créé avant G-241 : FTPS ouvert pour son compte FTP.
	w.h.db.Exec(`INSERT INTO w3panel_site_access (site_id, ssh, sftp, ftp) SELECT id, 0, 0, 'ftps' FROM site WHERE user = 'shop'`)
	w.run.Responses["fichiers d'autres comptes"] = system.FakeResponse{Result: system.Result{Stdout: []byte("0\n")}}
	passwd := filepath.Join(t.TempDir(), "passwd")
	os.WriteFile(passwd, []byte("example:x:1001:1001:umask=027:/home/example:/bin/bash\nshop:x:1002:1002::/home/shop:/bin/bash\n"), 0o644)
	exec := func(caller string, args ...string) (int, string) {
		var out, errw bytes.Buffer
		e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: w.h.db, Caller: caller, Now: func() time.Time { return w.h.now }, Registry: Registry(),
			AppName: "W3Panel CLI", WebAccess: w.svc, Ops: &siteops.Ops{DB: w.h.db, Run: w.run}, PasswdFile: passwd}
		return Run(ctx, e, args), out.String() + errw.String()
	}
	code, out := exec("root", "site:single-account:status")
	if code != 0 || out != "a.test single account login=closed umask=027\nb.test to convert (ssh=0 sftp=0 ftp=1) login=closed umask=007\n1 site(s) still have SSH, SFTP or FTP accounts of their own.\n" {
		t.Fatalf("status : %d\n%s", code, out)
	}
	// Réservée à root : pour le compte du panneau, la commande n'existe pas.
	if code, out := exec("wpanel", "site:single-account:convert", "--domainName=b.test"); code != 1 || !strings.Contains(out, `Command "site:single-account:convert" is not defined.`) {
		t.Fatalf("profil wpanel : %d %q", code, out)
	}
	if code, out := exec("root", "site:single-account:convert", "--domainName=nope.test"); code != 1 || !strings.Contains(out, `Site "nope.test" does not exist.`) {
		t.Fatalf("site inconnu : %d %q", code, out)
	}
	// Simulation : ce qui serait fait, rien de lancé hors des lectures.
	w.run.Calls = nil
	code, out = exec("root", "site:single-account:convert", "--domainName=b.test", "--dry-run")
	for _, want := range []string{"FTP account bob-ftp: would be removed, no key: this person needs a key for the site account", "FTP stays open for the site: it connects over FTPS as shop.ftp once an FTPS password is set",
		"would create files in 640 and directories in 750 (umask 027)", "Simulation only: nothing was changed."} {
		if code != 0 || !strings.Contains(out, want) {
			t.Errorf("simulation, absent : %q\n%s", want, out)
		}
	}
	for _, c := range w.run.Snapshot() {
		if c.Program != system.ProgBash {
			t.Errorf("simulation : %s %v", c.Program, c.Args)
		}
	}
	// Conversion d'un site encore lu par nginx par le groupe : comptes retirés, conseil donné.
	w.run.Calls = nil
	code, out = exec("root", "site:single-account:convert", "--domainName=b.test")
	if code != 0 || !strings.Contains(out, "FTP account bob-ftp: removed") || !strings.Contains(out, "run wpanelctl site:web-access:acl --domainName=b.test") ||
		!strings.Contains(out, "b.test now has a single account: shop.") {
		t.Fatalf("conversion : %d\n%s", code, out)
	}
	var calls []string
	for _, c := range w.run.Snapshot() {
		if c.Program == system.ProgRoot || c.Program == system.ProgChownTree {
			calls = append(calls, strings.Join(c.Args, " "))
		}
	}
	if got := strings.Join(calls, "|"); got != "account lock bob-ftp|account kill bob-ftp|account kill bob-ftp|account delete bob-ftp|shop shop shop .|account site-umask shop" {
		t.Fatalf("appels : %s", got)
	}
	var n int
	w.h.db.QueryRow(`SELECT COUNT(*) FROM ftp_user`).Scan(&n)
	if n != 0 {
		t.Fatal("compte FTP resté en base")
	}
	// Site déjà lu par ACL, sans compte, masque posé : ACL et modes 640 et 750 reposés.
	w.groups(t, false, true)
	w.run.Calls = nil
	code, out = exec("root", "site:single-account:convert", "--domainName=a.test")
	if code != 0 || !strings.Contains(out, "a.test: no SSH, SFTP or FTP account of its own.") || !strings.Contains(out, "Files kept in 640 and directories in 750") {
		t.Fatalf("site sans compte : %d\n%s", code, out)
	}
	applied := false
	for _, c := range w.run.Snapshot() {
		if c.Program == system.ProgBash && len(c.Args) > 5 && c.Args[2] == "w3panel-web-access" && c.Args[5] == "1" {
			applied = true
		}
		if c.Program == system.ProgRoot || c.Program == system.ProgChownTree {
			t.Errorf("appel inutile : %s %v", c.Program, c.Args)
		}
	}
	if !applied {
		t.Fatal("ACL de nginx non reposées en mode strict")
	}
	if code, out = exec("root", "site:single-account:status"); code != 0 || !strings.Contains(out, "0 site(s) still have") {
		t.Fatalf("status après : %s", out)
	}
}

package cli

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"w3panel/internal/siteops"
	"w3panel/internal/system"
	"w3panel/internal/vhost"
)

// G-412 (D2) : site:suspend et site:reactivate : vhost réécrit avec puis sans le bloc 503,
// auteur « wpanelctl », audit, répétition sans effet, site inconnu refusé.
func TestSiteSuspendCommands(t *testing.T) {
	h := newHarness(t)
	h.certSite(t)
	h.db.Exec(`UPDATE site SET vhost_template = 'server {
  {{server_name}}
  {{root}}
}
'`)
	fake := &system.Fake{}
	exec := func(args ...string) (int, string) {
		var out, errw bytes.Buffer
		e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: h.db, Caller: "root", Now: func() time.Time { return h.now }, Registry: Registry(),
			AppName: "W3Panel CLI", Ops: &siteops.Ops{DB: h.db, Run: fake, VhostDir: t.TempDir(), Now: func() time.Time { return h.now }}}
		return Run(ctx, e, args), out.String() + errw.String()
	}
	if code, out := exec("site:suspend", "--domainName=www.example.com"); code != 0 || !strings.Contains(out, "has been suspended") {
		t.Fatalf("suspension : %d %q", code, out)
	}
	if c := fake.Snapshot(); len(c) == 0 || !strings.Contains(string(c[0].Stdin), vhost.SuspendedBlock) {
		t.Fatalf("vhost : %v", fake.Names())
	}
	var by string
	h.db.QueryRow(`SELECT suspended_by FROM site`).Scan(&by)
	if by != "wpanelctl" {
		t.Fatalf("auteur %q", by)
	}
	fake.Reset()
	if code, out := exec("site:suspend", "--domainName=www.example.com"); code != 0 || !strings.Contains(out, "already suspended") || len(fake.Snapshot()) != 0 {
		t.Fatalf("répétition : %d %q", code, out)
	}
	if code, out := exec("site:reactivate", "--domainName=www.example.com"); code != 0 || !strings.Contains(out, "has been reactivated") {
		t.Fatalf("réactivation : %d %q", code, out)
	}
	if code, out := exec("site:reactivate", "--domainName=www.example.com"); code != 0 || !strings.Contains(out, "already active") {
		t.Fatalf("réactivation répétée : %d %q", code, out)
	}
	if code, _ := exec("site:suspend", "--domainName=absent.example.com"); code != 1 {
		t.Fatal("site inconnu accepté")
	}
	var n int
	h.db.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name IN ('SITE_SUSPENDED', 'SITE_REACTIVATED')`).Scan(&n)
	if n != 2 {
		t.Fatalf("%d événements, 2 attendus", n)
	}
}

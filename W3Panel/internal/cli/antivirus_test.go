package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/antivirus"
	"w3panel/internal/siteops"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// antivirus:scan et antivirus:status (G-221) : antivirus désactivé (défaut) sans effet et code
// 0 ; demandes du panneau absentes : aucune commande ; une passe déjà en cours : rien, code 0 ;
// passe complète : démon chargé puis arrêté, analyse enregistrée ; état lisible.
func TestAntivirusCommands(t *testing.T) {
	h := newHarness(t)
	h.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'a.test', '', 'ua', 0, '', 0, 0)`)
	fake := &system.Fake{Responses: map[string]system.FakeResponse{"clamav info": {Result: system.Result{Stdout: []byte("installed=no\nmode=off\n")}}}}
	run := func(args ...string) (int, string) {
		var out, errw bytes.Buffer
		e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: h.db, Caller: "wpanel", Now: func() time.Time { return h.now },
			Registry: Registry(), AppName: "W3Panel CLI", Ops: &siteops.Ops{DB: h.db, Run: fake, Now: func() time.Time { return h.now }}}
		return Run(ctx, e, args), out.String() + errw.String()
	}
	if code, out := run("antivirus:scan"); code != 0 || !strings.Contains(out, antivirus.ErrDisabled.Error()) || len(fake.Calls) != 1 {
		t.Fatalf("désactivé : %d %q %v", code, out, fake.Names())
	}
	fake.Calls = nil
	if code, out := run("antivirus:scan", "--queued"); code != 0 || out != "" || len(fake.Calls) != 0 {
		t.Fatalf("rien en attente : %d %q %v", code, out, fake.Names())
	}
	if code, _ := run("antivirus:scan", "--queued", "--domainName=a.test"); code == 0 {
		t.Error("--queued avec --domainName accepté")
	}

	fake.Responses["clamav info"] = system.FakeResponse{Result: system.Result{Stdout: []byte("installed=yes\nmode=on-demand\nsignatures=yes\nengine=ClamAV 1.4.3/27831\n")}}
	unlock, err := system.LockFile(ctx, filepath.Join(filepath.Dir(h.db.Path), antivirusLockFile), true, 0)
	if err != nil {
		t.Fatal(err)
	}
	fake.Calls = nil
	if code, out := run("antivirus:scan"); code != 0 || !strings.Contains(out, "already running") || len(fake.Calls) != 0 {
		t.Fatalf("passe en cours : %d %q %v", code, out, fake.Names())
	}
	unlock()
	// Analyse restée « en cours » (passe interrompue) : close au début de la passe suivante.
	h.db.Exec(`INSERT INTO antivirus_scan (site_id, kind, status, created_at, started_at) VALUES (1, 'full', 'running', ?, ?)`, store.FormatTime(h.now), store.FormatTime(h.now))
	if code, out := run("antivirus:scan", "--full"); code != 0 || !strings.Contains(out, "1 site(s) scanned") {
		t.Fatalf("passe : %d %q", code, out)
	}
	names := fake.Names()
	if names[0] != "clamav info" || names[1] != "clamav daemon start" || names[len(names)-1] != "clamav daemon stop" {
		t.Errorf("commandes : %v", names)
	}
	var interrupted, clean int
	h.db.QueryRow(`SELECT COUNT(*) FROM antivirus_scan WHERE status = 'error' AND message = 'Interrupted.'`).Scan(&interrupted)
	h.db.QueryRow(`SELECT COUNT(*) FROM antivirus_scan WHERE status = 'clean'`).Scan(&clean)
	if interrupted != 1 || clean != 1 {
		t.Errorf("analyses : %d interrompue(s), %d propre(s)", interrupted, clean)
	}
	if code, out := run("antivirus:status"); code != 0 || !strings.Contains(out, "antivirus=enabled installed=true mode=on-demand") || !strings.Contains(out, "a.test last=") || !strings.Contains(out, "status=clean") {
		t.Errorf("état : %d %q", code, out)
	}
}

// antivirus:quarantine:purge (G-222) : lancée même antivirus désactivé ; une seule commande
// root ; les copies retirées passent à « deleted ».
func TestAntivirusQuarantinePurge(t *testing.T) {
	h := newHarness(t)
	h.db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'a.test', '', 'ua', 0, '', 0, 0)`)
	h.db.Exec(`INSERT INTO antivirus_finding (site_id, path, signature, status, quarantine_id, first_seen_at, last_seen_at, updated_at)
		VALUES (1, 'tmp/x.php', 'Sig', 'quarantined', '0123456789abcdef0123456789abcdef', '2026-10-01 00:00:00', '2026-10-01 00:00:00', '2026-10-01 00:00:00')`)
	fake := &system.Fake{Responses: map[string]system.FakeResponse{"antivirus purge": {Result: system.Result{Stdout: []byte("ua 0123456789abcdef0123456789abcdef\n")}}}}
	var out, errw bytes.Buffer
	e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: h.db, Caller: "wpanel", Now: func() time.Time { return h.now },
		Registry: Registry(), AppName: "W3Panel CLI", Ops: &siteops.Ops{DB: h.db, Run: fake, Now: func() time.Time { return h.now }}}
	if code := Run(ctx, e, []string{"antivirus:quarantine:purge"}); code != 0 || !strings.Contains(out.String(), "1 file(s) deleted") {
		t.Fatalf("%d %q %q", code, out.String(), errw.String())
	}
	if names := fake.Names(); len(names) != 1 || names[0] != "antivirus purge" || fake.Calls[0].As != system.AsRoot {
		t.Errorf("commandes : %v", names)
	}
	var status string
	h.db.QueryRow(`SELECT status FROM antivirus_finding`).Scan(&status)
	if status != antivirus.FindingDeleted {
		t.Errorf("état : %q", status)
	}
}

// antivirus:signatures:update (G-224, cron) : une commande root ; antivirus désactivé : code 0
// (rien à faire) ; échec du téléchargement : code 1.
func TestAntivirusSignaturesUpdate(t *testing.T) {
	h := newHarness(t)
	fake := &system.Fake{Responses: map[string]system.FakeResponse{}}
	run := func() (int, string) {
		var out, errw bytes.Buffer
		e := &Env{Out: &out, Err: &errw, In: strings.NewReader(""), DB: h.db, Caller: "wpanel", Now: func() time.Time { return h.now },
			Registry: Registry(), AppName: "W3Panel CLI", Ops: &siteops.Ops{DB: h.db, Run: fake, Now: func() time.Time { return h.now }}}
		code := Run(ctx, e, []string{"antivirus:signatures:update"})
		return code, out.String() + errw.String()
	}
	if code, out := run(); code != 0 || !strings.Contains(out, "up to date") || fake.Calls[0].As != system.AsRoot || strings.Join(fake.Calls[0].Args, " ") != "lmd update" {
		t.Fatalf("%d %q %+v", code, out, fake.Calls)
	}
	fake.Responses["clamav lmd update"] = system.FakeResponse{Err: &system.Error{Name: "clamav lmd update", Code: 4}}
	if code, out := run(); code != 0 || !strings.Contains(out, "disabled") {
		t.Errorf("désactivé : %d %q", code, out)
	}
	fake.Responses["clamav lmd update"] = system.FakeResponse{Err: &system.Error{Name: "clamav lmd update", Code: 1}}
	if code, out := run(); code != 1 || !strings.Contains(out, "could not be downloaded") {
		t.Errorf("échec : %d %q", code, out)
	}
}

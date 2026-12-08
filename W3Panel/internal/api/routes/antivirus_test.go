package routes

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"w3panel/internal/antivirus"
	"w3panel/internal/api/apikey"
	"w3panel/internal/system"
)

const avQID = "0123456789abcdef0123456789abcdef"

// avEnv : sites shop (compte shop, alice y est rattachée) et blog ; antivirus activé ; une
// détection par site.
func avEnv(t *testing.T) (*testEnv, int64, int64) {
	t.Helper()
	e := accessEnv(t)
	e.fake.Responses = map[string]system.FakeResponse{
		"clamav info":          {Result: system.Result{Stdout: []byte("installed=yes\nmode=on-demand\nsignatures=yes\n")}},
		"antivirus quarantine": {Result: system.Result{Stdout: []byte(`{"id":"` + avQID + `","sha256":"abc","size":3}` + "\n")}},
	}
	add := func(domain, path string) int64 {
		res, err := e.panel.Exec(`INSERT INTO antivirus_finding (site_id, path, signature, status, first_seen_at, last_seen_at, updated_at)
			SELECT id, ?, 'Php.Webshell-1', 'detected', '2026-11-23 01:30:00', '2026-11-23 01:30:00', '2026-11-23 01:30:00' FROM site WHERE domain_name = ?`, path, domain)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := res.LastInsertId()
		return id
	}
	return e, add("shop.example.test", "htdocs/public/x.php"), add("blog.example.test", "htdocs/public/y.php")
}

// Antivirus d'un site (G-224) : lecture par tout utilisateur du site, sites des autres en 404 ;
// analyse demandée (antivirus désactivé, déjà demandée : 409) ; exclusions contrôlées
// (gestionnaires) ; quarantaine, « ignorer », suppression de la copie (gestionnaires, confirmation
// exigée), restauration (administrateurs) ; commandes root avec le compte et le chemin seulement ;
// événements d'audit du panneau.
func TestSiteAntivirus(t *testing.T) {
	e, shopFinding, blogFinding := avEnv(t)
	alice, marc := e.userToken("alice"), e.userToken("marc")
	base := "/api/v1/sites/shop.example.test/antivirus"

	var av SiteAntivirus
	e.data("GET", base, alice, "", 200, &av)
	if !av.Enabled || len(av.Findings) != 1 || av.Findings[0].Path != "htdocs/public/x.php" || av.Findings[0].Status != "detected" || len(av.Scans) != 0 ||
		av.Exclusions == nil {
		t.Fatalf("%+v", av)
	}
	if status, env := e.call("GET", "/api/v1/sites/blog.example.test/antivirus", alice, ""); status != 404 || errCode(env) != "SITE_NOT_FOUND" {
		t.Fatalf("site d'un autre : %d", status)
	}

	// Analyse demandée par l'utilisateur du site ; une seconde : 409.
	var sc AntivirusScan
	e.data("POST", base+"/scans", alice, "", 201, &sc)
	if sc.Status != antivirus.ScanQueued || sc.Kind != antivirus.KindFull || !strings.HasSuffix(sc.RequestedBy, "@alice") {
		t.Fatalf("analyse : %+v", sc)
	}
	if status, env := e.call("POST", base+"/scans", alice, ""); status != 409 || errCode(env) != "ANTIVIRUS_SCAN_PENDING" {
		t.Fatalf("seconde demande : %d %s", status, env["error"])
	}
	if len(e.panelEvents(antivirus.EventScanRequest)) != 1 {
		t.Error("demande d'analyse absente du journal")
	}

	// Exclusions : gestionnaires seulement, contrôlées.
	if status, env := e.call("PATCH", base, alice, `{"exclusions":["htdocs/public/node_modules"]}`); status != 403 || errCode(env) != "INSUFFICIENT_ROLE" {
		t.Fatalf("exclusions par un utilisateur : %d %s", status, env["error"])
	}
	for _, bad := range []string{`{}`, `{"exclusions":["../etc"]}`, `{"exclusions":["logs/x"]}`, `{"exclusions":["htdocs/a\nhtdocs/b"]}`, `{"exclusions":[""]}`} {
		if status, env := e.call("PATCH", base, marc, bad); status != 422 || errCode(env) != "VALIDATION_FAILED" {
			t.Errorf("%s : %d %s", bad, status, env["error"])
		}
	}
	e.data("PATCH", base, marc, `{"exclusions":["htdocs/public/node_modules/","htdocs/public/node_modules"]}`, 200, &av)
	if len(av.Exclusions) != 1 || av.Exclusions[0] != "htdocs/public/node_modules" {
		t.Fatalf("exclusions : %v", av.Exclusions)
	}

	// Actions : rôle, détection d'un autre site, identifiant invalide.
	finding := func(id int64, action string) string {
		return fmt.Sprintf("%s/findings/%d/%s", base, id, action)
	}
	for _, c := range []struct{ method, path, token, code string }{
		{"POST", finding(shopFinding, "quarantine"), alice, "INSUFFICIENT_ROLE"},
		{"POST", finding(shopFinding, "ignore"), alice, "INSUFFICIENT_ROLE"},
		{"POST", finding(shopFinding, "restore"), marc, "INSUFFICIENT_ROLE"},
		{"POST", finding(blogFinding, "quarantine"), marc, "FINDING_NOT_FOUND"},
		{"POST", base + "/findings/abc/quarantine", marc, "FINDING_NOT_FOUND"},
		{"POST", finding(shopFinding, "quarantine"), e.token(apikey.ScopeSitesRead), "INSUFFICIENT_SCOPE"},
	} {
		if status, env := e.call(c.method, c.path, c.token, ""); errCode(env) != c.code {
			t.Errorf("%s %s : %d %s", c.method, c.path, status, env["error"])
		}
	}
	if n := countRoot(e); n != 0 {
		t.Fatalf("%d commandes root pour des refus", n)
	}

	// Quarantaine par un gestionnaire : commande root avec le compte et le chemin seulement.
	var f AntivirusFinding
	e.data("POST", finding(shopFinding, "quarantine"), marc, "", 200, &f)
	if f.Status != antivirus.FindingQuarantined || f.SHA256 != "abc" {
		t.Fatalf("quarantaine : %+v", f)
	}
	if args := lastRootArgs(e); args != "antivirus quarantine shop htdocs/public/x.php" {
		t.Fatalf("commande : %q", args)
	}
	if ev := e.panelEvents("ANTIVIRUS_QUARANTINE"); len(ev) != 1 || !strings.Contains(ev[0], `"path":"htdocs/public/x.php"`) || len(e.panelEvents("API_WRITE")) != 0 {
		t.Errorf("journal : %v", ev)
	}
	if status, env := e.call("POST", finding(shopFinding, "quarantine"), marc, ""); status != 409 || errCode(env) != "FINDING_ALREADY_HANDLED" {
		t.Errorf("seconde quarantaine : %d %s", status, env["error"])
	}
	// Suppression de la copie : confirmation exigée.
	if status, env := e.call("DELETE", finding(shopFinding, "quarantine"), marc, ""); status != 428 || errCode(env) != "CONFIRMATION_REQUIRED" {
		t.Fatalf("sans confirmation : %d %s", status, env["error"])
	}
	// Restauration (administrateur), refus de w3panel-root traduits.
	e.fake.Responses["antivirus restore"] = system.FakeResponse{Err: &system.Error{Name: "antivirus restore", Code: 4}}
	if status, env := e.call("POST", finding(shopFinding, "restore"), e.admin, ""); status != 409 || errCode(env) != "ANTIVIRUS_RESTORE_TARGET_EXISTS" {
		t.Fatalf("restauration sur un fichier présent : %d %s", status, env["error"])
	}
	delete(e.fake.Responses, "antivirus restore")
	e.data("POST", finding(shopFinding, "restore"), e.admin, "", 200, &f)
	if f.Status != antivirus.FindingRestored || lastRootArgs(e) != "antivirus restore shop "+avQID {
		t.Fatalf("restauration : %+v %q", f, lastRootArgs(e))
	}

	// Ignorer, puis suppression d'une copie (autre détection, mise en quarantaine).
	res, _ := e.panel.Exec(`INSERT INTO antivirus_finding (site_id, path, signature, status, first_seen_at, last_seen_at, updated_at)
		SELECT id, 'tmp/z.php', 'Sig', 'detected', '2026-11-23 01:30:00', '2026-11-23 01:30:00', '2026-11-23 01:30:00' FROM site WHERE domain_name = 'shop.example.test'`)
	other, _ := res.LastInsertId()
	e.data("POST", finding(other, "quarantine"), marc, "", 200, &f)
	e.data("DELETE", finding(other, "quarantine")+fmt.Sprintf("?confirm=%d", other), marc, "", 200, &f)
	if f.Status != antivirus.FindingDeleted || lastRootArgs(e) != "antivirus delete shop "+avQID {
		t.Fatalf("suppression : %+v %q", f, lastRootArgs(e))
	}
	res, _ = e.panel.Exec(`INSERT INTO antivirus_finding (site_id, path, signature, status, first_seen_at, last_seen_at, updated_at)
		SELECT id, 'tmp/w.php', 'Sig', 'detected', '2026-11-23 01:30:00', '2026-11-23 01:30:00', '2026-11-23 01:30:00' FROM site WHERE domain_name = 'shop.example.test'`)
	w, _ := res.LastInsertId()
	e.data("POST", finding(w, "ignore"), marc, "", 200, &f)
	if f.Status != antivirus.FindingIgnored {
		t.Fatalf("ignorer : %+v", f)
	}

	// Antivirus désactivé : lecture possible, analyse refusée.
	e.fake.Responses["clamav info"] = system.FakeResponse{Result: system.Result{Stdout: []byte("installed=yes\nmode=off\n")}}
	e.panel.Exec(`UPDATE antivirus_scan SET status = 'clean'`)
	e.data("GET", base, alice, "", 200, &av)
	if av.Enabled || len(av.Scans) != 1 {
		t.Fatalf("désactivé : %+v", av)
	}
	if status, env := e.call("POST", base+"/scans", alice, ""); status != 409 || errCode(env) != "ANTIVIRUS_DISABLED" {
		t.Fatalf("analyse désactivée : %d %s", status, env["error"])
	}
	raw, _ := json.Marshal(av)
	if strings.Contains(string(raw), "quarantineId") {
		t.Error("identifiant de la quarantaine exposé")
	}
}

// countRoot : commandes lancées en root (w3panel-root).
func countRoot(e *testEnv) int {
	n := 0
	for _, c := range e.fake.Snapshot() {
		if c.Program == system.ProgRoot {
			n++
		}
	}
	return n
}

// lastRootArgs : arguments de la dernière commande lancée par w3panel-root.
func lastRootArgs(e *testEnv) string {
	calls := e.fake.Snapshot()
	for i := len(calls) - 1; i >= 0; i-- {
		if calls[i].Program == system.ProgRoot {
			return strings.Join(calls[i].Args, " ")
		}
	}
	return ""
}

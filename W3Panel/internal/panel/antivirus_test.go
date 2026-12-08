package panel

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/antivirus"
	"w3panel/internal/system"
)

// clamAVFixture : panneau avec un administrateur connecté et un faux w3panel-clamav ; la
// machine a 2 Go de mémoire.
func clamAVFixture(t *testing.T) (*env, *system.Fake) {
	t.Helper()
	e := setup(t)
	e.addUser(t, "admin", "admin123!", account.RoleAdmin, false, "")
	mem := filepath.Join(t.TempDir(), "meminfo")
	os.WriteFile(mem, []byte("MemTotal:        2000000 kB\nMemAvailable:    1500000 kB\nSwapFree:        0 kB\n"), 0o644)
	fake := &system.Fake{Responses: map[string]system.FakeResponse{}}
	e.p.Antivirus = &antivirus.Service{Run: fake, Meminfo: mem}
	e.login(t, "admin", "admin123!")
	return e, fake
}

// clamAVCalls : commandes du script lancées, hors lecture de l'état (info, status).
func clamAVCalls(f *system.Fake) []string {
	var out []string
	for _, c := range f.Calls {
		if c.Program == system.ProgClamAV && c.Name != "clamav info" && c.Name != "clamav status" {
			out = append(out, strings.Join(c.Args, " "))
		}
	}
	return out
}

func clamAVXHR(t *testing.T, e *env, path string, v url.Values) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+path, strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	resp, err := e.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// Sécurité > ClamAV (G-220) : onglet présent, antivirus désactivé par défaut (rien d'installé ni
// de lancé à l'affichage), activation par installation en tâche de fond, jeton exigé, mode
// permanent refusé sous 3 Go sans confirmation, journal d'audit.
func TestAdminClamAVDisabledByDefault(t *testing.T) {
	e, fake := clamAVFixture(t)
	if _, body := e.get(t, "/admin/firewall"); !strings.Contains(body, `href="/admin/security/clamav"`) {
		t.Fatal("onglet ClamAV absent de Sécurité")
	}
	resp, body := e.get(t, "/admin/security/clamav")
	if resp.StatusCode != 200 {
		t.Fatalf("page : %d %.400s", resp.StatusCode, body)
	}
	for _, want := range []string{`data-clamav-state="disabled"`, `action="/admin/security/clamav/enable"`, `data-pg-install data-status-url="/admin/security/clamav/status"`,
		`data-pg-install-action`, `name="confirm_memory"`, `value="on-demand" class="mt-1" checked`, "1.9 GB"} {
		if !strings.Contains(body, want) {
			t.Errorf("page : %q absent", want)
		}
	}
	for _, absent := range []string{`/admin/security/clamav/disable"`, `/admin/security/clamav/remove"`, `data-job-running`} {
		if strings.Contains(body, absent) {
			t.Errorf("page d'un antivirus désactivé : %q présent", absent)
		}
	}
	if calls := clamAVCalls(fake); len(calls) != 0 {
		t.Fatalf("commandes lancées à l'affichage : %v", calls)
	}
	m := regexp.MustCompile(`action="/admin/security/clamav/enable"[^>]*>\s*<input type="hidden" name="_token" value="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("jeton absent")
	}
	token := m[1]

	if code, _ := clamAVXHR(t, e, "/admin/security/clamav/enable", url.Values{"_token": {"faux"}, "mode": {"on-demand"}}); code != 403 || len(clamAVCalls(fake)) != 0 {
		t.Fatalf("jeton invalide : %d", code)
	}
	code, v := clamAVXHR(t, e, "/admin/security/clamav/enable", url.Values{"_token": {token}, "mode": {"permanent"}})
	if code != 409 || v["message"] != antivirus.ErrLowMemory.Error() || len(clamAVCalls(fake)) != 0 {
		t.Fatalf("permanent sous 3 Go : %d %v %v", code, v, clamAVCalls(fake))
	}
	if code, v := clamAVXHR(t, e, "/admin/security/clamav/enable", url.Values{"_token": {token}, "mode": {"turbo"}}); code != 409 || v["message"] != antivirus.ErrBadMode.Error() {
		t.Fatalf("mode inconnu : %d %v", code, v)
	}
	code, v = clamAVXHR(t, e, "/admin/security/clamav/enable", url.Values{"_token": {token}, "mode": {"on-demand"}})
	if code != 200 || v["ok"] != true || v["started"] != true || !slices.Equal(clamAVCalls(fake), []string{"start install on-demand"}) {
		t.Fatalf("activation : %d %v %v", code, v, clamAVCalls(fake))
	}
	if eventCount(e, antivirus.EventEnable) != 1 {
		t.Error("événement d'activation absent")
	}
	// Installation en cours : suivie par la page, nouvelle demande refusée.
	fake.Responses["clamav status"] = system.FakeResponse{Result: system.Result{Stdout: []byte("action=install\nversion=on-demand\nstatus=running\n--\n")}}
	if _, body := e.get(t, "/admin/security/clamav"); !strings.Contains(body, "data-job-running") || !regexp.MustCompile(`data-pg-install-action[^>]*disabled`).MatchString(body) {
		t.Error("installation en cours non affichée")
	}
	if code, v := clamAVXHR(t, e, "/admin/security/clamav/enable", url.Values{"_token": {token}, "mode": {"permanent"}, "confirm_memory": {"1"}}); code != 409 || v["message"] != antivirus.ErrBusy.Error() {
		t.Errorf("concurrente : %d %v", code, v)
	}
	// Échec : message et journal affichés.
	fake.Responses["clamav status"] = system.FakeResponse{Result: system.Result{Stdout: []byte("action=install\nversion=on-demand\nstatus=failed\nmessage=installation des paquets impossible\n--\nE: Unable to locate package clamav\n")}}
	if _, body := e.get(t, "/admin/security/clamav"); !strings.Contains(body, "installation des paquets impossible") || !strings.Contains(body, "E: Unable to locate package clamav") {
		t.Error("échec non affiché")
	}
}

// ClamAV installé : état affiché, mode changé aussitôt (formulaire), désactivation, retrait en
// tâche de fond ; chaque action notée au journal d'audit.
func TestAdminClamAVInstalled(t *testing.T) {
	e, fake := clamAVFixture(t)
	fake.Responses["clamav info"] = system.FakeResponse{Result: system.Result{Stdout: []byte("installed=yes\nmode=on-demand\ndaemon=inactive\nfreshclam=active\nengine=ClamAV 1.4.3/27831/Sat Nov 22 08:23:02 2026\nsignatures=yes\nsignatures_updated=2026-11-22T08:23:02Z\nsocket=no\n")}}
	_, body := e.get(t, "/admin/security/clamav")
	for _, want := range []string{`data-clamav-state="enabled"`, "2026-11-22 08:23 UTC", "ClamAV 1.4.3/27831", `/admin/security/clamav/disable"`, `/admin/security/clamav/remove"`} {
		if !strings.Contains(body, want) {
			t.Errorf("page : %q absent", want)
		}
	}
	token := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)[1]

	resp := e.post(t, "/admin/security/clamav/enable", url.Values{"_token": {token}, "mode": {"permanent"}, "confirm_memory": {"1"}})
	if resp.Header.Get("Location") != "/admin/security/clamav" || !slices.Equal(clamAVCalls(fake), []string{"mode permanent"}) || eventCount(e, antivirus.EventMode) != 1 {
		t.Fatalf("changement de mode : %s %v", resp.Header.Get("Location"), clamAVCalls(fake))
	}
	e.post(t, "/admin/security/clamav/disable", url.Values{"_token": {token}})
	if !slices.Equal(clamAVCalls(fake), []string{"mode permanent", "mode off"}) || eventCount(e, antivirus.EventDisable) != 1 {
		t.Fatalf("désactivation : %v", clamAVCalls(fake))
	}
	if code, v := clamAVXHR(t, e, "/admin/security/clamav/remove", url.Values{"_token": {token}}); code != 200 || v["started"] != true ||
		!slices.Equal(clamAVCalls(fake), []string{"mode permanent", "mode off", "start remove"}) || eventCount(e, antivirus.EventRemove) != 1 {
		t.Fatalf("retrait : %d %v %v", code, v, clamAVCalls(fake))
	}
}

// Administrateur seulement : ni le gestionnaire de sites ni l'Utilisateur ne voient la page ni
// ne lancent une action.
// Signatures web (G-224) : état et âge affichés, bouton selon le réglage ; activation et
// retrait par le script, journal d'audit ; échec du téléchargement : message, rien d'autre.
func TestAdminClamAVLMD(t *testing.T) {
	e, fake := clamAVFixture(t)
	e.p.Now = func() time.Time { return time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC) }
	base := "installed=yes\nmode=on-demand\ndaemon=inactive\nfreshclam=active\nsignatures=yes\nsocket=no\n"
	fake.Responses["clamav info"] = system.FakeResponse{Result: system.Result{Stdout: []byte(base + "lmd=on\nlmd_version=2026052490478\n")}}
	_, body := e.get(t, "/admin/security/clamav")
	for _, want := range []string{"published on 2026-05-24 (183 days ago)", ">Old</span>", `action="/admin/security/clamav/lmd"`, `name="lmd" value="off"`} {
		if !strings.Contains(body, want) {
			t.Errorf("page : %q absent", want)
		}
	}
	token := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)[1]
	if resp := e.post(t, "/admin/security/clamav/lmd", url.Values{"_token": {"faux"}, "lmd": {"off"}}); resp.StatusCode != 403 || len(clamAVCalls(fake)) != 0 {
		t.Fatalf("jeton invalide : %d", resp.StatusCode)
	}
	resp := e.post(t, "/admin/security/clamav/lmd", url.Values{"_token": {token}, "lmd": {"off"}})
	if resp.Header.Get("Location") != "/admin/security/clamav" || !slices.Equal(clamAVCalls(fake), []string{"lmd off"}) || eventCount(e, antivirus.EventLMD) != 1 {
		t.Fatalf("retrait : %v", clamAVCalls(fake))
	}
	fake.Responses["clamav info"] = system.FakeResponse{Result: system.Result{Stdout: []byte(base + "lmd=off\n")}}
	if _, body := e.get(t, "/admin/security/clamav"); !strings.Contains(body, `name="lmd" value="on"`) || strings.Contains(body, "published on") {
		t.Error("page : signatures retirées mal affichées")
	}
	fake.Responses["clamav lmd on"] = system.FakeResponse{Err: &system.Error{Name: "clamav lmd on", Code: 1}}
	e.post(t, "/admin/security/clamav/lmd", url.Values{"_token": {token}, "lmd": {"on"}})
	if _, body := e.get(t, "/admin/security/clamav"); !strings.Contains(body, "could not be downloaded or were refused") || eventCount(e, antivirus.EventLMD) != 1 {
		t.Errorf("échec : message absent ou événement écrit")
	}
	// Antivirus désactivé : pas de bouton.
	fake.Responses["clamav info"] = system.FakeResponse{Result: system.Result{Stdout: []byte("installed=yes\nmode=off\nlmd=on\n")}}
	if _, body := e.get(t, "/admin/security/clamav"); strings.Contains(body, `action="/admin/security/clamav/lmd"`) {
		t.Error("bouton des signatures web avec l'antivirus désactivé")
	}
}

func TestAdminClamAVAdminOnly(t *testing.T) {
	for _, role := range []string{account.RoleSiteManager, account.RoleUser} {
		e := setup(t)
		e.addUser(t, "someone", "someone123!", role, false, "")
		fake := &system.Fake{Responses: map[string]system.FakeResponse{}}
		e.p.Antivirus = &antivirus.Service{Run: fake}
		e.login(t, "someone", "someone123!")
		if resp, body := e.get(t, "/admin/security/clamav"); strings.Contains(body, "data-clamav-state") {
			t.Errorf("%s : page servie (%d)", role, resp.StatusCode)
		}
		e.post(t, "/admin/security/clamav/disable", url.Values{"_token": {"x"}})
		if len(fake.Calls) != 0 {
			t.Errorf("%s : commandes lancées %v", role, clamAVCalls(fake))
		}
	}
}

const siteAntivirusPage = matrixSite + "/protection/antivirus"

// clamAVInfo : réponse de « w3panel-clamav info » posée sur le faux exécuteur du panneau.
func clamAVInfo(fake *system.Fake, out string) {
	fake.Responses["clamav info"] = system.FakeResponse{Result: system.Result{Stdout: []byte(out)}}
}

func siteScanRows(e *env, siteID int64) (n int) {
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM antivirus_scan WHERE site_id = ?`, siteID).Scan(&n)
	return n
}

// Protection > Antivirus d'un site (G-221) : analyse demandée (une à la fois), détections
// affichées, exclusions enregistrées ou refusées ; journal d'audit.
func TestSiteAntivirus(t *testing.T) {
	e, siteID, _ := matrixSetup(t)
	fake := e.p.System.(*system.Fake)
	clamAVInfo(fake, "installed=yes\nmode=on-demand\nsignatures=yes\n")
	e.p.DB.Exec(`INSERT INTO antivirus_finding (site_id, path, signature, status, first_seen_at, last_seen_at, updated_at)
		VALUES (?, 'htdocs/www.example.test/up/x.php', 'Php.Webshell-1', 'detected', '2026-11-23 01:30:00', '2026-11-23 01:30:00', '2026-11-23 01:30:00')`, siteID)
	matrixLogin(t, e, "admin")
	resp, body := e.get(t, siteAntivirusPage)
	for _, want := range []string{"data-antivirus-scan-now", `name="exclusions"`, "htdocs/www.example.test/up/x.php", "Php.Webshell-1", `href="` + siteAntivirusPage + `" aria-current="page"`} {
		if resp.StatusCode != 200 || !strings.Contains(body, want) {
			t.Errorf("page : %q absent (%d)", want, resp.StatusCode)
		}
	}
	if strings.Contains(body, "data-antivirus-disabled") {
		t.Error("antivirus activé affiché désactivé")
	}
	token := regexp.MustCompile(`antivirus/scan">\s*<input type="hidden" name="_token" value="([^"]+)"`).FindStringSubmatch(body)[1]
	e.post(t, siteAntivirusPage+"/scan", url.Values{"_token": {token}})
	if siteScanRows(e, siteID) != 1 || eventCount(e, antivirus.EventScanRequest) != 1 {
		t.Fatalf("analyse non demandée : %d", siteScanRows(e, siteID))
	}
	e.post(t, siteAntivirusPage+"/scan", url.Values{"_token": {token}})
	if siteScanRows(e, siteID) != 1 {
		t.Fatal("seconde demande acceptée")
	}
	if _, body := e.get(t, siteAntivirusPage); !strings.Contains(body, "data-antivirus-pending") || !regexp.MustCompile(`data-antivirus-scan-now disabled`).MatchString(body) {
		t.Error("demande en attente non affichée")
	}
	// Exclusions : enregistrées ; saisie refusée réaffichée, rien d'enregistré.
	e.post(t, siteAntivirusPage+"/exclusions", url.Values{"_token": {token}, "exclusions": {"htdocs/www.example.test/node_modules\n"}})
	if got, _ := antivirus.Exclusions(t.Context(), e.p.DB, siteID); !slices.Equal(got, []string{"htdocs/www.example.test/node_modules"}) || eventCount(e, antivirus.EventExclusions) != 1 {
		t.Fatalf("exclusions : %v", got)
	}
	resp = e.post(t, siteAntivirusPage+"/exclusions", url.Values{"_token": {token}, "exclusions": {"../../etc"}})
	if got, _ := antivirus.Exclusions(t.Context(), e.p.DB, siteID); len(got) != 1 || resp.StatusCode != 200 {
		t.Fatalf("exclusion refusée enregistrée : %v (%d)", got, resp.StatusCode)
	}
}

// Droits : l'Utilisateur du site voit la rubrique et demande une analyse, mais ne modifie pas
// les exclusions ; l'Utilisateur d'un autre site ne fait rien, même avec un jeton valide pour sa
// session. Antivirus désactivé (défaut) : rubrique sans bouton, demande refusée.
func TestSiteAntivirusRights(t *testing.T) {
	e, siteID, ids := matrixSetup(t)
	fake := e.p.System.(*system.Fake)
	clamAVInfo(fake, "installed=yes\nmode=permanent\nsignatures=yes\n")
	matrixLogin(t, e, "bob")
	_, body := e.get(t, siteAntivirusPage)
	if !strings.Contains(body, "data-antivirus-scan-now") || strings.Contains(body, `name="exclusions"`) {
		t.Fatal("Utilisateur : bouton absent ou exclusions modifiables")
	}
	bobTok := forgedToken(t, e, ids["bob"], siteAntivirusToken)
	e.post(t, siteAntivirusPage+"/exclusions", url.Values{"_token": {bobTok}, "exclusions": {"htdocs"}})
	e.post(t, siteAntivirusPage+"/exclusions", url.Values{"_token": {bobTok}, "exclusions": {"htdocs/www.example.test"}})
	if got, _ := antivirus.Exclusions(t.Context(), e.p.DB, siteID); len(got) != 0 {
		t.Fatalf("exclusions modifiées par l'Utilisateur : %v", got)
	}
	e.post(t, siteAntivirusPage+"/scan", url.Values{"_token": {bobTok}})
	if siteScanRows(e, siteID) != 1 {
		t.Fatal("Utilisateur du site : analyse non demandée")
	}
	e.p.DB.Exec(`DELETE FROM antivirus_scan`)
	matrixLogin(t, e, "eve")
	eveTok := forgedToken(t, e, ids["eve"], siteAntivirusToken)
	e.post(t, siteAntivirusPage+"/scan", url.Values{"_token": {eveTok}})
	e.post(t, siteAntivirusPage+"/exclusions", url.Values{"_token": {eveTok}, "exclusions": {"htdocs/x"}})
	if got, _ := antivirus.Exclusions(t.Context(), e.p.DB, siteID); siteScanRows(e, siteID) != 0 || len(got) != 0 {
		t.Fatal("Utilisateur d'un autre site : action acceptée")
	}
	// Désactivé : rubrique sans bouton, demande refusée.
	clamAVInfo(fake, "installed=no\nmode=off\n")
	matrixLogin(t, e, "admin")
	_, body = e.get(t, siteAntivirusPage)
	if !strings.Contains(body, "data-antivirus-disabled") || strings.Contains(body, "data-antivirus-scan-now") || !strings.Contains(body, `href="/admin/security/clamav"`) {
		t.Fatal("antivirus désactivé : rubrique")
	}
	var adminID int64
	e.p.DB.QueryRow(`SELECT id FROM user WHERE user_name = 'admin'`).Scan(&adminID)
	e.post(t, siteAntivirusPage+"/scan", url.Values{"_token": {forgedToken(t, e, adminID, siteAntivirusToken)}})
	if siteScanRows(e, siteID) != 0 {
		t.Fatal("analyse demandée antivirus désactivé")
	}
}

// siteFinding : détection ajoutée au site, son identifiant.
func siteFinding(t *testing.T, e *env, siteID int64, path, status string) int64 {
	t.Helper()
	res, err := e.p.DB.Exec(`INSERT INTO antivirus_finding (site_id, path, signature, status, quarantine_id, first_seen_at, last_seen_at, updated_at)
		VALUES (?, ?, 'Php.Webshell-1', ?, CASE WHEN ? = 'quarantined' THEN '0123456789abcdef0123456789abcdef' END, '2026-11-23 01:30:00', '2026-11-23 01:30:00', '2026-11-23 01:30:00')`, siteID, path, status, status)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

func findingStatus(e *env, id int64) (s string) {
	e.p.DB.QueryRow(`SELECT status FROM antivirus_finding WHERE id = ?`, id).Scan(&s)
	return s
}

// Quarantaine depuis la rubrique (G-222) : boutons selon l'état et le rôle ; administrateur :
// tout ; gestionnaire de sites : tout sauf restaurer ; Utilisateur du site : rien, même avec un
// jeton valide ; actions permises antivirus désactivé ; journal d'audit.
func TestSiteAntivirusQuarantine(t *testing.T) {
	e, siteID, ids := matrixSetup(t)
	fake := e.p.System.(*system.Fake)
	clamAVInfo(fake, "installed=no\nmode=off\n") // désactivé : la quarantaine reste utilisable
	fake.Responses["antivirus quarantine"] = system.FakeResponse{Result: system.Result{Stdout: []byte(`{"id":"0123456789abcdef0123456789abcdef","sha256":"aa11","size":3}`)}}
	det := siteFinding(t, e, siteID, "htdocs/www.example.test/up/x.php", "detected")
	other := siteFinding(t, e, siteID, "htdocs/www.example.test/up/y.php", "detected")
	findings := siteAntivirusPage + "/findings/"

	// Utilisateur du site : voit les détections, aucun bouton, aucune action.
	matrixLogin(t, e, "bob")
	if _, body := e.get(t, siteAntivirusPage); !strings.Contains(body, "up/x.php") || strings.Contains(body, "data-antivirus-quarantine") {
		t.Fatal("Utilisateur : boutons de la quarantaine affichés")
	}
	bobTok := forgedToken(t, e, ids["bob"], siteAntivirusToken)
	for _, a := range []string{"quarantine", "ignore"} {
		e.post(t, findings+strconv.FormatInt(det, 10)+"/"+a, url.Values{"_token": {bobTok}})
	}
	if findingStatus(e, det) != "detected" || len(fake.Calls) > 0 && fake.Names()[len(fake.Calls)-1] == "antivirus quarantine" {
		t.Fatal("Utilisateur : action acceptée")
	}

	// Gestionnaire de sites : met en quarantaine, ignore ; ne restaure pas.
	matrixLogin(t, e, "sam")
	_, body := e.get(t, siteAntivirusPage)
	if !strings.Contains(body, "data-antivirus-quarantine") || !strings.Contains(body, "data-antivirus-ignore") {
		t.Fatal("gestionnaire : boutons absents")
	}
	samTok := forgedToken(t, e, ids["sam"], siteAntivirusToken)
	e.post(t, findings+strconv.FormatInt(det, 10)+"/quarantine", url.Values{"_token": {samTok}})
	if findingStatus(e, det) != "quarantined" || eventCount(e, "ANTIVIRUS_QUARANTINE") != 1 {
		t.Fatalf("quarantaine : %q", findingStatus(e, det))
	}
	call := fake.Calls[len(fake.Calls)-1]
	if call.Program != system.ProgRoot || call.As != system.AsRoot || strings.Join(call.Args, " ") != "antivirus quarantine example htdocs/www.example.test/up/x.php" {
		t.Fatalf("commande : %+v", call)
	}
	_, body = e.get(t, siteAntivirusPage)
	if !strings.Contains(body, "data-antivirus-delete") || strings.Contains(body, "data-antivirus-restore") || !strings.Contains(body, "aa11") {
		t.Fatal("gestionnaire : boutons d'une détection en quarantaine")
	}
	e.post(t, findings+strconv.FormatInt(det, 10)+"/restore", url.Values{"_token": {samTok}})
	if findingStatus(e, det) != "quarantined" {
		t.Fatal("gestionnaire : restauration acceptée")
	}
	e.post(t, findings+strconv.FormatInt(other, 10)+"/ignore", url.Values{"_token": {samTok}})
	if findingStatus(e, other) != "ignored" || eventCount(e, "ANTIVIRUS_IGNORE") != 1 {
		t.Fatalf("ignorer : %q", findingStatus(e, other))
	}

	// Administrateur : restaure.
	matrixLogin(t, e, "admin")
	if _, body := e.get(t, siteAntivirusPage); !strings.Contains(body, "data-antivirus-restore") {
		t.Fatal("administrateur : bouton de restauration absent")
	}
	var adminID int64
	e.p.DB.QueryRow(`SELECT id FROM user WHERE user_name = 'admin'`).Scan(&adminID)
	adminTok := forgedToken(t, e, adminID, siteAntivirusToken)
	e.post(t, findings+strconv.FormatInt(det, 10)+"/restore", url.Values{"_token": {adminTok}})
	if findingStatus(e, det) != "restored" || eventCount(e, "ANTIVIRUS_RESTORE") != 1 {
		t.Fatalf("restauration : %q", findingStatus(e, det))
	}
	if got := strings.Join(fake.Calls[len(fake.Calls)-1].Args, " "); got != "antivirus restore example 0123456789abcdef0123456789abcdef" {
		t.Fatalf("commande : %q", got)
	}
	// Déjà traitée, action inconnue, détection inexistante : rien.
	n := len(fake.Calls)
	e.post(t, findings+strconv.FormatInt(det, 10)+"/delete", url.Values{"_token": {adminTok}})
	e.post(t, findings+strconv.FormatInt(other, 10)+"/unlink", url.Values{"_token": {adminTok}})
	e.post(t, findings+"999/quarantine", url.Values{"_token": {adminTok}})
	if len(fake.Calls) != n || findingStatus(e, det) != "restored" {
		t.Fatalf("action refusée lancée : %v", fake.Names()[n:])
	}
	// Mauvais jeton : refusé.
	q := siteFinding(t, e, siteID, "tmp/z.php", "quarantined")
	if resp := e.post(t, findings+strconv.FormatInt(q, 10)+"/delete", url.Values{"_token": {"faux"}}); resp.StatusCode != 403 || findingStatus(e, q) != "quarantined" {
		t.Fatalf("jeton invalide : %d", resp.StatusCode)
	}
	e.post(t, findings+strconv.FormatInt(q, 10)+"/delete", url.Values{"_token": {adminTok}})
	if findingStatus(e, q) != "deleted" || eventCount(e, "ANTIVIRUS_QUARANTINE_DELETE") != 1 {
		t.Fatalf("suppression : %q", findingStatus(e, q))
	}
}

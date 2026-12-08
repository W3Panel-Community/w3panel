package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/appupgrade"
	"w3panel/internal/notify"
	"w3panel/internal/system"
)

// Mise à jour d'une application par le panneau (lot M3 de docs/todo_mise-a-jour-applications.md).

// phpSimulation : mise à jour de PHP 8.3 (paquets de applicationsDpkg).
const phpSimulation = "Inst php8.3-cli [8.3.37-2+debsuryorg13.1+php+1] (8.3.38-1+debsuryorg13.1+php+1 php:13/trixie [amd64])\n" +
	"Inst php8.3-fpm [8.3.37-2+debsuryorg13.1+php+1] (8.3.38-1+debsuryorg13.1+php+1 php:13/trixie [amd64])\n"

const testOperationID = "20261121T100000Z-1a2b3c"

// opsJSON : sortie de « w3panel-root apps status » avec une opération.
func opsJSON(t *testing.T, status, message string) []byte {
	t.Helper()
	up, _, _ := appupgrade.ParseSimulation(phpSimulation)
	op := appupgrade.Operation{ID: testOperationID, Application: "PHP 8.3", Reference: "php8.3-fpm", Status: status, Step: "install",
		Started: time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC), Packages: up, Rollback: true, Message: message}
	if status != appupgrade.StatusRunning {
		op.Finished = op.Started.Add(time.Minute)
	}
	raw, err := json.Marshal(map[string]any{"operations": []appupgrade.Operation{op}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// phpUpdatable : PHP 8.3 a une mise à jour (apt-cache policy) et sa simulation est
// phpSimulation ; rend la page et le formulaire « Mettre à jour » de la ligne PHP 8.3.
func phpUpdatable(t *testing.T, e *env, run *system.Fake) (body string, form url.Values) {
	t.Helper()
	policy := strings.Replace(applicationsPolicy, "  Candidate: 8.3.37-2+debsuryorg13.1+php+1\n  Version table:\n",
		"  Candidate: 8.3.38-1+debsuryorg13.1+php+1\n  Version table:\n     8.3.38-1+debsuryorg13.1+php+1 500\n        500 https://packages.sury.org/php trixie/main amd64 Packages\n", 1)
	run.Responses["apt-cache policy"] = system.FakeResponse{Result: system.Result{Stdout: []byte(policy)}}
	run.Responses["apt-get simulation"] = system.FakeResponse{Result: system.Result{Stdout: []byte(phpSimulation)}}
	_, body = e.get(t, "/admin/settings/applications")
	m := regexp.MustCompile(`(?s)<tr data-application="PHP 8\.3">.*?<form method="post" action="/admin/settings/applications/upgrade".*?name="_token" value="([^"]+)".*?name="package" value="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		return body, nil
	}
	return body, url.Values{"_token": {m[1]}, "package": {m[2]}}
}

func rootCalls(run *system.Fake, name string) []system.Cmd {
	var out []system.Cmd
	for _, c := range run.Snapshot() {
		if c.Name == name {
			out = append(out, c)
		}
	}
	return out
}

// Parcours complet : bouton « Mettre à jour » dans la ligne de l'application (G-152 : pas de
// simulation affichée), simulation faite par le panneau, lancement par w3panel-root avec le
// paquet et l'empreinte seulement, suivi, fin relevée une seule fois (audit et alerte), journal.
func TestApplicationUpgrade(t *testing.T) {
	e, run := applicationsEnv(t)
	body, form := phpUpdatable(t, e, run)
	if form == nil {
		t.Fatalf("formulaire « Mettre à jour » absent :\n%s", body)
	}
	up, _, _ := appupgrade.ParseSimulation(phpSimulation)
	fp := appupgrade.Fingerprint("php8.3-fpm", up, nil, nil)
	if form.Get("package") != "php8.3-fpm" || !strings.Contains(body, `data-confirm="Update PHP 8.3 to 8.3.38-1+debsuryorg13.1+php+1? PHP-FPM`) {
		t.Fatalf("formulaire %v", form)
	}
	if strings.Count(body, `action="/admin/settings/applications/upgrade"`) != 1 {
		t.Error("« Mettre à jour » sur une autre ligne que PHP 8.3 (nginx : lot M4)")
	}
	// Second clic bloqué pendant que root refait la simulation (data-submit-progress, G-131).
	if !regexp.MustCompile(`<form method="post" action="/admin/settings/applications/upgrade"[^>]*data-submit-progress="Starting"`).MatchString(body) {
		t.Error("formulaire « Mettre à jour » sans blocage du second envoi")
	}
	run.Responses["apps start"] = system.FakeResponse{Result: system.Result{Stdout: []byte(testOperationID + "\n")}}
	run.Responses["apps status"] = system.FakeResponse{Result: system.Result{Stdout: opsJSON(t, appupgrade.StatusRunning, "")}}
	run.Calls = nil
	resp, _ := e.postForm(t, "/admin/settings/applications/upgrade", form)
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(resp.Header.Get("Location"), "/admin/settings/applications") {
		t.Fatalf("lancement : %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	starts := rootCalls(run, "apps start")
	if len(starts) != 1 || starts[0].Program != system.ProgRoot || starts[0].As != system.AsRoot ||
		!slices.Equal(starts[0].Args, []string{"apps", "start", "php8.3-fpm", fp}) {
		t.Fatalf("w3panel-root : %+v", starts)
	}
	var author, status, app string
	if err := e.p.DB.QueryRow(`SELECT user_name, status, application FROM w3panel_app_operation WHERE id = ?`, testOperationID).Scan(&author, &status, &app); err != nil ||
		author != "admin" || status != appupgrade.StatusRunning || app != "PHP 8.3" {
		t.Fatalf("opération enregistrée : %q %q %q %v", author, status, app, err)
	}
	var data string
	if err := e.p.DB.QueryRow(`SELECT event_data FROM event WHERE event_name = ?`, EventAppUpgradeStart).Scan(&data); err != nil || !strings.Contains(data, fp) || !strings.Contains(data, testOperationID) ||
		!strings.Contains(data, "8.3.38-1+debsuryorg13.1+php+1") {
		t.Fatalf("audit du lancement : %q %v", data, err)
	}
	// Onglet pendant l'opération : bandeau, suivi, bouton désactivé.
	_, body = e.get(t, "/admin/settings/applications")
	for _, want := range []string{"Update of PHP 8.3 started", `data-app-running="` + testOperationID + `"`, "data-job-running", "in progress: installation",
		`data-app-operation-status="running"`, "8.3.38-1+debsuryorg13.1+php+1"} {
		if !strings.Contains(body, want) {
			t.Errorf("onglet en cours : %q absent", want)
		}
	}
	if !strings.Contains(body, `disabled title="An update is already in progress."`) {
		t.Error("bouton « Mettre à jour » actif pendant une opération")
	}
	if _, body := e.get(t, "/admin/settings/applications/status"); !strings.Contains(body, `"running":true`) {
		t.Fatalf("état : %s", body)
	}
	// Fin : retour arrière. Relevée une seule fois : état, audit, alerte.
	run.Responses["apps status"] = system.FakeResponse{Result: system.Result{Stdout: opsJSON(t, appupgrade.StatusRolledBack, "php8.3-fpm ne démarre plus ; anciennes versions réinstallées")}}
	for range 3 {
		if _, body := e.get(t, "/admin/settings/applications/status"); !strings.Contains(body, `"running":false`) {
			t.Fatalf("état : %s", body)
		}
	}
	if err := e.p.DB.QueryRow(`SELECT status FROM w3panel_app_operation WHERE id = ?`, testOperationID).Scan(&status); err != nil || status != appupgrade.StatusRolledBack {
		t.Fatalf("état enregistré %q %v", status, err)
	}
	var ends, alerts int
	var endUser string
	e.p.DB.QueryRow(`SELECT COUNT(*), MAX(user_name) FROM event WHERE event_name = ?`, EventAppUpgradeEnd).Scan(&ends, &endUser)
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM notification WHERE severity = ? AND subject LIKE 'Update of PHP 8.3 failed%'`, notify.SeverityWarning).Scan(&alerts)
	if ends != 1 || endUser != "admin" || alerts != 1 {
		t.Fatalf("fin relevée : %d événements (%q), %d alertes", ends, endUser, alerts)
	}
	_, body = e.get(t, "/admin/settings/applications")
	if strings.Contains(body, "data-job-running") || !strings.Contains(body, "Failed, previous version put back") || !strings.Contains(body, "anciennes versions réinstallées") {
		t.Error("historique après la fin")
	}
	// Un seul tableau : résultat dans la ligne de l'application, paquets dans une info-bulle.
	start := strings.Index(body, `<tr data-application="PHP 8.3">`)
	if start < 0 {
		t.Fatal("ligne PHP 8.3 absente")
	}
	php := body[start : start+strings.Index(body[start:], "</tr>")]
	// Dans la ligne, une icône seulement ; résultat, message et paquets dans l'info-bulle.
	for _, want := range []string{`data-app-operation-status="rolled_back"`, `aria-label="Failed, previous version put back"`, `data-tooltip-target="app-result-` + testOperationID + `"`} {
		if !strings.Contains(php, want) {
			t.Errorf("ligne PHP 8.3 : %q absent :\n%s", want, php)
		}
	}
	if strings.Contains(php, "anciennes versions réinstallées") || strings.Contains(php, ">Failed, previous version put back<") {
		t.Errorf("ligne PHP 8.3 : résultat ou message hors de l'info-bulle :\n%s", php)
	}
	if !regexp.MustCompile(`(?s)id="app-result-` + testOperationID + `" role="tooltip"[^>]*>\s*<div class="font-medium">Failed, previous version put back</div>\s*<div[^>]*>php8\.3-fpm ne démarre plus ; anciennes versions réinstallées</div>.*?php8\.3-fpm 8\.3\.37-2\+debsuryorg13\.1\+php\+1 → 8\.3\.38-1`).MatchString(body) {
		t.Error("info-bulle : résultat, message ou paquets absents")
	}
	if strings.Count(body, "<table") != 1 || strings.Contains(body, "Updates made by the panel") {
		t.Error("un seul tableau attendu sur la page")
	}
	// Opération rattachée à sa seule application.
	nginx := body[strings.Index(body, `<tr data-application="nginx">`):]
	if strings.Contains(nginx[:strings.Index(nginx, "</tr>")], "data-app-operation=") {
		t.Error("nginx : opération d'une autre application affichée")
	}
	// Journal : opération lancée depuis le panneau seulement.
	run.Responses["apps log"] = system.FakeResponse{Result: system.Result{Stdout: []byte("== Fin : rolled_back\n<script>\n")}}
	resp, body = e.get(t, "/admin/settings/applications/log/"+testOperationID)
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") || !strings.Contains(body, "Fin : rolled_back") {
		t.Fatalf("journal : %d %q", resp.StatusCode, body)
	}
	for _, id := range []string{"20261121T100000Z-ffffff", "..%2F..%2Fetc", "x"} {
		run.Calls = nil
		if resp, _ := e.get(t, "/admin/settings/applications/log/"+id); resp.StatusCode != http.StatusNotFound || len(rootCalls(run, "apps log")) != 0 {
			t.Errorf("journal %q : %d", id, resp.StatusCode)
		}
	}
}

// Navigateur qui coupe la requête pendant que root lance l'opération (second clic, vu sur VM :
// « context canceled ») : l'opération lancée est quand même enregistrée et auditée.
func TestApplicationUpgradeClientGone(t *testing.T) {
	e, run := applicationsEnv(t)
	_, form := phpUpdatable(t, e, run)
	if form == nil {
		t.Fatal("formulaire « Mettre à jour » absent")
	}
	run.Responses["apps start"] = system.FakeResponse{Result: system.Result{Stdout: []byte(testOperationID + "\n")}}
	run.Responses["apps status"] = system.FakeResponse{Result: system.Result{Stdout: opsJSON(t, appupgrade.StatusRunning, "")}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	run.OnRun = func(c system.Cmd) {
		if c.Name == "apps start" {
			cancel()
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.srv.URL+"/admin/settings/applications/upgrade", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "127.0.0.1:40000"
	for _, c := range e.c.Jar.Cookies(req.URL) {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	e.srv.Config.Handler.ServeHTTP(rec, req)
	if len(rootCalls(run, "apps start")) != 1 {
		t.Fatal("w3panel-root apps start pas appelé")
	}
	var n, events int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM w3panel_app_operation WHERE id = ?`, testOperationID).Scan(&n)
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = ?`, EventAppUpgradeStart).Scan(&events)
	if n != 1 || events != 1 {
		t.Fatalf("requête coupée : %d opération enregistrée, %d événement d'audit (réponse %d)", n, events, rec.Code)
	}
}

// La fin d'une opération est relevée sans page ouverte (syncAppOperations, appelé par
// WatchAppOperations) ; un échec sans retour arrière donne une alerte critique.
func TestApplicationUpgradeSyncWithoutPage(t *testing.T) {
	e, run := applicationsEnv(t)
	now := "2026-11-21 10:00:00"
	if _, err := e.p.DB.Exec(`INSERT INTO w3panel_app_operation (id, created_at, updated_at, application, reference, user_name, user_role, status)
		VALUES (?, ?, ?, 'PHP 8.3', 'php8.3-fpm', 'admin', ?, 'running')`, testOperationID, now, now, account.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	run.Responses["apps status"] = system.FakeResponse{Result: system.Result{Stdout: opsJSON(t, appupgrade.StatusRollbackFailed, "le retour arrière a échoué aussi")}}
	if _, err := e.p.syncAppOperations(t.Context()); err != nil {
		t.Fatal(err)
	}
	var critical int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM notification WHERE severity = ?`, notify.SeverityCritical).Scan(&critical)
	if critical != 1 {
		t.Fatalf("%d alertes critiques", critical)
	}
	// Opération inconnue du panneau (lancée à la main) : ni audit ni alerte.
	run.Responses["apps status"] = system.FakeResponse{Result: system.Result{Stdout: []byte(strings.Replace(string(opsJSON(t, appupgrade.StatusFailed, "")), testOperationID, "20261121T110000Z-aaaaaa", 1))}}
	if _, err := e.p.syncAppOperations(t.Context()); err != nil {
		t.Fatal(err)
	}
	var ends int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = ?`, EventAppUpgradeEnd).Scan(&ends)
	if ends != 1 {
		t.Fatalf("%d événements de fin", ends)
	}
}

// nginx (lot M4), application inconnue ou forgée, paquet ajouté ou retiré, rien à mettre à jour,
// jeton faux, opération en cours, refus de root, gestionnaire de sites et Utilisateur : rien de
// lancé, message.
func TestApplicationUpgradeRefused(t *testing.T) {
	e, run := applicationsEnv(t)
	_, form := phpUpdatable(t, e, run)
	if form == nil {
		t.Fatal("formulaire absent")
	}
	refused := func(name string, v url.Values, want string) {
		t.Helper()
		run.Calls = nil
		e.postForm(t, "/admin/settings/applications/upgrade", v)
		if len(rootCalls(run, "apps start")) != 0 {
			t.Errorf("%s : w3panel-root lancé", name)
		}
		if _, body := e.get(t, "/admin/settings/applications"); !strings.Contains(body, want) {
			t.Errorf("%s : %q absent", name, want)
		}
	}
	bad := url.Values{"_token": {"faux"}, "package": form["package"]}
	run.Calls = nil
	if resp, _ := e.postForm(t, "/admin/settings/applications/upgrade", bad); resp.StatusCode != http.StatusForbidden || len(rootCalls(run, "apps start")) != 0 {
		t.Fatalf("jeton faux : %d", resp.StatusCode)
	}
	// Paquet que le panneau ne met pas à jour (nginx, lot M4), inconnu ou forgé : refusé avant root.
	for _, pkg := range []string{"nginx", "mariadb-server", "w3panel", "openssh-server", "", "-o", "php8.3-fpm nginx", "php8.3-cli"} {
		refused(fmt.Sprintf("%q", pkg), url.Values{"_token": form["_token"], "package": {pkg}}, "The update was refused")
	}
	run.Responses["apt-get simulation"] = system.FakeResponse{Result: system.Result{Stdout: []byte(phpSimulation + "Inst libnew1 (1.0 Debian:13/stable [amd64])\n")}}
	refused("paquet ajouté", form, "Update refused: it would install or remove packages")
	run.Responses["apt-get simulation"] = system.FakeResponse{Result: system.Result{Stdout: []byte("php8.3-fpm is already the newest version.\n")}}
	refused("rien à mettre à jour", form, "Nothing to update anymore")
	run.Responses["apt-get simulation"] = system.FakeResponse{Result: system.Result{Stdout: []byte(phpSimulation)}}
	for code, want := range map[int]string{3: "Another operation on the packages is already running", 2: "The update was refused"} {
		run.Responses["apps start"] = system.FakeResponse{Err: &system.Error{Name: "apps start", Code: code, Stderr: "w3panel-root : refusé"}}
		e.postForm(t, "/admin/settings/applications/upgrade", form)
		if _, body := e.get(t, "/admin/settings/applications"); !strings.Contains(body, want) {
			t.Errorf("code %d : %q absent", code, want)
		}
	}
	run.Responses["apps start"] = system.FakeResponse{Err: errors.New("sudo absent")}
	if resp, _ := e.postForm(t, "/admin/settings/applications/upgrade", form); resp.StatusCode != http.StatusFound {
		t.Errorf("panne : %d", resp.StatusCode)
	}
	var n int
	e.p.DB.QueryRow(`SELECT COUNT(*) FROM w3panel_app_operation`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d opérations enregistrées malgré les refus", n)
	}
	for i, role := range []string{account.RoleSiteManager, account.RoleUser} {
		name := fmt.Sprintf("role%d", i)
		e.addUser(t, name, "role12345!", role, false, []string{"QQQQQQQQQQQQQQQQ", "RRRRRRRRRRRRRRRR"}[i])
		e.login(t, name, "role12345!")
		run.Calls = nil
		if resp, _ := e.postForm(t, "/admin/settings/applications/upgrade", form); resp.StatusCode == http.StatusFound && len(rootCalls(run, "apps start")) != 0 {
			t.Errorf("%s : mise à jour lancée", role)
		}
		if len(rootCalls(run, "apps start")) != 0 {
			t.Errorf("%s : w3panel-root lancé", role)
		}
		if resp, _ := e.get(t, "/admin/settings/applications/log/"+testOperationID); resp.StatusCode == http.StatusOK {
			t.Errorf("%s : journal lisible", role)
		}
	}
}

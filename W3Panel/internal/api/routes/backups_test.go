package routes

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/system"
)

// API des sauvegardes (G-154, docs/doc_api.md) : portées, liste, sauvegarde d'un site,
// téléchargement en flux, restauration et suppression, avec un stockage S3 simulé.

const testBackupCatalog = `[
 {"Path":"2026-11-20/04.15/home/shop/backup.tar","Size":7,"IsDir":false},
 {"Path":"2026-11-20/04.15/home/blog/backup.tar","Size":9,"IsDir":false},
 {"Path":"2026-11-21/04.15/home/shop/backup.tar.age","Size":7,"IsDir":false},
 {"Path":"2026-11-21/04.15/home/gone/backup.tar","Size":3,"IsDir":false}
]`

const testBackupKey = "AGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"

// backupEnv : deux sites, sauvegarde distante S3 configurée et active, catalogue simulé.
func backupEnv(t *testing.T) *testEnv {
	t.Helper()
	e := newEnv(t)
	for _, s := range [][2]string{{"shop.example.test", "shop"}, {"blog.example.test", "blog"}} {
		e.panel.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
			VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', ?, 'public', ?, 0, 'server { }', 0, 0)`, s[0], s[1])
	}
	for k, v := range map[string]string{"storage_provider": "amazon-s3", "enabled": "1", "storage_directory": "backups", "bucket": "my-bucket", "retention_period": "7"} {
		e.panel.Exec(`INSERT INTO config ("key", value) VALUES (?, ?)`, "remote_backup_"+k, v)
	}
	e.fake.Responses = map[string]system.FakeResponse{"rclone catalog": {Result: system.Result{Stdout: []byte(testBackupCatalog)}}}
	return e
}

func (e *testEnv) callsNamed(name string) []system.Cmd {
	var out []system.Cmd
	for _, c := range e.fake.Snapshot() {
		if c.Name == name {
			out = append(out, c)
		}
	}
	return out
}

func (e *testEnv) panelEvents(name string) []string {
	rows, err := e.panel.Query(`SELECT COALESCE(event_data, '') FROM event WHERE event_name = ?`, name)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var d string
		rows.Scan(&d)
		out = append(out, d)
	}
	return out
}

func TestBackupsScopes(t *testing.T) {
	e := backupEnv(t)
	// Portées du site pour ses sauvegardes, du serveur pour celles de tous les sites ;
	// téléchargement et restauration ont chacun la leur, que ni sites:write ni host:write ne donnent.
	write, read := e.token(apikey.ScopeSitesWrite, apikey.ScopeHostWrite), e.token(apikey.ScopeSitesRead, apikey.ScopeHostRead)
	for _, c := range []struct{ method, path, token, body string }{
		{"GET", "/api/v1/host/backups", write, ""},
		{"POST", "/api/v1/host/backups", read, ""},
		{"GET", "/api/v1/host/backups", e.token(apikey.ScopeSitesRead), ""},
		{"GET", "/api/v1/sites/shop.example.test/backups", write, ""},
		{"GET", "/api/v1/sites/shop.example.test/backups/2026-11-20T04.15", write, ""},
		{"POST", "/api/v1/sites/shop.example.test/backups", read, ""},
		{"GET", "/api/v1/sites/shop.example.test/backups/2026-11-20T04.15/archive", write, ""},
		{"GET", "/api/v1/sites/shop.example.test/backups/2026-11-20T04.15/archive", read, ""},
		{"POST", "/api/v1/sites/shop.example.test/restores?confirm=shop.example.test", write, `{"backup":"2026-11-20T04.15"}`},
		{"DELETE", "/api/v1/sites/shop.example.test/backups/2026-11-20T04.15?confirm=2026-11-20T04.15", read, ""},
		// AX-18 : sites:write ne supprime plus d'archive.
		{"DELETE", "/api/v1/sites/shop.example.test/backups/2026-11-20T04.15?confirm=2026-11-20T04.15", write, ""},
		// La portée du serveur ne donne rien sur les sauvegardes d'un site.
		{"GET", "/api/v1/sites/shop.example.test/backups", e.token(apikey.ScopeHostRead), ""},
		{"POST", "/api/v1/sites/shop.example.test/backups", e.token(apikey.ScopeHostWrite), ""},
	} {
		if status, env := e.call(c.method, c.path, c.token, c.body); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
			t.Errorf("%s %s : %d %s", c.method, c.path, status, errCode(env))
		}
	}
	if n := len(e.callsNamed("rclone catalog")); n != 0 {
		t.Fatalf("stockage lu malgré le refus : %d", n)
	}
}

func TestBackupsList(t *testing.T) {
	e := backupEnv(t)
	tok := e.token(apikey.ScopeHostRead, apikey.ScopeSitesRead)
	var sets []BackupSet
	e.data("GET", "/api/v1/host/backups", tok, "", 200, &sets)
	if len(sets) != 2 || sets[0].Backup != "2026-11-21T04.15" || len(sets[0].Archives) != 2 || len(sets[1].Archives) != 2 {
		t.Fatalf("%+v", sets)
	}
	if a := sets[0].Archives; a[0].User != "gone" || a[0].Domain != "" || a[1].Domain != "shop.example.test" || !a[1].Encrypted || a[1].Size != 7 {
		t.Fatalf("%+v", a)
	}
	if c := e.callsNamed("rclone catalog"); len(c) != 1 || strings.Join(c[0].Args, " ") != "catalog my-bucket/backups/ -" {
		t.Fatalf("%+v", c)
	}
	// Plus de ?site= (AX-41) : paramètre inconnu ignoré, liste complète ; le site a sa route.
	var all []BackupSet
	e.data("GET", "/api/v1/host/backups?site=shop.example.test", tok, "", 200, &all)
	if len(all) != len(sets) {
		t.Fatalf("?site= encore appliqué : %d ensembles sur %d", len(all), len(sets))
	}
	var site []BackupArchive
	e.data("GET", "/api/v1/sites/shop.example.test/backups", tok, "", 200, &site)
	if len(site) != 2 || site[0].Backup != "2026-11-21T04.15" || site[1].Backup != "2026-11-20T04.15" {
		t.Fatalf("%+v", site)
	}
	if raw, _ := json.Marshal(site); strings.Contains(string(raw), "my-bucket") {
		t.Fatalf("chemin distant rendu : %s", raw)
	}
	if status, env := e.call("GET", "/api/v1/sites/nope.test/backups", tok, ""); status != 404 || errCode(env) != "SITE_NOT_FOUND" {
		t.Fatalf("%d %s", status, errCode(env))
	}
	// Fiche d'une sauvegarde du site : la même archive que dans la liste.
	var one BackupArchive
	e.data("GET", "/api/v1/sites/shop.example.test/backups/2026-11-21T04.15", tok, "", 200, &one)
	if one != site[0] || !one.Encrypted || one.Size != 7 {
		t.Fatalf("fiche %+v, liste %+v", one, site[0])
	}
	for path, want := range map[string]string{
		"/api/v1/sites/shop.example.test/backups/2026-11-21":       "INVALID_BACKUP",
		"/api/v1/sites/shop.example.test/backups/2026-11-19T04.15": "BACKUP_NOT_FOUND",
		"/api/v1/sites/blog.example.test/backups/2026-11-21T04.15": "BACKUP_NOT_FOUND",
		"/api/v1/sites/nope.test/backups/2026-11-21T04.15":         "SITE_NOT_FOUND",
	} {
		if status, env := e.call("GET", path, tok, ""); status == 200 || errCode(env) != want {
			t.Errorf("%s : %d %s", path, status, errCode(env))
		}
	}
	e.panel.Exec(`DELETE FROM config WHERE "key" LIKE 'remote_backup_%'`)
	if status, env := e.call("GET", "/api/v1/host/backups", tok, ""); status != 409 || errCode(env) != "BACKUP_NOT_CONFIGURED" {
		t.Fatalf("%d %s", status, errCode(env))
	}
}

func TestBackupsSiteBackup(t *testing.T) {
	e := backupEnv(t)
	tok := e.token(apikey.ScopeSitesWrite)
	var j jobs.Job
	e.data("POST", "/api/v1/sites/shop.example.test/backups", tok, "", 202, &j)
	done := e.waitJob(j.ID)
	var res SiteBackupDone
	if done.Status != jobs.Completed || json.Unmarshal(done.Result, &res) != nil || res.Domain != "shop.example.test" || !backupIDRe.MatchString(res.Backup) {
		t.Fatalf("%+v %s %+v", done, done.Result, done.Error)
	}
	if done.Step != "upload" || done.Progress == nil || *done.Progress != 100 {
		t.Fatalf("progression : %q %v", done.Step, done.Progress)
	}
	sent := e.callsNamed("sauvegarde distante de shop.example.test")
	if len(sent) != 1 || !strings.HasPrefix(sent[0].Args[3], "my-bucket/backups/") || !strings.HasSuffix(sent[0].Args[3], "/home/shop/") {
		t.Fatalf("%+v", sent)
	}
	if len(e.callsNamed("sauvegarde distante de blog.example.test")) != 0 || len(e.callsNamed("rclone ls")) != 0 {
		t.Fatal("autre site sauvegardé, ou rotation lancée")
	}
	if ev := e.panelEvents("API_BACKUP_CREATE"); len(ev) != 1 || !strings.Contains(ev[0], res.Backup) {
		t.Fatalf("audit : %v", ev)
	}
	if status, env := e.call("POST", "/api/v1/sites/nope.test/backups", tok, ""); status != 404 || errCode(env) != "SITE_NOT_FOUND" {
		t.Fatalf("%d %s", status, errCode(env))
	}
	e.panel.Exec(`UPDATE config SET value = '0' WHERE "key" = 'remote_backup_enabled'`)
	e.data("POST", "/api/v1/sites/shop.example.test/backups", tok, "", 202, &j)
	if done := e.waitJob(j.ID); done.Status != jobs.Failed || done.Error == nil || done.Error.Code != "BACKUP_DISABLED" {
		t.Fatalf("%+v %+v", done, done.Error)
	}
}

func TestBackupsDownload(t *testing.T) {
	e := backupEnv(t)
	tok := e.token(apikey.ScopeBackupsDownload)
	e.fake.Responses["rclone download"] = system.FakeResponse{Result: system.Result{Stdout: []byte("ARCHIVE")}}
	get := func(path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "https://api.test"+path, nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, r)
		return w
	}
	w := get("/api/v1/sites/shop.example.test/backups/2026-11-21T04.15/archive")
	if w.Code != 200 || w.Body.String() != "ARCHIVE" || w.Header().Get("Content-Type") != "application/octet-stream" ||
		w.Header().Get("Content-Disposition") != `attachment; filename="shop.example.test-2026-11-21T04.15.tar.age"` || w.Header().Get("Content-Length") != "7" {
		t.Fatalf("%d %q %v", w.Code, w.Body.String(), w.Header())
	}
	c := e.callsNamed("rclone download")
	if len(c) != 1 || strings.Join(c[0].Args, " ") != "download shop my-bucket/backups/2026-11-21/04.15/home/shop/backup.tar.age -" || c[0].As != system.AsRoot {
		t.Fatalf("%+v", c)
	}
	if ev := e.panelEvents("API_BACKUP_DOWNLOAD"); len(ev) != 1 || !strings.Contains(ev[0], "2026-11-21T04.15") {
		t.Fatalf("audit : %v", ev)
	}
	for path, want := range map[string]string{
		"/api/v1/sites/shop.example.test/backups/2026-11-21/archive":       "INVALID_BACKUP",
		"/api/v1/sites/shop.example.test/backups/2026-11-19T04.15/archive": "BACKUP_NOT_FOUND",
		"/api/v1/sites/blog.example.test/backups/2026-11-21T04.15/archive": "BACKUP_NOT_FOUND",
		"/api/v1/sites/nope.test/backups/2026-11-21T04.15/archive":         "SITE_NOT_FOUND",
		// L'ancienne adresse n'existe plus.
		"/api/v1/sites/shop.example.test/backups/2026-11-21T04.15/download": "NOT_FOUND",
	} {
		w := get(path)
		var env map[string]json.RawMessage
		if json.Unmarshal(w.Body.Bytes(), &env) != nil || errCode(env) != want {
			t.Errorf("%s : %d %s", path, w.Code, w.Body.String())
		}
	}
	// Deux téléchargements déjà en cours : 429, rien de lancé.
	backupDownloads <- struct{}{}
	backupDownloads <- struct{}{}
	w = get("/api/v1/sites/shop.example.test/backups/2026-11-21T04.15/archive")
	<-backupDownloads
	<-backupDownloads
	if w.Code != 429 || !strings.Contains(w.Body.String(), "TOO_MANY_DOWNLOADS") || len(e.callsNamed("rclone download")) != 1 {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
}

func TestBackupsRestore(t *testing.T) {
	e := backupEnv(t)
	tok := e.token(apikey.ScopeBackupsRestore)
	e.fake.Responses["rclone fetch"] = system.FakeResponse{Result: system.Result{Stdout: []byte(`{"entries":3,"vhost":"server { }"}`)}}
	e.fake.Responses["restore-files swap"] = system.FakeResponse{Result: system.Result{Stdout: []byte(`{"replaced":["htdocs"],"kept":["backups"]}`)}}
	restores := "/api/v1/sites/shop.example.test/restores"
	plain, encrypted := `{"backup":"2026-11-20T04.15"}`, `{"backup":"2026-11-21T04.15"}`
	if status, env := e.call("POST", restores, tok, plain); status != 428 || errCode(env) != "CONFIRMATION_REQUIRED" {
		t.Fatalf("%d %s", status, errCode(env))
	}
	restores += "?confirm=shop.example.test"
	// Sauvegarde absente du corps, mal formée ou inconnue ; archive chiffrée sans clé ou avec une
	// clé invalide : refus immédiat, aucune tâche.
	for body, want := range map[string]string{`{}`: "INVALID_BACKUP", `{"backup":"2026-11-20"}`: "INVALID_BACKUP", encrypted: "IDENTITY_REQUIRED",
		`{"backup":"2026-11-21T04.15","identity":"AGE-SECRET-KEY-1abc"}`: "IDENTITY_INVALID"} {
		if status, env := e.call("POST", restores, tok, body); status != 422 || errCode(env) != want {
			t.Fatalf("%q : %d %s", body, status, errCode(env))
		}
	}
	if status, env := e.call("POST", restores, tok, `{"backup":"2026-11-19T04.15"}`); status != 404 || errCode(env) != "BACKUP_NOT_FOUND" {
		t.Fatalf("sauvegarde inconnue : %d %s", status, errCode(env))
	}
	// L'ancienne adresse n'existe plus.
	if status, _ := e.call("POST", "/api/v1/sites/shop.example.test/backups/2026-11-20T04.15/restore?confirm=shop.example.test", tok, ""); status != 404 {
		t.Fatalf("ancienne adresse de la restauration : %d", status)
	}
	if len(e.callsNamed("rclone fetch")) != 0 {
		t.Fatal("restauration lancée sans clé")
	}

	var j jobs.Job
	e.data("POST", restores, tok, plain, 202, &j)
	done := e.waitJob(j.ID)
	var res RestoreDone
	if done.Status != jobs.Completed || json.Unmarshal(done.Result, &res) != nil || res.Backup != "2026-11-20T04.15" || strings.Join(res.Replaced, ",") != "htdocs" || res.Vhost != "server { }" {
		t.Fatalf("%+v %s %+v", done, done.Result, done.Error)
	}
	// Étape et progression de la tâche (API-13) : dernière étape, 100 à la réussite.
	if done.Step != "cleanup" || done.Progress == nil || *done.Progress != 100 {
		t.Fatalf("progression : %q %v", done.Step, done.Progress)
	}

	var fetchStdin []byte
	e.fake.OnRun = func(c system.Cmd) {
		if c.Name == "rclone fetch" {
			fetchStdin = append([]byte(nil), c.Stdin...)
		}
	}
	e.data("POST", restores, tok, `{"backup":"2026-11-21T04.15","identity":"`+testBackupKey+`"}`, 202, &j)
	if done := e.waitJob(j.ID); done.Status != jobs.Completed {
		t.Fatalf("%+v %+v", done, done.Error)
	}
	fetch := e.callsNamed("rclone fetch")
	// Clé passée par l'entrée standard du script, puis effacée de la mémoire après usage.
	if len(fetch) != 2 || string(fetchStdin) != testBackupKey+"\n" || strings.Contains(strings.Join(fetch[1].Args, " "), "AGE-SECRET") || strings.Contains(string(fetch[1].Stdin), "AGE") {
		t.Fatalf("%+v", fetch)
	}
	// La clé n'est gardée nulle part : ni tâche, ni journal de la tâche, ni audit.
	var logs []map[string]any
	e.data("GET", "/api/v1/jobs/"+j.ID+"/logs", e.admin, "", 200, &logs)
	stored, _ := json.Marshal([]any{e.waitJob(j.ID), logs, e.panelEvents("API_BACKUP_RESTORE")})
	if strings.Contains(string(stored), "AGE-SECRET") || len(e.panelEvents("API_BACKUP_RESTORE")) != 2 {
		t.Fatalf("clé gardée ou audit absent : %s", stored)
	}

	// Échec de la restauration : tâche en échec RESTORE_FAILED.
	e.fake.Responses["rclone fetch"] = system.FakeResponse{Err: &system.Error{Name: "rclone fetch", Code: 1, Stderr: "rclone: code 1"}}
	e.data("POST", restores, tok, plain, 202, &j)
	if done := e.waitJob(j.ID); done.Status != jobs.Failed || done.Error == nil || done.Error.Code != "RESTORE_FAILED" || done.Step != "download" ||
		done.Progress == nil || *done.Progress != 10 {
		t.Fatalf("%+v %+v", done, done.Error)
	}
}

func TestBackupsDelete(t *testing.T) {
	e := backupEnv(t)
	tok := e.token(apikey.ScopeBackupsRestore)
	path := "/api/v1/sites/shop.example.test/backups/2026-11-20T04.15"
	// Confirmation par la sauvegarde visée (AX-18) : le domaine ne suffit plus.
	for _, q := range []string{"", "?confirm=shop.example.test"} {
		if status, env := e.call("DELETE", path+q, tok, ""); status != 428 || errCode(env) != "CONFIRMATION_REQUIRED" {
			t.Fatalf("%q : %d %s", q, status, errCode(env))
		}
	}
	var del BackupDeleted
	e.data("DELETE", path+"?confirm=2026-11-20T04.15", tok, "", 200, &del)
	if strings.Join(del.Archives, ",") != "backup.tar" || del.Backup != "2026-11-20T04.15" {
		t.Fatalf("%+v", del)
	}
	c := e.callsNamed("rclone delete")
	if len(c) != 1 || strings.Join(c[0].Args, " ") != "delete shop my-bucket/backups/2026-11-20/04.15/home/shop/backup.tar -" {
		t.Fatalf("%+v", c)
	}
	if ev := e.panelEvents("API_BACKUP_DELETE"); len(ev) != 1 {
		t.Fatalf("audit : %v", ev)
	}
	if status, env := e.call("DELETE", "/api/v1/sites/shop.example.test/backups/2026-11-19T04.15?confirm=2026-11-19T04.15", tok, ""); status != 404 || errCode(env) != "BACKUP_NOT_FOUND" {
		t.Fatalf("%d %s", status, errCode(env))
	}
}

// Clé d'idempotence sur une tâche (audit de l'API, API-16) : la sauvegarde d'un site envoyée
// deux fois avec la même clé ne lance qu'une tâche ; le second envoi reçoit la même tâche.
func TestBackupsIdempotentJob(t *testing.T) {
	e := backupEnv(t)
	tok := e.token(apikey.ScopeSitesWrite, apikey.ScopeJobsRead)
	post := func() (int, string, string) {
		r := httptest.NewRequest("POST", "https://api.test/api/v1/sites/shop.example.test/backups", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		r.Header.Set("Idempotency-Key", "sauvegarde-2026-11-21")
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, r)
		var env struct{ Data jobs.Job }
		json.Unmarshal(w.Body.Bytes(), &env)
		return w.Code, env.Data.ID, w.Header().Get("Idempotent-Replayed")
	}
	status, id, replayed := post()
	if status != 202 || id == "" || replayed != "" {
		t.Fatalf("premier envoi : %d %q %q", status, id, replayed)
	}
	e.waitJob(id)
	status2, id2, replayed2 := post()
	if status2 != 202 || id2 != id || replayed2 != "true" {
		t.Fatalf("second envoi : %d %q %q", status2, id2, replayed2)
	}
	if n := len(e.callsNamed("sauvegarde distante de shop.example.test")); n != 1 {
		t.Fatalf("%d sauvegardes lancées", n)
	}
	if n := len(e.panelEvents("API_JOB_SUBMIT")); n != 1 {
		t.Fatalf("%d tâches inscrites à l'audit", n)
	}
}

// AX-7 (audit du 22 nov. 2026) : une lecture du catalogue plus longue que le délai d'écriture
// du serveur ne coupe plus la réponse (le délai est prolongé avant la lecture).
func TestSlowCatalogueKeepsResponse(t *testing.T) {
	e := backupEnv(t)
	e.fake.OnRun = func(c system.Cmd) {
		if c.Name == "rclone catalog" {
			time.Sleep(400 * time.Millisecond)
		}
	}
	srv := httptest.NewUnstartedServer(e.h)
	srv.Config.WriteTimeout = 150 * time.Millisecond
	srv.Start()
	defer srv.Close()
	req, _ := http.NewRequest("GET", srv.URL+"/api/v1/host/backups", nil)
	req.Header.Set("Authorization", "Bearer "+e.token(apikey.ScopeHostRead))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("réponse coupée : %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || !strings.Contains(string(body), `"backup":"2026-11-21T04.15"`) {
		t.Fatalf("%d %v %.200s", resp.StatusCode, err, body)
	}
}

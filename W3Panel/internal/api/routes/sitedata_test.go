package routes

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"w3panel/internal/api/apikey"
	"w3panel/internal/dashboard"
	"w3panel/internal/system"
)

// Tâches cron d'un site (docs/doc_api.md ; G-165) : planification en un champ, mêmes
// contrôles que le panneau, fichier cron du site réécrit, audit du panneau.
func TestCronJobsLifecycle(t *testing.T) {
	e := accessEnv(t)
	base := "/api/v1/sites/shop.example.test/cron-jobs"
	// Refus avant toute écriture : planification incomplète ou invalide, commande refusée.
	before := len(e.fake.Snapshot())
	for field, in := range map[string]string{
		"schedule": `{"schedule":"0 3 * *","command":"/usr/bin/true"}`,
		"command":  `{"schedule":"0 3 * * *","command":""}`,
	} {
		if status, env := e.call("POST", base, e.admin, in); status != 422 || len(errFields(env)[field]) == 0 {
			t.Errorf("%s : %d %s", in, status, env["error"])
		}
	}
	// Six champs : le sixième (le compte, dans un fichier cron) n'est pas au client.
	if status, env := e.call("POST", base, e.admin, `{"schedule":"0 3 * * * root","command":"/usr/bin/true"}`); status != 422 || len(errFields(env)["schedule"]) != 1 {
		t.Fatalf("six champs : %d %s", status, env["error"])
	}
	status, env := e.call("POST", base, e.admin, `{"schedule":"61 25 * * *","command":"sudo -u root /usr/bin/true"}`)
	if f := errFields(env); status != 422 || len(f["schedule"]) != 2 || !strings.HasPrefix(f["schedule"][0], "minute : ") || !strings.HasPrefix(f["schedule"][1], "hour : ") || len(f["command"]) == 0 {
		t.Fatalf("%d %s", status, env["error"])
	}
	if n := len(e.fake.Snapshot()) - before; n != 0 {
		t.Fatalf("%d commandes pour des saisies refusées", n)
	}
	if status, env := e.call("POST", base, e.token(apikey.ScopeSitesRead), `{"schedule":"0 3 * * *","command":"/usr/bin/true"}`); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
		t.Fatalf("%d %s", status, env["error"])
	}
	// 201 : la tâche et son adresse ; planification remise sur une forme simple.
	r := httptest.NewRequest("POST", "https://api.test"+base, strings.NewReader(`{"schedule":" 0   3 * * * ","command":" php /home/shop/htdocs/bin/console app:cleanup "}`))
	r.Header.Set("Authorization", "Bearer "+e.token(apikey.ScopeSitesWrite))
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	var created struct{ Data CronJob }
	json.Unmarshal(w.Body.Bytes(), &created)
	first := created.Data
	if w.Code != 201 || first.ID == 0 || first.Schedule != "0 3 * * *" || first.Command != "php /home/shop/htdocs/bin/console app:cleanup" ||
		w.Header().Get("Location") != base+"/"+strconv.FormatInt(first.ID, 10) {
		t.Fatalf("%d %s (Location %q)", w.Code, w.Body.String(), w.Header().Get("Location"))
	}
	// Fichier cron du site réécrit par root, la commande sous le compte du site.
	wrote := false
	for _, c := range e.fake.Snapshot()[before:] {
		wrote = wrote || (c.As == system.AsRoot && strings.Contains(string(c.Stdin), "0 3 * * * shop php /home/shop/htdocs/bin/console app:cleanup\n"))
	}
	if !wrote {
		t.Fatalf("fichier cron non réécrit :\n%s", cmdLines(e.fake, before))
	}
	var second, one CronJob
	e.data("POST", base, e.admin, `{"schedule":"*/5 * * * *","command":"/usr/bin/true"}`, 201, &second)
	// Liste : les plus récentes d'abord.
	var list []CronJob
	status, env = e.call("GET", base, e.token(apikey.ScopeSitesRead), "")
	json.Unmarshal(env["data"], &list)
	if status != 200 || len(list) != 2 || list[0].ID != second.ID || list[1].ID != first.ID || !strings.Contains(string(env["meta"]), `"total":2`) {
		t.Fatalf("%d %s %s", status, env["data"], env["meta"])
	}
	firstURL := base + "/" + strconv.FormatInt(first.ID, 10)
	e.data("GET", firstURL, e.admin, "", 200, &one)
	if one != first {
		t.Fatalf("%+v", one)
	}
	// Modification partielle : la commande reste ; rien à modifier ou valeur refusée : 422.
	e.data("PATCH", firstURL, e.admin, `{"schedule":"30 3 * * *"}`, 200, &one)
	if one.Schedule != "30 3 * * *" || one.Command != first.Command || one.ID != first.ID {
		t.Fatalf("%+v", one)
	}
	e.data("PATCH", firstURL, e.admin, `{"command":"/usr/bin/false"}`, 200, &one)
	if one.Schedule != "30 3 * * *" || one.Command != "/usr/bin/false" {
		t.Fatalf("%+v", one)
	}
	for _, in := range []string{`{}`, `{"schedule":"* * *"}`, `{"schedule":"99 * * * *"}`, `{"command":""}`} {
		if status, env := e.call("PATCH", firstURL, e.admin, in); status != 422 || errCode(env) != "VALIDATION_FAILED" {
			t.Errorf("PATCH %s : %d %s", in, status, env["error"])
		}
	}
	e.data("GET", firstURL, e.admin, "", 200, &one)
	if one.Schedule != "30 3 * * *" || one.Command != "/usr/bin/false" {
		t.Fatalf("tâche changée malgré le refus : %+v", one)
	}
	// Tâche d'un autre site, identifiant inconnu ou qui n'est pas un entier : 404, rien n'est écrit.
	before = len(e.fake.Snapshot())
	for _, path := range []string{"/api/v1/sites/blog.example.test/cron-jobs/" + strconv.FormatInt(first.ID, 10), base + "/9999", base + "/abc", base + "/0", base + "/01"} {
		for _, c := range [][2]string{{"GET", ""}, {"PATCH", `{"command":"/usr/bin/true"}`}, {"DELETE", ""}} {
			if status, env := e.call(c[0], path, e.admin, c[1]); status != 404 || errCode(env) != "CRON_JOB_NOT_FOUND" {
				t.Errorf("%s %s : %d %s", c[0], path, status, env["error"])
			}
		}
	}
	if n := len(e.fake.Snapshot()) - before; n != 0 {
		t.Fatalf("%d commandes pour des tâches inconnues", n)
	}
	// Suppression : 204 ; la liste ne garde que l'autre.
	e.data("DELETE", firstURL, e.admin, "", 204, nil)
	e.data("GET", base, e.admin, "", 200, &list)
	if len(list) != 1 || list[0].ID != second.ID {
		t.Fatalf("%+v", list)
	}
	if ev := e.panelEvents("SITE_CRON_JOB_ADD"); len(ev) != 2 || !strings.Contains(ev[0]+ev[1], "0 3 * * * shop php") || countEvents(e, "SITE_CRON_JOB_EDIT") != 2 ||
		countEvents(e, "SITE_CRON_JOB_DELETE") != 1 {
		t.Fatalf("audit : %v", ev)
	}
}

// Mesures d'un site : dernière mesure du disque et séries de la page du panneau.
func TestSiteMetrics(t *testing.T) {
	e := accessEnv(t)
	// Horloge figée : la mesure est posée à la fin de la dernière tranche de la plage demandée,
	// quelle que soit l'heure de l'essai.
	fixed := time.Date(2026, 11, 21, 10, 7, 30, 0, time.UTC)
	e.deps.Now = func() time.Time { return fixed }
	points := dashboard.NewWindow(dashboard.ParseRange("2"), fixed).Points()
	path := "/api/v1/sites/shop.example.test/metrics"
	var m SiteMetrics
	e.data("GET", path, e.token(apikey.ScopeSitesRead), "", 200, &m)
	if m.DiskBytes != nil || m.DiskMeasuredAt != nil || len(m.Series.Categories) == 0 || len(m.Series.CPU) != len(m.Series.Categories) {
		t.Fatalf("sans mesure : %+v", m)
	}
	var siteID int64
	e.panel.QueryRow(`SELECT id FROM site WHERE domain_name = 'shop.example.test'`).Scan(&siteID)
	now := points[len(points)-1].Format("2006-01-02 15:04:05")
	for _, q := range []string{`INSERT INTO w3panel_site_cpu (site_id, created_at, value) VALUES (?, ?, 12.5)`,
		`INSERT INTO w3panel_site_memory (site_id, created_at, value) VALUES (?, ?, 104857600)`,
		`INSERT INTO w3panel_site_disk_usage (site_id, created_at, value) VALUES (?, ?, 2147483648)`} {
		if _, err := e.panel.Exec(q, siteID, now); err != nil {
			t.Fatal(err)
		}
	}
	var got SiteMetrics
	e.data("GET", path+"?timeRange=2", e.admin, "", 200, &got)
	// AX-39 : une plage inconnue est refusée au lieu d'être ignorée.
	for _, q := range []string{"?timeRange=99", "?timeRange=0", "?timeRange=x"} {
		if status, env := e.call("GET", path+q, e.admin, ""); status != 422 || errCode(env) != "INVALID_PARAMETER" {
			t.Errorf("%s : %d %s", q, status, env["error"])
		}
	}
	n := len(got.Series.Categories)
	if got.DiskBytes == nil || *got.DiskBytes != 2147483648 || got.DiskMeasuredAt == nil || n != 7 || len(got.Series.MemoryMiB) != n || len(got.Series.DiskGiB) != n ||
		got.Series.CPU[n-1] != 12.5 || got.Series.MemoryMiB[n-1] != 100 || got.Series.DiskGiB[n-1] != 2 {
		t.Fatalf("%+v", got)
	}
	// Les mesures d'un site ne sont pas celles d'un autre.
	var other SiteMetrics
	e.data("GET", "/api/v1/sites/blog.example.test/metrics", e.admin, "", 200, &other)
	if other.DiskBytes != nil || other.Series.CPU[len(other.Series.CPU)-1] != 0 {
		t.Fatalf("mesures d'un autre site rendues : %+v", other)
	}
	if status, env := e.call("GET", "/api/v1/sites/absent.test/metrics", e.admin, ""); status != 404 || errCode(env) != "SITE_NOT_FOUND" {
		t.Fatalf("%d %s", status, env["error"])
	}
}

// Journaux d'un site : dernières lignes, lues sous l'identité du site ; fichier choisi dans la
// liste du service seulement.
func TestSiteLogs(t *testing.T) {
	e := accessEnv(t)
	path := "/api/v1/sites/shop.example.test/logs"
	e.fake.Responses = map[string]system.FakeResponse{
		"liste des journaux": {Result: system.Result{Stdout: []byte("access.log\naccess.log.1\naccess.log.2.gz\nerror.log\nnotes.txt\n../piège.log\n")}},
		"lecture du journal": {Result: system.Result{Stdout: []byte("l1\nl2\nl3\n")}},
	}
	before := len(e.fake.Snapshot())
	var log SiteLog
	e.data("GET", path, e.token(apikey.ScopeSitesRead), "", 200, &log)
	if log.Type != "access" || log.File != "access.log" || strings.Join(log.Files, ",") != "access.log,access.log.1,access.log.2.gz" || strings.Join(log.Lines, ",") != "l1,l2,l3" {
		t.Fatalf("%+v", log)
	}
	calls := e.fake.Snapshot()[before:]
	if len(calls) != 3 || calls[2].Program != system.ProgTail || !strings.HasPrefix(strings.Join(calls[2].Args, " "), "-n 100 -- ") || !strings.HasSuffix(calls[2].Args[3], "/shop/access.log") {
		t.Fatalf("%+v", calls)
	}
	for _, c := range calls {
		if c.As != "shop" {
			t.Fatalf("journal lu hors de l'identité du site : %+v", c)
		}
	}
	// lines : nombre libre ; le service lit le premier nombre de sa liste qui suffit, l'API garde les dernières.
	before = len(e.fake.Snapshot())
	var two SiteLog
	e.data("GET", path+"?type=error&lines=2", e.admin, "", 200, &two)
	if len(e.fake.Snapshot()) <= before {
		t.Fatal("aucune commande pour lire le journal")
	}
	last := e.fake.Snapshot()[len(e.fake.Snapshot())-1]
	if two.Type != "error" || two.File != "error.log" || strings.Join(two.Files, ",") != "error.log" || strings.Join(two.Lines, ",") != "l2,l3" || last.Args[1] != "10" {
		t.Fatalf("%+v %+v", two, last.Args)
	}
	// Journal tourné, choisi dans la liste ; PHP-FPM : dossier du site.
	var rotated, php SiteLog
	e.data("GET", path+"?file=access.log.1&lines=10000", e.admin, "", 200, &rotated)
	if rotated.File != "access.log.1" || !strings.HasSuffix(e.fake.Snapshot()[len(e.fake.Snapshot())-1].Args[3], "/shop/access.log.1") {
		t.Fatalf("%+v", rotated)
	}
	e.data("GET", path+"?type=php", e.admin, "", 200, &php)
	lastArgs := strings.Join(e.fake.Snapshot()[len(e.fake.Snapshot())-1].Args, " ")
	if php.Type != "php" || php.File != "error.log" || len(php.Files) != 4 || !strings.Contains(lastArgs, "/home/shop/logs/php/error.log") {
		t.Fatalf("%+v %s", php, lastArgs)
	}
	// Fichier hors de la liste (autre type, autre dossier, nom refusé) : 404, rien n'est lu.
	before = len(e.fake.Snapshot())
	for _, file := range []string{"error.log", "notes.txt", "../piège.log", "../../etc/passwd", "access.log.9"} {
		if status, env := e.call("GET", path+"?file="+file, e.admin, ""); status != 404 || errCode(env) != "LOG_FILE_NOT_FOUND" {
			t.Errorf("file=%s : %d %s", file, status, env["error"])
		}
	}
	for _, c := range e.fake.Snapshot()[before:] {
		if c.Name == "lecture du journal" {
			t.Fatalf("fichier hors liste lu : %+v", c)
		}
	}
	for _, q := range []string{"?lines=0", "?lines=10001", "?lines=x", "?type=mail"} {
		if status, env := e.call("GET", path+q, e.admin, ""); status != 422 || errCode(env) != "INVALID_PARAMETER" {
			t.Errorf("%s : %d %s", q, status, env["error"])
		}
	}
	// Dossier des journaux absent : aucun fichier, aucune ligne, pas une erreur.
	e.fake.Responses["liste des journaux"] = system.FakeResponse{Err: &system.Error{Name: "liste des journaux", Code: 2, Stderr: "ls: cannot access"}}
	var empty SiteLog
	status, env := e.call("GET", path, e.admin, "")
	json.Unmarshal(env["data"], &empty)
	if status != 200 || empty.File != "" || string(env["data"]) != `{"type":"access","file":"","files":[],"lines":[]}` {
		t.Fatalf("%d %s", status, env["data"])
	}
	// Autre panne de l'exécuteur : erreur interne, pas un journal vide.
	e.fake.Responses["liste des journaux"] = system.FakeResponse{Err: errors.New("exécuteur arrêté")}
	if status, _ := e.call("GET", path, e.admin, ""); status != 500 {
		t.Fatalf("panne de l'exécuteur : %d", status)
	}
}

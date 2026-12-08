package routes

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/cli"
	"w3panel/internal/sitecreate"
	"w3panel/internal/system"
)

var tmpName = regexp.MustCompile(`\.w3panel-[0-9a-f]{16}`)

const staticBody = `{"type":"static","domainName":"www.example.test","siteUser":"extwsite","siteUserPassword":"S3cret-pass!x"}`

func TestSitesCreateDetailDelete(t *testing.T) {
	e := newEnv(t)
	var list []SiteSummary
	e.data("GET", "/api/v1/sites", e.admin, "", 200, &list)
	if len(list) != 0 {
		t.Fatal(list)
	}
	// Création : 202 + tâche, puis site visible (même base que le panneau).
	var j jobs.Job
	e.data("POST", "/api/v1/sites", e.admin, staticBody, 202, &j)
	if j.Kind != "site.create" || j.Target != "www.example.test" || j.KeyName != "admin" {
		t.Fatalf("%+v", j)
	}
	done := e.waitJob(j.ID)
	if done.Status != jobs.Completed || string(done.Result) != `{"domainName":"www.example.test","type":"static"}` {
		t.Fatalf("%+v %s", done, done.Result)
	}
	e.data("GET", "/api/v1/sites", e.admin, "", 200, &list)
	if len(list) != 1 || list[0].DomainName != "www.example.test" || list[0].Type != "static" || list[0].User != "extwsite" {
		t.Fatalf("%+v", list)
	}
	var det SiteDetail
	e.data("GET", "/api/v1/sites/www.example.test", e.token(apikey.ScopeSitesRead), "", 200, &det)
	if det.Certificate == nil || det.Certificate.Type != "self-signed" || det.CreatedAt.IsZero() || det.Databases == nil {
		t.Fatalf("%+v", det)
	}
	// Journal d'audit de W3Panel, au nom de la clé.
	var n int
	e.panel.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = 'SITE_STATIC_CREATE' AND user_name = 'api:admin' AND user_agent = 'w3panel-api'`).Scan(&n)
	if n != 1 {
		t.Fatal("événement SITE_STATIC_CREATE absent")
	}
	// Le mot de passe du site ne figure ni dans la tâche ni dans son journal.
	var logs []jobs.LogLine
	e.data("GET", "/api/v1/jobs/"+j.ID+"/logs", e.admin, "", 200, &logs)
	raw, _ := json.Marshal([]any{done, logs})
	if strings.Contains(string(raw), "S3cret-pass") || len(logs) != 2 {
		t.Fatalf("journal : %s", raw)
	}
	// Deuxième création : refusée par la validation de W3Panel (domaine pris).
	status, env := e.call("POST", "/api/v1/sites", e.admin, staticBody)
	if status != 422 || errCode(env) != "VALIDATION_FAILED" || !strings.Contains(string(env["error"]), `"domainName"`) {
		t.Fatalf("doublon : %d %s", status, env["error"])
	}
	// Suppression : confirmation exigée, puis tâche.
	if status, env := e.call("DELETE", "/api/v1/sites/www.example.test", e.admin, ""); status != 428 || errCode(env) != "CONFIRMATION_REQUIRED" {
		t.Fatalf("%d %s", status, env["error"])
	}
	e.data("DELETE", "/api/v1/sites/www.example.test?confirm=www.example.test", e.admin, "", 202, &j)
	if done := e.waitJob(j.ID); done.Status != jobs.Completed {
		t.Fatalf("%+v", done)
	}
	if status, env := e.call("GET", "/api/v1/sites/www.example.test", e.admin, ""); status != 404 || errCode(env) != "SITE_NOT_FOUND" {
		t.Fatalf("%d %s", status, env["error"])
	}
	e.panel.QueryRow(`SELECT COUNT(*) FROM event WHERE event_name = 'SITE_DELETE' AND user_name = 'api:admin'`).Scan(&n)
	if n != 1 {
		t.Fatal("événement SITE_DELETE absent")
	}
}

func TestSitesValidationAndScopes(t *testing.T) {
	e := newEnv(t)
	status, env := e.call("POST", "/api/v1/sites", e.admin, `{"type":"static","domainName":"pas un domaine","siteUser":"pasund","siteUserPassword":"court"}`)
	if status != 422 || errCode(env) != "VALIDATION_FAILED" {
		t.Fatalf("%d %s", status, env["error"])
	}
	// siteUserPassword accepté et ignoré (G-216) : jamais de violation sur ce champ.
	if f := errFields(env); len(f["domainName"]) == 0 || len(f["siteUserPassword"]) != 0 {
		t.Fatalf("champs : %+v", f)
	}
	// Compte Unix obligatoire, choisi librement, 6 à 12 caractères (G-341, G-357).
	for body, want := range map[string]string{
		`{"type":"static","domainName":"www.example.test"}`:                            "This value should not be blank.",
		`{"type":"static","domainName":"www.example.test","siteUser":"exampleuser12"}`: "This value is too long. It should have 12 characters or less.",
		`{"type":"static","domainName":"www.example.test","siteUser":"examp"}`:         "This value is too short. It should have 6 characters or more.",
	} {
		status, env = e.call("POST", "/api/v1/sites", e.admin, body)
		if f := errFields(env); status != 422 || len(f["siteUser"]) != 1 || f["siteUser"][0] != want {
			t.Fatalf("siteUser %s : %d %s", body, status, env["error"])
		}
	}
	status, env = e.call("POST", "/api/v1/sites", e.admin, `{"type":"php","domainName":"a.example.test","siteUser":"asiteacc","phpVersion":"8.3","vhostTemplate":"Nope","siteUserPassword":"S3cret-pass!x"}`)
	if status != 422 || errCode(env) != "UNKNOWN_VHOST_TEMPLATE" {
		t.Fatalf("%d %s", status, env["error"])
	}
	// Port en écoute sur la machine : ouvert par le test lui-même (ne dépend pas des services
	// de la machine qui lance les tests).
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	port := strconv.Itoa(busy.Addr().(*net.TCPAddr).Port)
	status, env = e.call("POST", "/api/v1/sites", e.admin, `{"type":"nodejs","domainName":"n.example.test","siteUser":"nodesite","version":"22","appPort":`+port+`,"siteUserPassword":"S3cret-pass!x"}`)
	if status != 422 || !strings.Contains(string(env["error"]), `"appPort"`) {
		t.Fatalf("port : %d %s", status, env["error"])
	}
	if status, env := e.call("POST", "/api/v1/sites", e.token(apikey.ScopeSitesRead), staticBody); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
		t.Fatalf("%d %s", status, env["error"])
	}
	if status, env := e.call("DELETE", "/api/v1/sites/absent.test?confirm=absent.test", e.admin, ""); status != 404 || errCode(env) != "SITE_NOT_FOUND" {
		t.Fatalf("%d %s", status, env["error"])
	}
	if len(e.fake.Snapshot()) != 0 {
		t.Fatal("commande système lancée malgré le refus")
	}
}

// Équivalence avec la CLI : la même création par wpanelctl et par l'API produit les mêmes
// commandes système, dans le même ordre, et le même site en base.
func TestSiteCreationMatchesCLI(t *testing.T) {
	viaAPI := newEnv(t)
	var j jobs.Job
	viaAPI.data("POST", "/api/v1/sites", viaAPI.admin, staticBody, 202, &j)
	if done := viaAPI.waitJob(j.ID); done.Status != jobs.Completed {
		t.Fatalf("%+v", done)
	}

	viaCLI := newEnv(t)
	var out, errb bytes.Buffer
	env := &cli.Env{Out: &out, Err: &errb, DB: viaCLI.panel, Caller: "root", Now: time.Now, Registry: cli.Registry(), Sites: viaCLI.deps.Services.Sites}
	if code := cli.Run(context.Background(), env, []string{"site:add:static", "--domainName=www.example.test", "--siteUser=extwsite", "--siteUserPassword=S3cret-pass!x"}); code != 0 {
		t.Fatalf("wpanelctl : %d %s %s", code, out.String(), errb.String())
	}
	normalize := func(cmds []system.Cmd, dirs ...string) []string {
		var outs []string
		for _, c := range cmds {
			s := c.Program + " " + strings.Join(c.Args, " ")
			for _, d := range dirs {
				s = strings.ReplaceAll(s, d, "<dir>")
			}
			// Fichiers temporaires des écritures atomiques : nom aléatoire.
			outs = append(outs, tmpName.ReplaceAllString(s, ".w3panel-<tmp>"))
		}
		return outs
	}
	a := normalize(viaAPI.fake.Snapshot(), viaAPI.deps.Services.Ops.VhostDir, viaAPI.deps.Services.Ops.PHPRoot, viaAPI.deps.Cfg.App.ResourcesDir)
	b := normalize(viaCLI.fake.Snapshot(), viaCLI.deps.Services.Ops.VhostDir, viaCLI.deps.Services.Ops.PHPRoot, viaCLI.deps.Cfg.App.ResourcesDir)
	if len(a) == 0 || strings.Join(a, "\n") != strings.Join(b, "\n") {
		t.Fatalf("commandes différentes :\nAPI :\n%s\nCLI :\n%s", strings.Join(a, "\n"), strings.Join(b, "\n"))
	}
	row := func(e *testEnv) string {
		var s string
		e.panel.QueryRow(`SELECT type || ' ' || user || ' ' || root_directory || ' ' || vhost_template FROM site WHERE domain_name = 'www.example.test'`).Scan(&s)
		return s
	}
	if row(viaAPI) == "" || row(viaAPI) != row(viaCLI) {
		t.Fatalf("site en base : %q / %q", row(viaAPI), row(viaCLI))
	}
}

// Une clé ne voit ni n'annule les tâches d'une autre clé ; une clé admin les voit toutes.
func TestJobsVisibility(t *testing.T) {
	e := newEnv(t)
	writer := e.token(apikey.ScopeSitesWrite, apikey.ScopeJobsRead, apikey.ScopeJobsWrite)
	other := e.token(apikey.ScopeJobsRead, apikey.ScopeJobsWrite)
	var j jobs.Job
	e.data("POST", "/api/v1/sites", writer, staticBody, 202, &j)
	e.waitJob(j.ID)
	e.data("GET", "/api/v1/jobs/"+j.ID, writer, "", 200, nil)
	for _, path := range []string{"/api/v1/jobs/" + j.ID, "/api/v1/jobs/" + j.ID + "/logs"} {
		if status, env := e.call("GET", path, other, ""); status != 404 || errCode(env) != "JOB_NOT_FOUND" {
			t.Fatalf("%s : %d %s", path, status, env["error"])
		}
	}
	if status, _ := e.call("POST", "/api/v1/jobs/"+j.ID+"/actions", other, `{"action":"cancel"}`); status != 404 {
		t.Fatalf("annulation par une autre clé : %d", status)
	}
	var mine, theirs []jobs.Job
	e.data("GET", "/api/v1/jobs", writer, "", 200, &mine)
	e.data("GET", "/api/v1/jobs", other, "", 200, &theirs)
	if len(mine) != 1 || len(theirs) != 0 {
		t.Fatalf("%d %d", len(mine), len(theirs))
	}
	if status, env := e.call("POST", "/api/v1/jobs/"+j.ID+"/actions", writer, `{"action":"cancel"}`); status != 409 || errCode(env) != "JOB_FINISHED" {
		t.Fatalf("%d %s", status, env["error"])
	}
	// Agir sur une tâche demande jobs:write (audit de l'API, API-9) ; action inconnue : 422.
	if status, env := e.call("POST", "/api/v1/jobs/"+j.ID+"/actions", e.token(apikey.ScopeJobsRead), `{"action":"cancel"}`); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
		t.Fatalf("annulation avec jobs:read : %d %s", status, env["error"])
	}
	if status, env := e.call("POST", "/api/v1/jobs/"+j.ID+"/actions", writer, `{"action":"delete"}`); status != 422 || errCode(env) != "UNKNOWN_ACTION" || len(errFields(env)["action"]) != 1 {
		t.Fatalf("action inconnue : %d %s", status, env["error"])
	}
	// Filtres de la liste : état et type d'opération.
	for query, want := range map[string]int{"?status=completed": 1, "?status=failed,cancelled": 0, "?kind=site.create": 1, "?kind=backup.restore": 0, "?status=completed&kind=site.create,x": 1} {
		var list []jobs.Job
		e.data("GET", "/api/v1/jobs"+query, writer, "", 200, &list)
		if len(list) != want {
			t.Errorf("%s : %d tâches", query, len(list))
		}
	}
	if status, env := e.call("GET", "/api/v1/jobs?status=done", writer, ""); status != 422 || errCode(env) != "INVALID_FILTER" {
		t.Fatalf("filtre inconnu : %d %s", status, env["error"])
	}
}

// POST /sites (refonte de l'API) : le type choisit le site ; type inconnu ou champ d'un autre
// type refusés ; création Python et reverse-proxy (audit de l'API, API-8) ; filtres et tri de
// la liste.
func TestSiteTypesFiltersAndSort(t *testing.T) {
	e := newEnv(t)
	for body, field := range map[string]string{
		`{"type":"wordpress","domainName":"x.example.test","siteUser":"xsiteacc","siteUserPassword":"S3cret-pass!x"}`:                                                                "type",
		`{"domainName":"x.example.test","siteUserPassword":"S3cret-pass!x"}`:                                                                                                         "type",
		`{"type":"static","domainName":"x.example.test","siteUser":"xsiteacc","siteUserPassword":"S3cret-pass!x","phpVersion":"8.3"}`:                                                "phpVersion",
		`{"type":"php","domainName":"x.example.test","siteUser":"xsiteacc","siteUserPassword":"S3cret-pass!x","phpVersion":"8.3","vhostTemplate":"Generic","appPort":3000}`:          "appPort",
		`{"type":"reverse-proxy","domainName":"x.example.test","siteUser":"xsiteacc","siteUserPassword":"S3cret-pass!x","reverseProxyUrl":"http://127.0.0.1:8000","version":"3.12"}`: "version",
		// Mode d'écoute (G-214) : valeur inconnue, ou champ d'un autre type.
		`{"type":"python","domainName":"x.example.test","siteUser":"xsiteacc","siteUserPassword":"S3cret-pass!x","version":"3.12","appListen":"tcp"}`: "appListen",
		`{"type":"static","domainName":"x.example.test","siteUser":"xsiteacc","siteUserPassword":"S3cret-pass!x","appListen":"socket"}`:               "appListen",
	} {
		if status, env := e.call("POST", "/api/v1/sites", e.admin, body); status != 422 || errCode(env) != "VALIDATION_FAILED" || len(errFields(env)[field]) != 1 {
			t.Errorf("%s : %d %s", field, status, env["error"])
		}
	}
	if n := len(e.fake.Snapshot()); n != 0 {
		t.Fatalf("%d commandes lancées pour des créations refusées", n)
	}
	// Les anciennes adresses par type n'existent plus.
	if status, _ := e.call("POST", "/api/v1/sites/static", e.admin, staticBody); status != 404 && status != 405 {
		t.Fatalf("ancienne adresse : %d", status)
	}
	for _, name := range []string{sitecreate.TemplatePython, sitecreate.TemplateReverseProxy} {
		e.panel.Exec(`INSERT INTO vhost_template (created_at, updated_at, name, template, php_version, type) VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, 'server { {{server_name}} }', '', 1)`, name)
	}
	// Versions de Python lues dans un dossier du test, pas dans /usr/bin de la machine.
	bin := t.TempDir()
	os.WriteFile(filepath.Join(bin, "python3.12"), nil, 0o755)
	e.deps.Services.Sites.BinDir = bin
	created := map[string]string{}
	for typ, body := range map[string]string{
		"static":        staticBody,
		"python":        `{"type":"python","domainName":"py.example.test","siteUser":"pysite","version":"3.12","appPort":38123,"siteUserPassword":"S3cret-pass!x"}`,
		"reverse-proxy": `{"type":"reverse-proxy","domainName":"rp.example.test","siteUser":"rpsite","reverseProxyUrl":"http://127.0.0.1:38124","siteUserPassword":"S3cret-pass!x"}`,
	} {
		var j jobs.Job
		e.data("POST", "/api/v1/sites", e.admin, body, 202, &j)
		done := e.waitJob(j.ID)
		var res SiteCreated
		if done.Status != jobs.Completed || json.Unmarshal(done.Result, &res) != nil || res.Type != typ {
			t.Fatalf("%s : %+v %s %+v", typ, done, done.Result, done.Error)
		}
		created[typ] = res.DomainName
	}
	names := func(query string) string {
		var list []SiteSummary
		e.data("GET", "/api/v1/sites"+query, e.admin, "", 200, &list)
		out := []string{}
		for _, s := range list {
			out = append(out, s.DomainName)
		}
		return strings.Join(out, ",")
	}
	for query, want := range map[string]string{
		"":                           "py.example.test,rp.example.test,www.example.test",
		"?sort=-domainName":          "www.example.test,rp.example.test,py.example.test",
		"?type=python":               "py.example.test",
		"?type=python,reverse-proxy": "py.example.test,rp.example.test",
		"?user=extwsite,rpsite":      "rp.example.test,www.example.test",
		"?type=php":                  "",
	} {
		if got := names(query); got != want {
			t.Errorf("%q : %q, attendu %q", query, got, want)
		}
	}
	for query, code := range map[string]string{"?type=wordpress": "INVALID_FILTER", "?sort=user": "INVALID_SORT"} {
		if status, env := e.call("GET", "/api/v1/sites"+query, e.admin, ""); status != 422 || errCode(env) != code {
			t.Errorf("%s : %d %s", query, status, env["error"])
		}
	}
	var detail SiteDetail
	e.data("GET", "/api/v1/sites/"+created["reverse-proxy"], e.admin, "", 200, &detail)
	if detail.Type != "reverse-proxy" || detail.ReverseProxyURL != "http://127.0.0.1:38124" {
		t.Fatalf("%+v", detail)
	}
	// appPort seul : mode port (scripts écrits avant G-214) ; sans appPort : socket Unix.
	e.data("GET", "/api/v1/sites/"+created["python"], e.admin, "", 200, &detail)
	if detail.AppListen != "port" || detail.AppPort != 38123 || detail.AppSocket != "" {
		t.Fatalf("site en mode port : %+v", detail)
	}
	var j jobs.Job
	e.data("POST", "/api/v1/sites", e.admin, `{"type":"python","domainName":"py2.example.test","siteUser":"py2sit","version":"3.12","siteUserPassword":"S3cret-pass!x"}`, 202, &j)
	if done := e.waitJob(j.ID); done.Status != jobs.Completed {
		t.Fatalf("site en socket : %+v", done.Error)
	}
	detail = SiteDetail{}
	e.data("GET", "/api/v1/sites/py2.example.test", e.admin, "", 200, &detail)
	if detail.AppListen != "socket" || detail.AppSocket != "/home/py2sit/run/app.sock" || detail.AppPort != 0 {
		t.Fatalf("site en socket : %+v", detail)
	}
}

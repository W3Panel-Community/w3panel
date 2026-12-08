package routes

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/system"
)

func TestPHPSettings(t *testing.T) {
	e := newEnv(t)
	for _, v := range []string{"8.2", "8.3"} {
		dir := filepath.Join(e.deps.Services.Ops.PHPRoot, v, "fpm", "pool.d")
		os.MkdirAll(dir, 0o755)
		os.WriteFile(filepath.Join(dir, "www.conf"), []byte("[www]\nlisten = 127.0.0.1:9000\n"), 0o644)
	}
	var vers PHPVersions
	e.data("GET", "/api/v1/host/php", e.token(apikey.ScopeHostRead), "", 200, &vers)
	if strings.Join(vers.Versions, ",") != "8.3,8.2" || len(vers.MemoryLimit) == 0 || !slices.Contains(vers.MaxExecutionTime, 60) || !slices.Contains(vers.MaxInputVars, 10000) {
		t.Fatalf("%+v", vers)
	}
	var j jobs.Job
	e.data("POST", "/api/v1/sites", e.admin, `{"type":"php","domainName":"php.example.test","siteUser":"phpsit","phpVersion":"8.3","vhostTemplate":"Generic","siteUserPassword":"S3cret-pass!x"}`, 202, &j)
	if done := e.waitJob(j.ID); done.Status != jobs.Completed {
		t.Fatalf("%+v %+v", done, done.Error)
	}
	// Une seule ressource : version et réglages ; durées et nombres en entiers.
	var ps SitePHP
	status, env := e.call("GET", "/api/v1/sites/php.example.test/php", e.token(apikey.ScopeSitesRead), "")
	json.Unmarshal(env["data"], &ps)
	if status != 200 || ps.PHPVersion != "8.3" || ps.MemoryLimit == "" || ps.MaxExecutionTime == 0 || ps.MaxInputVars == 0 ||
		!strings.Contains(string(env["data"]), `"maxExecutionTime":`+strconv.Itoa(ps.MaxExecutionTime)+`,`) {
		t.Fatalf("%d %s", status, env["data"])
	}
	if status, _ := e.call("GET", "/api/v1/sites/php.example.test/php/settings", e.admin, ""); status != 404 {
		t.Fatalf("ancienne adresse des réglages : %d", status)
	}
	if status, env := e.call("PATCH", "/api/v1/sites/php.example.test/php", e.token(apikey.ScopeSitesRead), `{"memoryLimit":"512M"}`); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
		t.Fatalf("%d %s", status, env["error"])
	}
	// Valeurs hors des listes du panneau : refus, rien n'est lancé.
	before := len(e.fake.Snapshot())
	status, env = e.call("PATCH", "/api/v1/sites/php.example.test/php", e.admin, `{"memoryLimit":"999G","phpVersion":"5.6","maxExecutionTime":61}`)
	if f := errFields(env); status != 422 || len(f["memoryLimit"]) != 1 || len(f["phpVersion"]) != 1 || len(f["maxExecutionTime"]) != 1 || len(e.fake.Snapshot()) != before {
		t.Fatalf("%d %s", status, env["error"])
	}
	e.data("PATCH", "/api/v1/sites/php.example.test/php", e.admin, `{"memoryLimit":"512M","maxExecutionTime":120,"maxInputVars":5000,"additionalConfiguration":"date.timezone=\"UTC\""}`, 200, &ps)
	if ps.MemoryLimit != "512M" || ps.PHPVersion != "8.3" || ps.MaxExecutionTime != 120 || ps.MaxInputVars != 5000 || ps.AdditionalConfiguration != "date.timezone='UTC';" {
		t.Fatalf("%+v", ps)
	}
	// AE-8 : configuration additionnelle qui sortirait de la chaîne nginx : 422, rien n'est lancé.
	before = len(e.fake.Snapshot())
	status, env = e.call("PATCH", "/api/v1/sites/php.example.test/php", e.admin, `{"additionalConfiguration":"a=b'; alias /home/victime/htdocs/; set $q 'c"}`)
	if status != 422 || !strings.Contains(string(env["error"]), `"additionalConfiguration"`) || len(e.fake.Snapshot()) != before {
		t.Fatalf("configuration non sûre : %d %s", status, env["error"])
	}
	// Changement de version : nouveau pool 8.2, ancien pool 8.3 retiré, base mise à jour.
	var sp SitePHP
	e.data("PATCH", "/api/v1/sites/php.example.test/php", e.admin, `{"phpVersion":"8.2"}`, 200, &sp)
	e.data("GET", "/api/v1/sites/php.example.test/php", e.admin, "", 200, &sp)
	if sp.PHPVersion != "8.2" || sp.MemoryLimit != "512M" || sp.MaxExecutionTime != 120 {
		t.Fatalf("réglages perdus au changement de version : %+v", sp)
	}
	var cmds []string
	for _, c := range e.fake.Snapshot()[before:] {
		cmds = append(cmds, c.Program+" "+strings.Join(c.Args, " "))
	}
	all := strings.Join(cmds, "\n")
	// Services PHP-FPM du site (G-268) : 8.2 lancé, 8.3 arrêté ; nommés par le compte d'un site créé
	// depuis G-358.
	if !strings.Contains(all, "enable-now w3panel-php-fpm@8.2-phpsit.service") || !strings.Contains(all, "disable-now w3panel-php-fpm@8.3-phpsit.service") || !strings.Contains(all, "w3panel-root nginx test") {
		t.Fatalf("commandes :\n%s", all)
	}
	if countEvents(e, "SITE_PHP_SETTINGS_UPDATE") != 2 {
		t.Fatal("événements d'audit")
	}
	// L27 (doc_decisions.md) : ancien pool non supprimé après la bascule : succès, avertissement, base à jour.
	e.fake.Responses = map[string]system.FakeResponse{"rm": {Err: errors.New("occupé")}}
	status, env = e.call("PATCH", "/api/v1/sites/php.example.test/php", e.admin, `{"phpVersion":"8.3"}`)
	if status != 200 || !strings.Contains(metaMessage(env), "ancien pool") {
		t.Fatalf("%d %s", status, env["meta"])
	}
	e.data("GET", "/api/v1/sites/php.example.test/php", e.admin, "", 200, &sp)
	if sp.PHPVersion != "8.3" || countEvents(e, "SITE_PHP_SETTINGS_UPDATE") != 3 {
		t.Fatalf("version %s, base ou audit non mis à jour", sp.PHPVersion)
	}
	e.fake.Responses = nil
	// Site non PHP.
	e.data("POST", "/api/v1/sites", e.admin, staticBody, 202, &j)
	e.waitJob(j.ID)
	if status, env := e.call("GET", "/api/v1/sites/www.example.test/php", e.admin, ""); status != 422 || errCode(env) != "NOT_A_PHP_SITE" {
		t.Fatalf("%d %s", status, env["error"])
	}
}

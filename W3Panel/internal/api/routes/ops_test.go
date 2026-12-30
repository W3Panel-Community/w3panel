package routes

import (
	"encoding/json"
	"strings"
	"testing"

	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/system"
)

func cmdLines(f *system.Fake, from int) string {
	var out []string
	for _, c := range f.Snapshot()[from:] {
		out = append(out, c.Program+" "+strings.Join(c.Args, " "))
	}
	return strings.Join(out, "\n")
}

func TestPermissionsReset(t *testing.T) {
	e := newEnv(t)
	var j jobs.Job
	e.data("POST", "/api/v1/sites", e.admin, staticBody, 202, &j)
	e.waitJob(j.ID)
	actions := "/api/v1/sites/www.example.test/actions?confirm=www.example.test"
	// AX-20 : reset-permissions se confirme par le domaine ; purge-cache, non.
	if status, env := e.call("POST", "/api/v1/sites/www.example.test/actions", e.admin, `{"action":"reset-permissions"}`); status != 428 || errCode(env) != "CONFIRMATION_REQUIRED" {
		t.Fatalf("reset-permissions sans confirmation : %d %s", status, env["error"])
	}
	// Chemin hors du dossier, mode invalide, champ de l'autre action : 422, aucune tâche.
	for _, bad := range []string{`{"action":"reset-permissions","path":"../root"}`, `{"action":"reset-permissions","path":"/etc"}`, `{"action":"reset-permissions","directories":"999"}`,
		`{"action":"reset-permissions","purge":"all"}`, `{"action":"purge-cache","path":"htdocs"}`} {
		if status, env := e.call("POST", actions, e.admin, bad); status != 422 || errCode(env) != "VALIDATION_FAILED" {
			t.Errorf("%s : %d %s", bad, status, env["error"])
		}
	}
	if status, env := e.call("POST", actions, e.admin, `{"action":"restart"}`); status != 422 || errCode(env) != "UNKNOWN_ACTION" ||
		!strings.Contains(string(env["error"]), "purge-cache, reset-permissions") {
		t.Fatalf("action inconnue : %d %s", status, env["error"])
	}
	// Action sur un site : portée sites:write ; l'ancienne adresse n'existe plus.
	if status, env := e.call("POST", actions, e.token(apikey.ScopeSitesRead), `{"action":"reset-permissions"}`); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
		t.Fatalf("%d %s", status, env["error"])
	}
	if status, _ := e.call("POST", "/api/v1/system/permissions/reset", e.admin, `{"domainName":"www.example.test"}`); status != 404 {
		t.Fatalf("ancienne adresse des permissions : %d", status)
	}
	rp, _ := system.RealPath("/x", "y")
	e.fake.Responses = map[string]system.FakeResponse{rp.Name: {Result: system.Result{Stdout: []byte("/home/extwsite/htdocs\n")}}}
	before := len(e.fake.Snapshot())
	e.data("POST", actions, e.token(apikey.ScopeSitesWrite, apikey.ScopeJobsRead), `{"action":"reset-permissions","path":"htdocs"}`, 202, &j)
	done := e.waitJob(j.ID)
	var reset PermissionsReset
	if done.Status != jobs.Completed || done.Kind != "site.reset-permissions" || json.Unmarshal(done.Result, &reset) != nil || reset.Path != "/home/extwsite/htdocs" {
		t.Fatalf("%+v %s %+v", done, done.Result, done.Error)
	}
	cmds := cmdLines(e.fake, before)
	if !strings.Contains(cmds, "/home/extwsite/htdocs") || strings.Count(cmds, system.SiteModes) != 2 || strings.Contains(cmds, "770") {
		t.Fatalf("commandes :\n%s", cmds)
	}
	// Lien symbolique qui sort du dossier : aucune modification.
	e.fake.Responses = map[string]system.FakeResponse{rp.Name: {Result: system.Result{Stdout: []byte("/etc\n")}}}
	before = len(e.fake.Snapshot())
	e.data("POST", actions, e.admin, `{"action":"reset-permissions","path":"lien"}`, 202, &j)
	if done := e.waitJob(j.ID); done.Status != jobs.Failed || done.Error.Code != "PATH_OUTSIDE_HOME" {
		t.Fatalf("%+v %+v", done, done.Error)
	}
	if strings.Contains(cmdLines(e.fake, before), "chown") {
		t.Fatal("chown hors du dossier du site")
	}
}

// Purge du cache de pages : action d'un site ; site sans cache de pages : 422 PAGE_CACHE_DISABLED.
func TestSitePurgeCache(t *testing.T) {
	e := newEnv(t)
	var j jobs.Job
	e.data("POST", "/api/v1/sites", e.admin, staticBody, 202, &j)
	e.waitJob(j.ID)
	for _, body := range []string{`{"action":"purge-cache"}`, `{"action":"purge-cache","purge":"all"}`} {
		if status, env := e.call("POST", "/api/v1/sites/www.example.test/actions", e.token(apikey.ScopeSitesWrite), body); status != 422 || errCode(env) != "PAGE_CACHE_DISABLED" {
			t.Fatalf("%s : %d %s", body, status, env["error"])
		}
	}
	if status, _ := e.call("POST", "/api/v1/cache/varnish/purge", e.admin, `{"domainName":"www.example.test","purge":"all"}`); status != 404 {
		t.Fatalf("ancienne adresse de la purge : %d", status)
	}
}

// L136 : lecture des propriétaires et modes, sous l'identité du site, sans rien modifier.
func TestSitePermissionsRead(t *testing.T) {
	e := newEnv(t)
	var j jobs.Job
	e.data("POST", "/api/v1/sites", e.admin, staticBody, 202, &j)
	e.waitJob(j.ID)
	e.fake.Responses = map[string]system.FakeResponse{
		"gestionnaire de fichiers : realpath": {Result: system.Result{Stdout: []byte("/home/extwsite\x00/home/extwsite\x00")}},
		"gestionnaire de fichiers : find": {Result: system.Result{Stdout: []byte(
			"d\td\t4096\t1700000000.0\t770\textwsite:extwsite\thtdocs\x00l\tl\t7\t1700000000.0\t777\textwsite:extwsite\tlien\x00f\tf\t12\t1700000000.0\t640\troot:extwsite\tnote.txt\x00")}},
	}
	before := len(e.fake.Snapshot())
	// Objet propre à l'API (API-14) : le chemin inspecté à plat, ses entrées dans entries.
	var out SitePermissions
	status, env := e.call("GET", "/api/v1/sites/www.example.test/permissions?path=htdocs", e.token(apikey.ScopeSitesRead), "")
	json.Unmarshal(env["data"], &out)
	if status != 200 || out.Path != "htdocs" || out.Type != "directory" || out.Owner != "extwsite" || out.Group != "extwsite" || out.Mode != "0770" || len(out.Entries) != 3 || out.Truncated {
		t.Fatalf("%d %s", status, env["data"])
	}
	for _, old := range []string{`"entry"`, `"children"`} {
		if strings.Contains(string(env["data"]), old) {
			t.Errorf("champ %s de l'ancien objet rendu : %s", old, env["data"])
		}
	}
	if c := out.Entries[2]; c.Name != "note.txt" || c.Type != "file" || c.Owner != "root" || c.Group != "extwsite" || c.Mode != "0640" {
		t.Fatalf("%+v", out.Entries)
	}
	if out.Entries[1].Type != "symlink" {
		t.Fatalf("lien : %+v", out.Entries[1])
	}
	for _, c := range e.fake.Snapshot()[before:] {
		if c.As != "extwsite" || c.Program != system.ProgRealpath && c.Program != system.ProgFind {
			t.Fatalf("commande hors lecture ou hors identité du site : %+v", c)
		}
	}
	if status, env := e.call("GET", "/api/v1/sites/www.example.test/permissions?path=../root", e.admin, ""); status != 422 {
		t.Fatalf("« .. » : %d %v", status, env["error"])
	}
	// Parent résolu hors du dossier du site (lien) : refusé.
	e.fake.Responses["gestionnaire de fichiers : realpath"] = system.FakeResponse{Result: system.Result{Stdout: []byte("/home/extwsite\x00/etc\x00")}}
	if status, _ := e.call("GET", "/api/v1/sites/www.example.test/permissions?path=lien/passwd", e.admin, ""); status != 422 {
		t.Fatalf("lien sortant : %d", status)
	}
	if status, _ := e.call("GET", "/api/v1/sites/inconnu.test/permissions", e.admin, ""); status != 404 {
		t.Fatalf("site inconnu : %d", status)
	}
}

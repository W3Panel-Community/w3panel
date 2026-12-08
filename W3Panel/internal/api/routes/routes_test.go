package routes

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/api"
	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/config"
	"w3panel/internal/services"
	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

// testEnv : base du panneau migrée, base de l'API, clés admin et lecture seule.
type testEnv struct {
	t      *testing.T
	h      http.Handler
	srv    *api.Server
	deps   *Deps
	panel  *store.DB
	admin  string
	keys   *apikey.Store
	tokens map[string]string
	fake   *system.Fake
}

func newEnv(t *testing.T) *testEnv { t.Helper(); return newEnvWith(t, nil) }

// newEnvWith : newEnv, avec configure appelé avant l'enregistrement des routes (modules…).
func newEnvWith(t *testing.T, configure func(*Deps)) *testEnv {
	t.Helper()
	ctx := context.Background()
	open := func(name string) *store.DB {
		db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), name), Create: true, BusyTimeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		return db
	}
	panel, apiDB := open("db.sq3"), open("api.sq3")
	if _, err := store.Migrate(ctx, panel, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := apikey.Migrate(ctx, apiDB); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	keys := &apikey.Store{DB: apiDB}
	admin, _, _ := keys.Create(ctx, "admin", []string{apikey.ScopeAdmin}, testAllowedIPs)
	if err := jobs.Migrate(ctx, apiDB); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	fake := &system.Fake{}
	sv := testServices(t, &cfg, panel, fake, log)
	jm := &jobs.Manager{DB: apiDB, Log: log}
	runCtx, cancel := context.WithCancel(ctx)
	if err := jm.Start(runCtx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); jm.Wait() })
	d := &Deps{PanelDB: panel, APIDB: apiDB, Services: sv, Jobs: jm, Cfg: &cfg, Version: "0.1.0", Log: log, Now: time.Now}
	if configure != nil {
		configure(d)
	}
	s := &api.Server{Keys: keys, AuditDB: apiDB, Version: "0.1.0", RateLimit: 1000, TLS: true}
	Register(s, d)
	return &testEnv{t: t, h: s.Handler(), srv: s, deps: d, panel: panel, admin: admin, keys: keys, tokens: map[string]string{}, fake: fake}
}

// testServices : services de W3Panel sur des dossiers temporaires (vhosts, PHP, ressources)
// avec un exécuteur simulé ; modèles de vhost minimaux en base.
func testServices(t *testing.T, cfg *config.Config, db *store.DB, fake *system.Fake, log *slog.Logger) *services.Services {
	t.Helper()
	res := t.TempDir()
	for p, c := range map[string]string{
		"nginx/vhost_template/redirect": "server { {{redirect_server_name}} }\n",
		"etc/logrotate/template":        "/home/{{user}}/logs/*.log {}",
	} {
		os.MkdirAll(filepath.Dir(filepath.Join(res, p)), 0o755)
		os.WriteFile(filepath.Join(res, p), []byte(c), 0o644)
	}
	cfg.App.ResourcesDir = res
	sv := services.Build(cfg, db, fake, []byte("api-test-secret"), log)
	sv.Ops.VhostDir, sv.Ops.PHPRoot = t.TempDir(), t.TempDir()
	sv.Sites.KeyBits = 1024
	sv.RemoteBackup.LockFile = filepath.Join(t.TempDir(), "remote-backup.lock")
	sv.AliasCerts = func(context.Context, *site.Site) {} // jamais Let's Encrypt dans les tests (G-347)
	for _, tpl := range [][3]string{{"Static", "server { {{server_name}} {{root}} }", ""}, {"Generic", "server { {{server_name}} }", "8.3"}, {"Nodejs", "server { {{server_name}} }", ""}} {
		db.Exec(`INSERT INTO vhost_template (created_at, updated_at, name, template, php_version, type) VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, ?, ?, 1)`, tpl[0], tpl[1], tpl[2])
	}
	return sv
}

// waitJob attend la fin d'une tâche et la renvoie.
func (e *testEnv) waitJob(id string) jobs.Job {
	e.t.Helper()
	// Échéance plutôt qu'un nombre d'essais (sous la charge de toute la suite, 300 essais de
	// 10 ms ne suffisaient pas toujours), et attente croissante (10 ms à 1 s) pour rester sous
	// la limite de débit de la clé.
	wait := 10 * time.Millisecond
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); {
		var j jobs.Job
		e.data("GET", "/api/v1/jobs/"+id, e.admin, "", 200, &j)
		if j.Status != jobs.Pending && j.Status != jobs.Running {
			return j
		}
		time.Sleep(wait)
		wait = min(2*wait, time.Second)
	}
	e.t.Fatalf("tâche %s non terminée", id)
	return jobs.Job{}
}

// token : clé limitée aux portées données (créée une fois par jeu de portées).
func (e *testEnv) token(scopes ...string) string {
	k := strings.Join(scopes, ",")
	if tok, ok := e.tokens[k]; ok {
		return tok
	}
	name := strings.NewReplacer(":", "-", ",", ".").Replace(k)
	tok, _, err := e.keys.Create(context.Background(), name, scopes, testAllowedIPs)
	if err != nil {
		e.t.Fatal(err)
	}
	e.tokens[k] = tok
	return tok
}

// call renvoie le code HTTP et l'enveloppe décodée (data en JSON brut).
func (e *testEnv) call(method, path, token, body string) (int, map[string]json.RawMessage) {
	e.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r := httptest.NewRequest(method, "https://api.test"+path, rd)
	r.Header.Set("Authorization", "Bearer "+token)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	env := map[string]json.RawMessage{}
	if w.Code == http.StatusNoContent {
		// 204 : succès sans corps, jamais une enveloppe.
		if w.Body.Len() != 0 {
			e.t.Fatalf("%s %s : corps dans une réponse 204 : %q", method, path, w.Body.String())
		}
		return w.Code, env
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		e.t.Fatalf("%s %s : réponse non JSON %q", method, path, w.Body.String())
	}
	e.checkContract(method, path, w.Code, env)
	return w.Code, env
}

func (e *testEnv) data(method, path, token, body string, wantStatus int, v any) {
	e.t.Helper()
	status, env := e.call(method, path, token, body)
	if status != wantStatus {
		e.t.Fatalf("%s %s : %d (attendu %d) %s", method, path, status, wantStatus, env["error"])
	}
	if v != nil {
		if err := json.Unmarshal(env["data"], v); err != nil {
			e.t.Fatalf("%s %s : %v (%s)", method, path, err, env["data"])
		}
	}
}

// errFields : détails d'une erreur de validation, rangés par champ.
func errFields(env map[string]json.RawMessage) map[string][]string {
	var b struct {
		Details []struct{ Field, Message string }
	}
	_ = json.Unmarshal(env["error"], &b)
	out := map[string][]string{}
	for _, d := range b.Details {
		out[d.Field] = append(out[d.Field], d.Message)
	}
	return out
}

// metaMessage : message de meta d'une réponse réussie.
func metaMessage(env map[string]json.RawMessage) string {
	var m struct{ Message string }
	_ = json.Unmarshal(env["meta"], &m)
	return m.Message
}

func errCode(env map[string]json.RawMessage) string {
	var b struct{ Code string }
	_ = json.Unmarshal(env["error"], &b)
	return b.Code
}

// Couverture globale : chaque route est décrite dans OpenAPI avec une portée (sauf
// /users/me), un résumé et une étiquette ; aucune route en double.
func TestRoutesCoverage(t *testing.T) {
	e := newEnv(t)
	seen := map[string]bool{}
	for _, rt := range e.srv.Routes() {
		id := rt.Method + " " + rt.Path
		if seen[id] {
			t.Errorf("route en double : %s", id)
		}
		seen[id] = true
		if rt.Summary == "" || rt.Tag == "" {
			t.Errorf("%s : résumé ou étiquette absent", id)
		}
		if rt.Scope == "" && rt.Path != "/users/me" {
			t.Errorf("%s : aucune portée", id)
		}
	}
	raw, _ := json.Marshal(e.srv.OpenAPI())
	for id := range seen {
		m, p, _ := strings.Cut(id, " ")
		if !strings.Contains(string(raw), `"`+api.Prefix+p+`":`) || !strings.Contains(string(raw), `"operationId":"`+strings.ToLower(m)) {
			t.Errorf("%s absent de la spécification", id)
		}
	}
}

// testAllowedIPs : adresses des clients des essais (boucle locale, réseaux de
// documentation dont 192.0.2.1 de httptest, proxy 10.0.0.0/8) ; une adresse autorisée
// est obligatoire par clé.
var testAllowedIPs = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("192.0.2.0/24")}

// Listes paginées par le cadre (docs/doc_api.md, Conventions ; G-155) : exactement celles-ci ; une
// nouvelle liste doit être ajoutée ici ou rester volontairement entière.
func TestPaginatedLists(t *testing.T) {
	e := newEnv(t)
	want := map[string]bool{"/sites": true, "/users": true, "/databases": true, "/jobs": true, "/host/backups": true, "/sites/{site}/backups": true, "/host/vhost-templates": true,
		"/sites/{site}/certificates": true, "/databases/{database}/users": true,
		"/sites/{site}/accounts": true, "/sites/{site}/accounts/{account}/ssh-keys": true, "/sites/{site}/cron-jobs": true,
		"/host/events": true, "/host/notifications": true, "/host/snapshots": true,
		// AX-41 (audit du 22 nov. 2026) : les dernières listes entières.
		"/host/services": true, "/host/logs": true, "/host/site-types": true, "/host/database-servers": true, "/host/backup-types": true, "/jobs/{job}/logs": true}
	for _, rt := range e.srv.Routes() {
		if rt.Paginated != (rt.Method == "GET" && want[rt.Path]) {
			t.Errorf("%s %s : Paginated = %v", rt.Method, rt.Path, rt.Paginated)
		}
	}
	status, env := e.call("GET", "/api/v1/sites?perPage=5", e.admin, "")
	var meta struct {
		Pagination struct{ Page, PerPage, Total, TotalPages int }
	}
	json.Unmarshal(env["meta"], &meta)
	if status != 200 || string(env["data"]) != "[]" || meta.Pagination.Page != 1 || meta.Pagination.PerPage != 5 || meta.Pagination.Total != 0 {
		t.Fatalf("%d %s %s", status, env["data"], env["meta"])
	}
	if status, env := e.call("GET", "/api/v1/sites?perPage=500", e.admin, ""); status != 422 || errCode(env) != "INVALID_PAGINATION" || len(errFields(env)["perPage"]) != 1 {
		t.Fatalf("%d %s", status, env["error"])
	}
}

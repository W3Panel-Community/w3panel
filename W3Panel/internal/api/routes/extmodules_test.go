package routes

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/api/apikey"
	"w3panel/internal/extmanage"
	"w3panel/internal/extmodule"
	"w3panel/internal/extmodule/host"
	"w3panel/internal/lifecycle"
)

const extManifest = `{"manifest_version":1,"id":"extdemo","name":"Ext demo","description":{"en":"Demo."},"version":"1.0.0","min_w3panel_version":"0.50.0",
"architecture":["amd64"],"protocol":{"min":1,"max":1},"ui":{"min":1,"max":1},"entrypoint":"bin/extdemo","api":[
{"method":"GET","path":"options","scope":"read","min_role":"client","summary":{"en":"Options"}},
{"method":"POST","path":"sites","scope":"write","min_role":"site_manager","schema":{"type":"object","required":["domain"],"properties":{"domain":{"type":"string","maxLength":20},"fail":{"type":"boolean"}}}},
{"method":"POST","path":"ping/{name}","scope":"write","min_role":"admin"},
{"method":"GET","path":"status","scope":"read","min_role":"client","site":true}]}`

// extEnv : API, panneau (socket privé, tâches) et faux module, par de vrais sockets.
type extEnv struct {
	*testEnv
	host      *host.Host
	caps      string
	stopRelay context.CancelFunc

	mu   sync.Mutex
	last *http.Request // dernier appel reçu par le module
	body string
	jobs int
}

func newExtEnv(t *testing.T) *extEnv {
	dir := t.TempDir()
	relay, caps, sock, root := dir+"/r", dir+"/c", dir+"/m", dir+"/root"
	x := &extEnv{caps: caps}
	x.testEnv = newEnvWith(t, func(d *Deps) {
		d.ExtModules = &extmanage.Manager{DB: d.PanelDB, Now: time.Now, FSRoot: root, Client: &extmanage.Client{Socket: func(string) string { return sock }}}
		d.ExtRelay = host.Relay{Socket: relay}
	})
	mf := root + extmodule.CurrentLink("extdemo") + "/module.json"
	if err := errors.Join(os.MkdirAll(filepath.Dir(mf), 0o755), os.WriteFile(mf, []byte(extManifest), 0o644)); err != nil {
		t.Fatal(err)
	}
	x.exec(`INSERT INTO w3panel_extmodule (id, name, version, permissions, installed_at, updated_at) VALUES ('extdemo', 'Ext demo', '1.0.0', '[]', '2026-12-24 00:00:00', '2026-12-24 00:00:00')`)

	x.host = &host.Host{DB: x.panel, Cipher: x.deps.Services.Databases.Cipher, Modules: x.deps.ExtModules, Tasks: lifecycle.New(), Now: time.Now, Log: x.deps.Log,
		KeyActive: x.keys.Active, PeerOf: func(net.Conn) (host.Peer, error) { return host.Peer{Module: "extdemo", PID: 1}, nil }, Alive: func(int) bool { return true },
		Translate: func(_, m string) string { return m }}
	serve := func(listen func(string) (net.Listener, error), run func(context.Context, net.Listener) error, path string) context.CancelFunc {
		ln, err := listen(path)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); _ = run(ctx, ln) }()
		stop := func() { cancel(); <-done }
		t.Cleanup(stop)
		return stop
	}
	x.stopRelay = serve(host.ListenRelay, x.host.RunRelay, relay)
	serve(host.Listen, x.host.Run, caps)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	mod := &http.Server{Handler: http.HandlerFunc(x.module)}
	go mod.Serve(ln)
	t.Cleanup(func() { mod.Close() })
	return x
}

func (x *extEnv) exec(q string, args ...any) {
	x.t.Helper()
	if _, err := x.panel.Exec(q, args...); err != nil {
		x.t.Fatal(err)
	}
}

// core appelle le socket des capacités, comme le module.
func (x *extEnv) core(method, path, body string, header http.Header) (int, map[string]any) {
	req, _ := http.NewRequest(method, "http://core"+path, strings.NewReader(body))
	for k, v := range header {
		req.Header[k] = v
	}
	req.Header.Set("W3P-Protocol", "1")
	c := http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", x.caps)
	}}}
	resp, err := c.Do(req)
	if err != nil {
		x.t.Error(err)
		return 0, nil
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (x *extEnv) finish(job, body string) (int, map[string]any) {
	return x.core("POST", "/v1/jobs/"+job+"/finish", body, http.Header{})
}

// module : le faux module.
func (x *extEnv) module(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	x.mu.Lock()
	x.last, x.body = r, string(b)
	x.mu.Unlock()
	switch r.URL.EscapedPath() {
	case "/api/sites":
		st, out := x.core("POST", "/v1/jobs", `{"name":"site.create","label":"a.test"}`, http.Header{"W3p-Request-Id": r.Header["W3p-Request-Id"]})
		if st != 200 {
			x.t.Errorf("ouverture de la tâche : %d %v", st, out)
		}
		x.mu.Lock()
		x.jobs++
		x.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		json.NewEncoder(w).Encode(map[string]any{"job": out["id"]})
	case "/api/options":
		// Un GET n'est pas une action : aucune tâche ne s'ouvre.
		if st, _ := x.core("POST", "/v1/jobs", `{"name":"site.create"}`, http.Header{"W3p-Request-Id": r.Header["W3p-Request-Id"]}); st == 200 {
			x.t.Error("tâche ouverte par un GET")
		}
		io.WriteString(w, `{"data":{"versions":["8.4"]}}`)
	case "/api/status":
		io.WriteString(w, `{"data":{"ok":true}}`)
	case "/api/ping/refused":
		w.WriteHeader(422)
		io.WriteString(w, `{"errors":{"name":["Refused."]}}`)
	case "/api/ping/missing":
		w.WriteHeader(404)
		io.WriteString(w, `{}`)
	case "/api/ping/foreign": // tâche inconnue
		w.WriteHeader(202)
		io.WriteString(w, `{"job":"j_00"}`)
	case "/api/ping/a%2Fb":
		io.WriteString(w, `{"data":"slash"}`)
	default:
		w.WriteHeader(500)
		io.WriteString(w, `oops`)
	}
}

func (x *extEnv) header(name string) string {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.last.Header.Get(name)
}

func (x *extEnv) want(method, path, token, body string, status int, code string) map[string]json.RawMessage {
	x.t.Helper()
	st, env := x.call(method, path, token, body)
	if st != status || (code != "" && errCode(env) != code) {
		x.t.Fatalf("%s %s : %d %s (attendu %d %s)", method, path, st, env["error"], status, code)
	}
	return env
}

const extBase = "/api/v1/modules/extdemo/"

func TestExtRoutesAccess(t *testing.T) {
	x := newExtEnv(t)
	x.want("GET", extBase+"options", x.token(apikey.ScopeJobsRead), "", 403, "INSUFFICIENT_SCOPE")
	x.want("GET", extBase+"options", "bad", "", 401, "INVALID_API_KEY")

	// Portées du module : inconnues sans lui, acceptées par le magasin de clés du panneau.
	ctx := context.Background()
	if _, _, err := x.keys.Create(ctx, "early", []string{"extdemo:read"}, testAllowedIPs); err == nil {
		t.Fatal("portée inconnue acceptée")
	}
	x.keys.ExtraScopes = func(ctx context.Context) ([]string, error) {
		mfs, err := x.deps.ExtModules.Manifests(ctx)
		return ExtScopes(mfs), err
	}
	read, write := x.token("extdemo:read"), x.token("extdemo:write")
	x.want("GET", extBase+"options", read, "", 200, "")
	if x.header("W3P-Source") != "api" || x.header("W3P-User-Id") != "0" || x.header("W3P-User-Role") != "admin" || x.header("W3P-Api-Key-Id") == "" || x.header("Authorization") != "" {
		t.Fatalf("contexte : %v", x.last.Header)
	}
	x.want("POST", extBase+"sites", read, `{"domain":"a.test"}`, 403, "INSUFFICIENT_SCOPE")
	x.want("GET", extBase+"options", write, "", 403, "INSUFFICIENT_SCOPE")

	x.want("DELETE", extBase+"options", x.admin, "", 405, "METHOD_NOT_ALLOWED")
	x.want("GET", extBase+"nothing", x.admin, "", 404, "NOT_FOUND")
	x.want("GET", "/api/v1/modules/other/options", x.admin, "", 404, "NOT_FOUND")

	var info HostInfo
	x.data("GET", "/api/v1/host/info", x.admin, "", 200, &info)
	if !slices.Contains(info.APIScopes, "extdemo:write") {
		t.Fatal(info.APIScopes)
	}

	x.exec(`UPDATE w3panel_extmodule SET enabled = 0`)
	x.want("GET", extBase+"options", read, "", 404, "MODULE_DISABLED")
	x.exec(`DELETE FROM w3panel_extmodule`)
	x.want("GET", extBase+"options", read, "", 404, "NOT_FOUND") // la clé garde sa portée, sans effet
}

func TestExtRoutesBodyAndReplies(t *testing.T) {
	x := newExtEnv(t)
	env := x.want("POST", extBase+"sites", x.admin, `{"domain":"`+strings.Repeat("a", 21)+`","x":1}`, 422, "VALIDATION_FAILED")
	if f := errFields(env); len(f["domain"]) != 1 || len(f["x"]) != 1 {
		t.Fatal(f)
	}
	x.want("POST", extBase+"sites", x.admin, `{}`, 422, "VALIDATION_FAILED")
	x.want("POST", extBase+"sites", x.admin, `null`, 422, "VALIDATION_FAILED")
	x.want("POST", extBase+"sites", x.admin, `{`, 400, "INVALID_JSON")
	x.want("POST", extBase+"ping/x", x.admin, `{}`, 400, "INVALID_JSON")
	if x.last != nil {
		t.Fatal("corps refusé transmis au module")
	}
	env = x.want("POST", extBase+"ping/refused", x.admin, "", 422, "VALIDATION_FAILED")
	if f := errFields(env); f["name"][0] != "Refused." {
		t.Fatal(f)
	}
	x.want("POST", extBase+"ping/missing", x.admin, "", 404, "NOT_FOUND")
	x.want("POST", extBase+"ping/foreign", x.admin, "", 502, "MODULE_ERROR")
	x.want("POST", extBase+"ping/a%2Fb", x.admin, "", 200, "")
	x.want("POST", extBase+"ping/x", x.admin, "", 503, "MODULE_UNAVAILABLE") // pas du JSON

	x.stopRelay()
	x.want("GET", extBase+"options", x.admin, "", 503, "MODULE_UNAVAILABLE")
}

func TestExtRoutesSpec(t *testing.T) {
	x := newExtEnv(t)
	spec := func() string {
		w := httptest.NewRecorder()
		x.h.ServeHTTP(w, httptest.NewRequest("GET", "https://api.test/api/v1/openapi.json", nil))
		return w.Body.String()
	}
	if s := spec(); !strings.Contains(s, extBase+"sites") || !strings.Contains(s, `"maxLength":20`) || !strings.Contains(s, "/sites/{site}/extdemo/status") {
		t.Fatal("routes du module absentes de la spécification")
	}
	x.exec(`DELETE FROM w3panel_extmodule`)
	if strings.Contains(spec(), "extdemo") {
		t.Fatal("spécification pas refaite après le retrait du module")
	}
}

func (x *extEnv) create(token string, idem string) Job {
	x.t.Helper()
	r := httptest.NewRequest("POST", "https://api.test"+extBase+"sites", strings.NewReader(`{"domain":"a.test"}`))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Accept-Language", "pt-br,en;q=0.5")
	if idem != "" {
		r.Header.Set("Idempotency-Key", idem)
	}
	w := httptest.NewRecorder()
	x.h.ServeHTTP(w, r)
	var env struct{ Data Job }
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil || w.Code != 202 || env.Data.Status != "running" || env.Data.Kind != "extdemo.site.create" {
		x.t.Fatalf("création : %d %s", w.Code, w.Body)
	}
	return env.Data
}

func TestExtJobSecret(t *testing.T) {
	x := newExtEnv(t)
	other := x.token(apikey.ScopeAdmin, apikey.ScopeJobsRead)
	weak := x.token(apikey.ScopeJobsRead, apikey.ScopeJobsWrite)
	j := x.create(x.admin, "once")
	if x.header("W3P-Locale") != "pt_BR" {
		t.Fatal(x.header("W3P-Locale"))
	}
	if again := x.create(x.admin, "once"); again.ID != j.ID || x.jobs != 1 {
		t.Fatalf("idempotence : %s, %s, %d tâches", j.ID, again.ID, x.jobs)
	}
	url := "/api/v1/jobs/" + j.ID
	if st, out := x.core("POST", "/v1/jobs/"+j.ID+"/progress", `{"step":1,"steps":4,"text":"Half"}`, http.Header{}); st != 200 {
		t.Fatal(st, out)
	}
	var v Job
	x.data("GET", url, x.admin, "", 200, &v)
	if v.Status != "running" || *v.Progress != 25 || v.Step != "Half" {
		t.Fatalf("%+v", v)
	}
	x.want("POST", url+"/actions", x.admin, `{"action":"cancel"}`, 409, "JOB_NOT_CANCELLABLE")
	x.want("GET", url+"/logs", x.admin, "", 200, "")
	x.want("GET", url, weak, "", 404, "JOB_NOT_FOUND")
	x.want("POST", url+"/actions", weak, `{"action":"cancel"}`, 404, "JOB_NOT_FOUND")

	if st, out := x.finish(j.ID, `{"result":{"url":"https://a.test"},"secrets":{"password":"s3cret"}}`); st != 200 {
		t.Fatal(st, out)
	}
	result := func(token string) string {
		x.data("GET", url, token, "", 200, &v)
		var b bytes.Buffer
		_ = json.Compact(&b, v.Result)
		return b.String()
	}
	const blank = `{"password":null,"url":"https://a.test"}`
	if r := result(other); r != blank { // autre clé : sans consommer
		t.Fatal(r)
	}
	var list []Job
	x.data("GET", "/api/v1/jobs?kind=extdemo.site.create&status=completed", x.admin, "", 200, &list)
	if len(list) != 1 || string(list[0].Result) != blank {
		t.Fatalf("%+v", list)
	}
	head := httptest.NewRequest("HEAD", "https://api.test"+url, nil)
	head.Header.Set("Authorization", "Bearer "+x.admin)
	w := httptest.NewRecorder()
	x.h.ServeHTTP(w, head)
	if w.Code != 200 || strings.Contains(w.Body.String(), "s3cret") {
		t.Fatal("HEAD", w.Code)
	}
	if r := result(x.admin); r != `{"password":"s3cret","url":"https://a.test"}` {
		t.Fatal(r)
	}
	if r := result(x.admin); r != blank || *v.Progress != 100 {
		t.Fatal(r)
	}
	x.data("GET", "/api/v1/jobs", weak, "", 200, &list)
	if len(list) != 0 {
		t.Fatalf("tâches d'une autre clé : %+v", list)
	}
}

func TestExtJobKeyRevoked(t *testing.T) {
	x := newExtEnv(t)
	x.keys.ExtraScopes = func(context.Context) ([]string, error) { return []string{"extdemo:write"}, nil }
	tok := x.token("extdemo:write")
	j := x.create(tok, "")
	if err := x.keys.Revoke(context.Background(), "extdemo-write"); err != nil {
		t.Fatal(err)
	}
	if st, out := x.core("POST", "/v1/jobs/"+j.ID+"/progress", `{"step":1,"steps":4,"text":"x"}`, http.Header{}); st != 403 {
		t.Fatalf("clé révoquée : %d %v", st, out)
	}
	// Le module peut encore déclarer l'échec, que voient les clés d'administrateur.
	x.finish(j.ID, `{"error":{"code":"DENIED","text":"Key revoked"}}`)
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		var v Job
		x.data("GET", "/api/v1/jobs/"+j.ID, x.admin, "", 200, &v)
		if v.Status == "failed" {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("%+v", v)
		}
	}
}

func TestExtRoutesRoleAndSites(t *testing.T) {
	x := newExtEnv(t)
	for i, d := range []string{"mine.test", "other.test"} {
		x.exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
			VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', ?, 'public', ?, 0, 'server { }', 0, 0)`, d, []string{"mine", "other"}[i])
	}
	x.exec(`INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
		VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'client', 'A', 'B', 'c@example.test', 'x', ?, 0, 's', 1)`, account.RoleUser)
	x.exec(`INSERT INTO user_sites (user_id, site_id) SELECT u.id, s.id FROM user u, site s WHERE u.user_name = 'client' AND s.domain_name = 'mine.test'`)
	client := x.userToken("client")
	x.want("GET", extBase+"options", client, "", 200, "")
	if x.header("W3P-User-Role") != "client" || x.header("W3P-User-Id") == "0" {
		t.Fatal(x.last.Header)
	}
	x.want("POST", extBase+"sites", client, `{"domain":"a.test"}`, 403, "INSUFFICIENT_ROLE")

	status := func(d string) string { return "/api/v1/sites/" + d + "/extdemo/status" }
	x.want("GET", status("mine.test"), x.admin, "", 404, "SITE_NOT_FOUND") // pas un site du module
	x.want("GET", status("none.test"), x.admin, "", 404, "SITE_NOT_FOUND")
	own := func(module, domain, job string) {
		x.exec(`INSERT INTO w3panel_extmodule_site (module, job_id, site_id, domain_name, site_user, created_at)
			SELECT ?, ?, id, domain_name, user, '2026-12-24 00:00:00' FROM site WHERE domain_name = ?`, module, job, domain)
	}
	x.exec(`INSERT INTO w3panel_extmodule_job (id, module, name, user_id, user_name, user_role, state, created_at) VALUES ('j_run', 'extdemo', 'a', 0, 'x', 'x', 'running', '2026-12-24 00:00:00')`)
	own("extdemo", "mine.test", "j_run")
	x.want("GET", status("mine.test"), x.admin, "", 404, "SITE_NOT_FOUND") // en création
	x.exec(`UPDATE w3panel_extmodule_job SET state = 'done'`)
	x.want("GET", status("mine.test"), client, "", 200, "")
	if x.header("W3P-Site-Domain") != "mine.test" || x.header("W3P-Site-Id") == "" {
		t.Fatal(x.last.Header)
	}
	x.exec(`DELETE FROM w3panel_extmodule_job`) // tâche purgée au bout de 30 jours
	x.want("GET", status("mine.test"), client, "", 200, "")
	own("extdemo", "other.test", "j_old")
	x.want("GET", status("other.test"), client, "", 404, "SITE_NOT_FOUND") // site d'un autre client
	x.want("GET", status("other.test"), x.admin, "", 200, "")
	x.exec(`UPDATE w3panel_extmodule_site SET module = 'autre'`)
	x.want("GET", status("other.test"), x.admin, "", 404, "SITE_NOT_FOUND") // site d'un autre module
}

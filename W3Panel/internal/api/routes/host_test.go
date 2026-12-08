package routes

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"w3panel/internal/api/apikey"
	"w3panel/internal/api/jobs"
	"w3panel/internal/system"
)

// nginxActive : « systemctl is-active » répond « active » (santé, état des services).
func nginxActive(e *testEnv) {
	if e.fake.Responses == nil {
		e.fake.Responses = map[string]system.FakeResponse{}
	}
	e.fake.Responses["systemctl is-active"] = system.FakeResponse{Result: system.Result{Stdout: []byte("active\n")}}
}

// /host/info réunit version, système, état de la base et fonctions actives ; /host/health est
// la réponse courte de la surveillance. Les anciennes adresses (/w3panel/…, /system/…) sont
// retirées.
func TestHostInfoAndHealth(t *testing.T) {
	e := newEnv(t)
	nginxActive(e)
	e.panel.Exec(`INSERT INTO config ("key", value) VALUES ('cloud', 'hetzner')`)
	var info HostInfo
	e.data("GET", "/api/v1/host/info", e.token(apikey.ScopeHostRead), "", 200, &info)
	if info.W3PanelVersion != "0.1.0" || info.Cores == 0 || info.Database != "ok" || info.Schema != "ok" || info.CloudProvider != "hetzner" ||
		!info.Features.Adminer || info.Features.RemoteBackup || len(info.APIScopes) != len(apikey.Scopes) {
		t.Fatalf("%+v", info)
	}
	// Sauvegarde distante configurée : fonction active.
	e.panel.Exec(`INSERT INTO config ("key", value) VALUES ('remote_backup_storage_provider', 'sftp')`)
	e.data("GET", "/api/v1/host/info", e.admin, "", 200, &info)
	if !info.Features.RemoteBackup {
		t.Fatalf("sauvegarde distante configurée non vue : %+v", info.Features)
	}
	var h Health
	e.data("GET", "/api/v1/host/health", e.token(apikey.ScopeHostRead), "", 200, &h)
	if h.Status != "ok" || h.Checks["database"] != "ok" || h.Checks["nginx"] != "ok" {
		t.Fatalf("%+v", h)
	}
	// Portée du serveur exigée ; /users/me reste permis sans elle.
	tok := e.token(apikey.ScopeSitesRead)
	for _, path := range []string{"/api/v1/host/info", "/api/v1/host/health", "/api/v1/host/metrics", "/api/v1/host/services", "/api/v1/host/security"} {
		if status, env := e.call("GET", path, tok, ""); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
			t.Errorf("%s : %d %s", path, status, env["error"])
		}
	}
	e.data("GET", "/api/v1/users/me", tok, "", 200, nil)
	// Anciennes adresses retirées, registre de wpanelctl compris.
	for _, old := range []string{"/api/v1/w3panel/version", "/api/v1/w3panel/status", "/api/v1/w3panel/features", "/api/v1/w3panel/commands",
		"/api/v1/system/info", "/api/v1/system/health", "/api/v1/system/metrics", "/api/v1/system/services", "/api/v1/system/logs", "/api/v1/security/status",
		"/api/v1/php/versions", "/api/v1/vhost-templates", "/api/v1/backups", "/api/v1/cache/varnish/status"} {
		if status, env := e.call("GET", old, e.admin, ""); status != 404 || errCode(env) != "NOT_FOUND" {
			t.Errorf("%s : %d %s", old, status, env["error"])
		}
	}
	// nginx arrêté : santé dégradée (503), le reste répond.
	e.fake.Responses["systemctl is-active"] = system.FakeResponse{Result: system.Result{Stdout: []byte("inactive\n")}}
	status, env := e.call("GET", "/api/v1/host/health", e.admin, "")
	json.Unmarshal(env["data"], &h)
	if status != 503 || h.Status != "degraded" || h.Checks["nginx"] != "error" || h.Checks["database"] != "ok" {
		t.Fatalf("%d %s", status, env["data"])
	}
	// Base du panneau perdue : santé dégradée sans détail ; /host/info répond encore, base en erreur.
	nginxActive(e)
	e.panel.Close()
	status, env = e.call("GET", "/api/v1/host/health", e.admin, "")
	json.Unmarshal(env["data"], &h)
	if status != 503 || h.Status != "degraded" || h.Checks["database"] != "error" || h.Checks["nginx"] != "ok" {
		t.Fatalf("%d %s", status, env["data"])
	}
	status, env = e.call("GET", "/api/v1/host/info", e.admin, "")
	json.Unmarshal(env["data"], &info)
	if status != 200 || info.Database != "error" || info.Schema != "error" || info.W3PanelVersion != "0.1.0" || info.Cores == 0 {
		t.Fatalf("%d %s", status, env["data"])
	}
}

// Services : liste fermée, fiche, actions restart et reload (reload pour nginx et PHP-FPM
// seulement), audit.
func TestHostServices(t *testing.T) {
	e := newEnv(t)
	nginxActive(e)
	var svcs []Service
	e.data("GET", "/api/v1/host/services", e.token(apikey.ScopeHostRead), "", 200, &svcs)
	last := svcs[len(svcs)-1]
	if len(svcs) < 4 || last.Name != "redis-server" || last.Unit != "redis-server.service" || last.Label != "Redis Server" || !last.Running || strings.Join(last.Actions, ",") != "restart" {
		t.Fatalf("%+v", svcs)
	}
	var one Service
	e.data("GET", "/api/v1/host/services/nginx", e.admin, "", 200, &one)
	if one.Name != "nginx" || one.Label != "NGINX" || !one.Running || strings.Join(one.Actions, ",") != "restart,reload" {
		t.Fatalf("%+v", one)
	}
	actions := "/api/v1/host/services/nginx/actions"
	before := len(e.fake.Snapshot())
	var done ServiceActionDone
	e.data("POST", actions, e.token(apikey.ScopeHostWrite), `{"action":"restart"}`, 200, &done)
	if done != (ServiceActionDone{Name: "nginx", Action: "restart", Running: true}) || !strings.Contains(cmdLines(e.fake, before), "service restart nginx") {
		t.Fatalf("%+v\n%s", done, cmdLines(e.fake, before))
	}
	before = len(e.fake.Snapshot())
	e.data("POST", actions, e.admin, `{"action":"reload"}`, 200, &done)
	if done.Action != "reload" || !strings.Contains(cmdLines(e.fake, before), "service reload nginx") || strings.Contains(cmdLines(e.fake, before), "restart") {
		t.Fatalf("%+v\n%s", done, cmdLines(e.fake, before))
	}
	// MariaDB ne se recharge pas : 422, aucune commande.
	before = len(e.fake.Snapshot())
	if status, env := e.call("POST", "/api/v1/host/services/mariadb/actions", e.admin, `{"action":"reload"}`); status != 422 || errCode(env) != "ACTION_NOT_SUPPORTED" {
		t.Fatalf("%d %s", status, env["error"])
	}
	if status, env := e.call("POST", actions, e.admin, `{"action":"stop"}`); status != 422 || errCode(env) != "UNKNOWN_ACTION" {
		t.Fatalf("%d %s", status, env["error"])
	}
	// Service hors de la liste : 404, pour la fiche comme pour les actions.
	for _, c := range [][3]string{{"GET", "/api/v1/host/services/sshd", ""}, {"POST", "/api/v1/host/services/sshd/actions", `{"action":"restart"}`},
		{"POST", "/api/v1/host/services/sshd/actions", `{"action":"reload"}`}} {
		if status, env := e.call(c[0], c[1], e.admin, c[2]); status != 404 || errCode(env) != "SERVICE_NOT_FOUND" {
			t.Errorf("%s %s : %d %s", c[0], c[1], status, env["error"])
		}
	}
	if n := len(e.fake.Snapshot()) - before; n != 0 {
		t.Errorf("%d commandes pour des actions refusées :\n%s", n, cmdLines(e.fake, before))
	}
	// Lecture seule : pas d'action ; l'ancienne adresse est retirée.
	if status, env := e.call("POST", actions, e.token(apikey.ScopeHostRead), `{"action":"restart"}`); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
		t.Fatalf("%d %s", status, env["error"])
	}
	if status, _ := e.call("POST", "/api/v1/system/services/nginx/restart", e.admin, ""); status != 404 {
		t.Fatalf("ancienne adresse : %d", status)
	}
	if countEvents(e, "SERVICE_RESTART") != 0 || len(e.panelEvents("SERVICE_RESTART")) != 1 || countEvents(e, "SERVICE_RELOAD") != 1 {
		t.Fatalf("audit : %v %v", e.panelEvents("SERVICE_RESTART"), e.panelEvents("SERVICE_RELOAD"))
	}
}

// Mesures : dernière minute écrite par w3paneld et séries du tableau de bord.
func TestHostMetrics(t *testing.T) {
	e := newEnv(t)
	var m Metrics
	e.data("GET", "/api/v1/host/metrics", e.admin, "", 200, &m)
	if m.MeasuredAt != nil || m.CPU != nil || len(m.Disks) != 0 {
		t.Fatalf("sans mesure : %+v", m)
	}
	now := e.deps.Now().UTC().Truncate(60e9).Format("2006-01-02 15:04:05")
	e.panel.Exec(`INSERT INTO instance_cpu (created_at, value) VALUES (?, 12)`, now)
	e.panel.Exec(`INSERT INTO instance_memory (created_at, value) VALUES (?, 40)`, now)
	e.panel.Exec(`INSERT INTO instance_disk_usage (created_at, disk, value) VALUES (?, '/', 55)`, now)
	e.panel.Exec(`INSERT INTO instance_load_average (created_at, period, value) VALUES (?, 5, '0.75')`, now)
	e.data("GET", "/api/v1/host/metrics?timeRange=2", e.token(apikey.ScopeHostRead), "", 200, &m)
	if m.MeasuredAt == nil || m.CPU == nil || *m.CPU != 12 || *m.Memory != 40 || m.Disks["/"] != 55 || m.Load["5"] != 0.75 || len(m.Series.Categories) != 7 {
		t.Fatalf("%+v", m)
	}
}

// L136 : journal systemd d'un service de la liste fermée, lignes bornées, portée host:read.
func TestHostLogs(t *testing.T) {
	e := newEnv(t)
	var units []string
	e.data("GET", "/api/v1/host/logs", e.token(apikey.ScopeHostRead), "", 200, &units)
	if len(units) < 6 || units[0] != "w3panel" || units[len(units)-1] != "redis-server" || slices.Contains(units, "varnish") || !slices.Contains(units, "proftpd") || !slices.Contains(units, "nginx") {
		t.Fatalf("%v", units)
	}
	e.fake.Responses = map[string]system.FakeResponse{"journal de nginx": {Result: system.Result{Stdout: []byte("2026-11-14T10:00:00+0000 h nginx[1]: a\n2026-11-14T10:00:01+0000 h nginx[1]: b\n")}}}
	before := len(e.fake.Snapshot())
	var log SystemLog
	e.data("GET", "/api/v1/host/logs/nginx?lines=50", e.token(apikey.ScopeHostRead), "", 200, &log)
	if log.Unit != "nginx" || len(log.Lines) != 2 || !strings.HasSuffix(log.Lines[1], ": b") {
		t.Fatalf("%+v", log)
	}
	calls := e.fake.Snapshot()[before:]
	if len(calls) != 1 || calls[0].Program != system.ProgJournal || calls[0].As != system.AsRoot || strings.Join(calls[0].Args, " ") != "nginx 50" {
		t.Fatalf("%+v", calls)
	}
	for path, want := range map[string]int{
		"/api/v1/host/logs/sshd":             404,
		"/api/v1/host/logs/nginx?lines=0":    422,
		"/api/v1/host/logs/nginx?lines=1001": 422,
		"/api/v1/host/logs/nginx?lines=x":    422,
	} {
		if status, _ := e.call("GET", path, e.admin, ""); status != want {
			t.Errorf("%s : %d, attendu %d", path, status, want)
		}
	}
	if status, _ := e.call("GET", "/api/v1/host/logs/nginx", e.token(apikey.ScopeSitesRead), ""); status != 403 {
		t.Fatalf("portée : %d", status)
	}
}

// Protections du panneau : lecture, puis authentification HTTP activée et retirée par PATCH.
func TestHostSecurity(t *testing.T) {
	e := newEnv(t)
	e.deps.Services.Host.BasicAuthFile = filepath.Join(t.TempDir(), "credentials")
	e.deps.Services.Host.BcryptCost = 4
	e.deps.Cfg.API.AllowedIPs = []string{"203.0.113.0/24"}
	e.panel.Exec(`INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
		VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'ada', 'A', 'B', 'ada@example.test', 'x', 'ROLE_ADMIN', 1, 'SECRETADA', 1),
		       (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'bob', 'A', 'B', 'bob@example.test', 'x', 'ROLE_ADMIN', 0, 'SECRETBOB', 1)`)
	var st HostSecurity
	e.data("GET", "/api/v1/host/security", e.token(apikey.ScopeHostRead), "", 200, &st)
	if st.BasicAuth || st.FirewallRules == 0 || st.Users != 2 || st.UsersWithMFA != 1 || strings.Join(st.APIAllowedIPs, ",") != "203.0.113.0/24" {
		t.Fatalf("%+v", st)
	}
	path := "/api/v1/host/security"
	before := len(e.fake.Snapshot())
	// Rien à modifier, identifiants refusés, identifiants donnés pour retirer : 422, aucune commande.
	for body, field := range map[string]string{
		`{}`: "basicAuth",
		`{"basicAuth":{"enabled":true,"userName":"","password":"x"}}`:               "basicAuth.userName",
		`{"basicAuth":{"enabled":false,"userName":"guard","password":"G00d-pass"}}`: "basicAuth",
	} {
		if status, env := e.call("PATCH", path, e.admin, body); status != 422 || len(errFields(env)[field]) == 0 {
			t.Errorf("%s : %d %s", body, status, env["error"])
		}
	}
	if n := len(e.fake.Snapshot()) - before; n != 0 {
		t.Fatalf("%d commandes pour des saisies refusées", n)
	}
	if status, env := e.call("PATCH", path, e.token(apikey.ScopeHostRead), `{"basicAuth":{"enabled":false}}`); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
		t.Fatalf("%d %s", status, env["error"])
	}
	e.data("PATCH", path, e.token(apikey.ScopeHostWrite), `{"basicAuth":{"enabled":true,"userName":"guard","password":"G00d-password"}}`, 200, &st)
	if !strings.Contains(cmdLines(e.fake, before), "credentials") || len(e.panelEvents("ADMIN_BASIC_AUTH_ENABLE")) != 1 || st.Users != 2 {
		t.Fatalf("activation : %+v\n%s", st, cmdLines(e.fake, before))
	}
	e.data("PATCH", path, e.admin, `{"basicAuth":{"enabled":false}}`, 200, &st)
	if countEvents(e, "ADMIN_BASIC_AUTH_DISABLE") != 1 || st.BasicAuth {
		t.Fatalf("retrait non inscrit, ou encore active : %+v", st)
	}
	for _, old := range []string{"/api/v1/security/basic-auth/enable", "/api/v1/security/basic-auth/disable", "/api/v1/security/cloudflare/ips/update"} {
		if status, _ := e.call("POST", old, e.admin, `{}`); status != 404 {
			t.Errorf("%s : %d", old, status)
		}
	}
}

// Plages de Cloudflare (audit de l'API, API-8) : lecture de la liste enregistrée, puis mise à
// jour depuis les listes publiées (serveur simulé), nginx contrôlé et rechargé, audit.
func TestHostCloudflareIPs(t *testing.T) {
	e := newEnv(t)
	cf := e.deps.Services.Cloudflare
	cf.File = filepath.Join(t.TempDir(), "ips")
	lists := map[string]string{"/ips-v4": "173.245.48.0/20\n103.21.244.0/22\n", "/ips-v6": "2400:cb00::/32\n"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(lists[r.URL.Path])) }))
	defer srv.Close()
	cf.URLs, cf.HTTP = []string{srv.URL + "/ips-v4", srv.URL + "/ips-v6"}, srv.Client()
	path := "/api/v1/host/security/cloudflare-ips"
	var ips CloudflareIPs
	e.data("GET", path, e.token(apikey.ScopeHostRead), "", 200, &ips)
	if ips.IPv4 != 0 || ips.IPv6 != 0 || ips.Ranges == nil || len(ips.Ranges) != 0 || ips.UpdatedAt != nil || ips.Changed != nil {
		t.Fatalf("avant tout téléchargement : %+v", ips)
	}
	// Mise à jour par POST …/actions (AX-41) ; l'ancien PUT n'existe plus, action inconnue : 422.
	if status, env := e.call("POST", path+"/actions", e.token(apikey.ScopeHostRead), `{"action":"refresh"}`); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
		t.Fatalf("%d %s", status, env["error"])
	}
	if status, _ := e.call("PUT", path, e.admin, ""); status != 405 {
		t.Fatalf("ancien PUT : %d", status)
	}
	if status, env := e.call("POST", path+"/actions", e.admin, `{"action":"update"}`); status != 422 || errCode(env) != "UNKNOWN_ACTION" {
		t.Fatalf("action inconnue : %d %s", status, env["error"])
	}
	before := len(e.fake.Snapshot())
	e.data("POST", path+"/actions", e.token(apikey.ScopeHostWrite), `{"action":"refresh"}`, 200, &ips)
	cmds := cmdLines(e.fake, before)
	if ips.Changed == nil || !*ips.Changed || !strings.Contains(cmds, "nginx test") || !strings.Contains(cmds, "service reload nginx") {
		t.Fatalf("mise à jour : %+v\n%s", ips, cmds)
	}
	// Lecture de la liste enregistrée (l'exécuteur simulé n'écrit pas le fichier : posé ici).
	os.WriteFile(cf.File, []byte("allow 173.245.48.0/20;\nallow 103.21.244.0/22;\nallow 2400:cb00::/32;\ndeny all;"), 0o644)
	var stored CloudflareIPs
	e.data("GET", path, e.admin, "", 200, &stored)
	if stored.IPv4 != 2 || stored.IPv6 != 1 || strings.Join(stored.Ranges, ",") != "173.245.48.0/20,103.21.244.0/22,2400:cb00::/32" || stored.UpdatedAt == nil || stored.Changed != nil {
		t.Fatalf("liste enregistrée : %+v", stored)
	}
	if ev := e.panelEvents("API_CLOUDFLARE_IPS_UPDATE"); len(ev) != 1 || !strings.Contains(ev[0], `"changed":true`) {
		t.Fatalf("audit : %v", ev)
	}
	// Liste vide chez Cloudflare : tout ou rien, erreur, rien d'inscrit de plus.
	lists["/ips-v6"] = ""
	if status, _ := e.call("POST", path+"/actions", e.admin, `{"action":"refresh"}`); status != 500 {
		t.Fatalf("liste vide acceptée : %d", status)
	}
	if len(e.panelEvents("API_CLOUDFLARE_IPS_UPDATE")) != 1 {
		t.Fatal("mise à jour refusée inscrite à l'audit")
	}
}

// Sauvegarde de tous les sites : POST /host/backups, sans corps ; le type databases est retiré.
func TestHostBackupsRun(t *testing.T) {
	e := newEnv(t)
	if status, env := e.call("POST", "/api/v1/host/backups", e.token(apikey.ScopeHostRead), ""); status != 403 || errCode(env) != "INSUFFICIENT_SCOPE" {
		t.Fatalf("%d %s", status, env["error"])
	}
	var j jobs.Job
	e.data("POST", "/api/v1/host/backups", e.token(apikey.ScopeHostWrite, apikey.ScopeJobsRead), "", 202, &j)
	if j.Kind != "backup.remote" || j.Target != "all" {
		t.Fatalf("%+v", j)
	}
	if done := e.waitJob(j.ID); done.Status != jobs.Completed {
		t.Fatalf("sauvegarde distante non configurée : %+v %+v", done, done.Error)
	}
	if status, _ := e.call("POST", "/api/v1/backups", e.admin, `{"type":"databases"}`); status != 404 {
		t.Fatalf("ancienne adresse : %d", status)
	}
}

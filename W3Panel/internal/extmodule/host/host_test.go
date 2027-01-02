package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"w3panel/internal/account"
	"w3panel/internal/databases"
	"w3panel/internal/extmanage"
	"w3panel/internal/extmodule"
	"w3panel/internal/lifecycle"
	"w3panel/internal/secret"
	"w3panel/internal/site"
	"w3panel/internal/sitecreate"
	"w3panel/internal/siteops"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

const manifest = `{"manifest_version":1,"id":"demo","name":"Demo","description":{"en":"Demo."},"version":"1.0.0","min_w3panel_version":"0.50.0",
"architecture":["amd64"],"protocol":{"min":1,"max":1},"ui":{"min":1,"max":1},"entrypoint":"bin/demo","permissions":["sites.create"],"vhost_templates":["Generic"]}`

type world struct {
	*Host
	t      *testing.T
	socket string
	peer   atomic.Value // Peer de la prochaine connexion
	now    atomic.Int64
	dead   atomic.Bool
	lock   string // verrou des créations
	// delErr : la suppression d'un site échoue ; deleted : sites supprimés.
	delErr  atomic.Bool
	deleted atomic.Int32
}

func setup(t *testing.T) *world {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, socket: filepath.Join(t.TempDir(), "s")}
	w.now.Store(time.Now().Unix())
	w.lock = filepath.Join(t.TempDir(), "create.lock")
	now := func() time.Time { return time.Unix(w.now.Load(), 0).UTC() }
	w.peer.Store(Peer{"demo", 100})

	php, res, root := t.TempDir(), t.TempDir(), t.TempDir()
	write := func(path, content string) {
		if err := errors.Join(os.MkdirAll(filepath.Dir(path), 0o755), os.WriteFile(path, []byte(content), 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	write(php+"/8.3/fpm/pool.d/www.conf", "[www]\nlisten = 127.0.0.1:9000\n")
	write(res+"/nginx/vhost_template/redirect", "server { {{redirect_server_name}} }\n")
	write(res+"/etc/logrotate/template", "/home/{{user}}/logs/*.log {}")
	write(root+extmodule.CurrentLink("demo")+"/module.json", manifest)
	exec := func(q string, args ...any) {
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT OR IGNORE INTO vhost_template (created_at, updated_at, name, template, type) VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'Generic', 'server { {{server_name}} }', 1)`)
	perms, _ := json.Marshal([]string{"server.read", "clients.read", "net.fetch", "sites.create", "audit.write"})
	exec(`INSERT INTO w3panel_extmodule (id, name, version, permissions, fetch_hosts, installed_at, updated_at) VALUES ('demo', 'Demo', '1.0.0', ?, '["api.example.com"]', '2026-12-24 00:00:00', '2026-12-24 00:00:00')`, string(perms))
	for id, u := range map[int]string{1: account.RoleAdmin, 2: account.RoleSiteManager, 3: account.RoleUser} {
		exec(`INSERT INTO user (id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status) VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, 'a', 'b', ?, 'x', ?, 0, ?, 1)`,
			id, strings.ToLower(u), strings.ToLower(u)+"@a.test", u, u)
	}
	fake := &system.Fake{}
	cipher, _ := secret.New([]byte("app-secret"))
	ops := &siteops.Ops{DB: db, Run: fake, VhostDir: t.TempDir(), PHPRoot: php, Now: now, Cipher: cipher}
	w.Host = &Host{DB: db, Cipher: cipher, Tasks: lifecycle.New(), Now: now, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), HTTP: FetchClient(),
		Modules: &extmanage.Manager{DB: db, Now: now, FSRoot: root},
		Creator: func() *sitecreate.Creator {
			return &sitecreate.Creator{Ops: ops, ResourcesDir: res, KeyBits: 1024, LockFile: w.lock, LookupUser: func(string) bool { return false }, SystemFileDirs: []string{t.TempDir()}}
		},
		DeleteSite: func(ctx context.Context, s *site.Site) error {
			if w.delErr.Load() {
				return errors.New("suppression impossible")
			}
			w.deleted.Add(1)
			return ops.DeleteSite(ctx, s, func(context.Context) error { return nil })
		},
		Server:     func(context.Context) ServerInfo { return ServerInfo{Hostname: "h", Version: "1"} },
		PHP:        func(context.Context) ([]PHPVersion, error) { return nil, nil },
		SQLServers: func(context.Context) ([]databases.ServerRow, error) { return nil, nil },
		Translate:  func(_, m string) string { return "tr:" + m },
		PeerOf:     func(net.Conn) (Peer, error) { return w.peer.Load().(Peer), nil },
		Alive:      func(int) bool { return !w.dead.Load() },
	}
	ln, err := Listen(w.socket)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- w.Run(ctx, ln) }()
	t.Cleanup(func() { cancel(); <-done; w.Tasks.Drain(5*time.Second, time.Second) })
	return w
}

// call appelle le socket comme un module ; headers : « Nom: valeur ».
func (w *world) call(method, path, body string, headers ...string) (int, map[string]any) {
	w.t.Helper()
	req, _ := http.NewRequest(method, "http://core"+path, strings.NewReader(body))
	req.Header.Set("W3P-Protocol", "1")
	for _, h := range headers {
		k, v, _ := strings.Cut(h, ": ")
		req.Header.Set(k, v)
	}
	c := http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", w.socket)
	}}}
	resp, err := c.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	out := map[string]any{}
	if bytes.HasPrefix(b, []byte("{")) {
		if err := json.Unmarshal(b, &out); err != nil {
			w.t.Fatalf("%s %s : %s", method, path, b)
		}
	}
	return resp.StatusCode, out
}

func code(out map[string]any) string {
	e, _ := out["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

// begin : requête en cours de l'utilisateur id.
func (w *world) begin(reqID string, user int64, action bool) func() {
	role := map[int64]string{1: account.RoleAdmin, 2: account.RoleSiteManager, 3: account.RoleUser}[user]
	return w.Begin(reqID, Request{Module: "demo", User: &account.User{ID: user, UserName: strings.ToLower(role), Role: role}, Locale: "fr", Action: action, IP: "192.0.2.1"})
}

func (w *world) open(user int64) string {
	w.t.Helper()
	defer w.begin("r1", user, true)()
	st, out := w.call("POST", "/v1/jobs", `{"name":"site.create","label":"a.test"}`, "W3P-Request-Id: r1")
	id, _ := out["id"].(string)
	if st != 200 || !strings.HasPrefix(id, "j_") {
		w.t.Fatalf("ouverture : %d %v", st, out)
	}
	return id
}

const newSite = `{"domainName":"www.demo.test","siteUser":"demosite","phpVersion":"8.3","vhostTemplate":"Generic"}`

func (w *world) createSite(job string) {
	w.t.Helper()
	if st, out := w.call("POST", "/v1/sites", newSite, "W3P-Job-Id: "+job); st != 200 || out["siteUser"] != "demosite" || out["home"] != "/home/demosite" {
		w.t.Fatalf("création : %d %v", st, out)
	}
}

func (w *world) count(q string, args ...any) (n int) {
	w.t.Helper()
	if err := w.DB.QueryRow(q, args...).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

func (w *world) view(job string) *JobView {
	w.t.Helper()
	v, err := w.Job(context.Background(), "demo", job, 1)
	if err != nil || v == nil {
		w.t.Fatalf("tâche %s : %v %v", job, v, err)
	}
	return v
}

// waitState attend la fin du retrait, fait en arrière-plan.
func (w *world) waitState(job, state string) *JobView {
	w.t.Helper()
	for i := 0; i < 500; i++ {
		if v := w.view(job); v.State == state {
			return v
		}
		time.Sleep(10 * time.Millisecond)
	}
	w.t.Fatalf("tâche %s : %+v, %s attendu", job, w.view(job), state)
	return nil
}

// Identité : le vrai contrôle (SO_PEERCRED) coupe tout compte qui n'est pas celui d'un module.
func TestPeerRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s")
	ln, err := Listen(path)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o666 {
		t.Errorf("droits du socket : %v", st.Mode())
	}
	defer ln.Close()
	go peerListener{ln, peerOf}.Accept()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("connexion d'un compte étranger gardée : %d %v", n, err)
	}
	if _, err := Listen(path); err != nil { // socket resté d'un arrêt brutal
		t.Errorf("socket resté : %v", err)
	}
	plain := filepath.Join(t.TempDir(), "f")
	os.WriteFile(plain, nil, 0o600)
	if _, err := Listen(plain); err == nil {
		t.Error("fichier ordinaire remplacé par le socket")
	}
	if !alive(os.Getpid()) || alive(1<<22+1) || !alive(1) {
		t.Error("présence d'un processus")
	}
}

func TestRefusals(t *testing.T) {
	w := setup(t)
	defer w.begin("page", 1, false)()
	defer w.begin("manager", 2, true)()
	defer w.begin("client", 3, true)()
	defer w.Begin("other", Request{Module: "autre", User: &account.User{ID: 1, Role: account.RoleAdmin}, Action: true})()
	for _, c := range []struct {
		name, method, path, body, header string
		status                           int
		code                             string
	}{
		{"protocole", "GET", "/v1/server", "", "W3P-Protocol: 2", 400, codeProtocol},
		{"adresse", "GET", "/v1/ailleurs", "", "X: y", 404, codeNotFound},
		{"permission absente", "GET", "/v1/php", "", "X: y", 403, codeDenied},
		{"clients sans requête", "GET", "/v1/clients", "", "X: y", 403, codeDenied},
		{"clients par un gestionnaire", "GET", "/v1/clients", "", "W3P-Request-Id: manager", 403, codeDenied},
		{"tâche sans requête", "POST", "/v1/jobs", `{"name":"a"}`, "X: y", 403, codeDenied},
		{"tâche depuis une page", "POST", "/v1/jobs", `{"name":"a"}`, "W3P-Request-Id: page", 403, codeDenied},
		{"tâche d'un client", "POST", "/v1/jobs", `{"name":"a"}`, "W3P-Request-Id: client", 403, codeDenied},
		{"requête d'un autre module", "POST", "/v1/jobs", `{"name":"a"}`, "W3P-Request-Id: other", 403, codeDenied},
		{"nom de tâche", "POST", "/v1/jobs", `{"name":"A b"}`, "W3P-Request-Id: manager", 400, codeInvalid},
		{"corps", "POST", "/v1/jobs", `{`, "W3P-Request-Id: manager", 400, codeInvalid},
		{"site sans tâche", "POST", "/v1/sites", newSite, "X: y", 409, codeJobRequired},
		{"contrôle sans requête", "POST", "/v1/sites/check", newSite, "X: y", 403, codeDenied},
		{"contrôle depuis une page", "POST", "/v1/sites/check", newSite, "W3P-Request-Id: page", 403, codeDenied},
		{"contrôle par un client", "POST", "/v1/sites/check", newSite, "W3P-Request-Id: client", 403, codeDenied},
		{"contrôle, modèle hors du manifeste", "POST", "/v1/sites/check", strings.Replace(newSite, "Generic", "WordPress", 1), "W3P-Request-Id: manager", 403, codeDenied},
		{"site, tâche inconnue", "POST", "/v1/sites", newSite, "W3P-Job-Id: j_x", 409, codeJobRequired},
		{"hôte", "POST", "/v1/fetch", `{"url":"https://evil.example.com/"}`, "X: y", 403, codeHost},
		{"hôte, compte", "POST", "/v1/fetch", `{"url":"https://api.example.com@evil.test/"}`, "X: y", 400, codeInvalid},
		{"http", "POST", "/v1/fetch", `{"url":"http://api.example.com/"}`, "X: y", 400, codeInvalid},
		{"port", "POST", "/v1/fetch", `{"url":"https://api.example.com:8443/"}`, "X: y", 400, codeInvalid},
		{"audit sans requête", "POST", "/v1/audit", `{"name":"X"}`, "X: y", 403, codeDenied},
	} {
		if st, out := w.call(c.method, c.path, c.body, c.header); st != c.status || code(out) != c.code {
			t.Errorf("%s : %d %v", c.name, st, out)
		}
	}
	if st, _ := w.call("GET", "/v1/clients", "", "W3P-Request-Id: page"); st != 200 {
		t.Errorf("clients par un administrateur : %d", st)
	}
	if st, _ := w.call("POST", "/v1/audit", `{"name":"HELLO","data":{"a":1}}`, "W3P-Request-Id: manager"); st != 200 || w.count(`SELECT COUNT(*) FROM event WHERE event_name = 'EXT_DEMO_HELLO'`) != 1 {
		t.Errorf("audit : %d", st)
	}
	w.DB.Exec(`UPDATE w3panel_extmodule SET enabled = 0`)
	if st, out := w.call("GET", "/v1/server", ""); st != 403 || code(out) != codeDenied {
		t.Errorf("module désactivé : %d %v", st, out)
	}
}

func TestRateLimit(t *testing.T) {
	h := &Host{}
	last := true
	for i := 0; i < 3*callsPerSec; i++ { // deux fenêtres d'une seconde au plus
		last = h.allow("demo")
	}
	if last || !h.allow("autre") {
		t.Error("limite par module")
	}
}

// Tâche réussie : site gardé, secret chiffré en base, rendu une fois et à son auteur seulement.
func TestJobDone(t *testing.T) {
	w := setup(t)
	job := w.open(1)
	w.createSite(job)
	if st, _ := w.call("POST", "/v1/jobs/"+job+"/progress", `{"step":1,"steps":3,"text":"Étape"}`); st != 200 {
		t.Fatalf("avancement : %d", st)
	}
	if v := w.view(job); v.State != StateRunning || v.Step != 1 || v.Text != "Étape" {
		t.Errorf("en cours : %+v", v)
	}
	if st, out := w.call("POST", "/v1/jobs/"+job+"/finish", `{"result":{"url":"https://x"},"secrets":{"password":"s3cret","other":"b"}}`); st != 200 {
		t.Fatalf("fin : %d %v", st, out)
	}
	if v := w.view(job); v.State != StateDone || w.count(`SELECT COUNT(*) FROM w3panel_extmodule_site WHERE site_id IS NOT NULL`) != 1 {
		t.Errorf("fini : %+v", v)
	}
	if w.count(`SELECT COUNT(*) FROM w3panel_extmodule_job WHERE secrets LIKE '%s3cret%' OR result LIKE '%s3cret%'`)+w.count(`SELECT COUNT(*) FROM event WHERE event_data LIKE '%s3cret%'`) != 0 {
		t.Error("secret en clair en base")
	}
	ctx := context.Background()
	if v, _ := w.Job(ctx, "demo", job, 2); v != nil {
		t.Error("tâche vue par un autre compte")
	}
	if _, ok, _ := w.TakeSecret(ctx, "demo", job, "password", 2); ok {
		t.Error("secret rendu à un autre compte")
	}
	if s, ok, err := w.TakeSecret(ctx, "demo", job, "password", 1); s != "s3cret" || !ok || err != nil {
		t.Errorf("secret : %q %v %v", s, ok, err)
	}
	if _, ok, _ := w.TakeSecret(ctx, "demo", job, "password", 1); ok {
		t.Error("secret rendu deux fois")
	}
	// Tâche finie : plus aucun appel ; le second secret, jamais lu, est effacé après 24 h.
	if st, out := w.call("POST", "/v1/sites", newSite, "W3P-Job-Id: "+job); code(out) != codeJobRequired {
		t.Errorf("appel après la fin : %d %v", st, out)
	}
	w.now.Add(int64((SecretTTL + time.Minute).Seconds()))
	if _, ok, _ := w.TakeSecret(ctx, "demo", job, "other", 1); ok {
		t.Error("secret expiré rendu")
	}
	w.sweep(ctx)
	if w.count(`SELECT COUNT(*) FROM w3panel_extmodule_job WHERE secrets IS NOT NULL`) != 0 || w.deleted.Load() != 0 {
		t.Error("secret expiré gardé, ou site supprimé")
	}
}

// Contrôle avant la tâche : mêmes refus que la création, et rien de créé.
func TestCheckSite(t *testing.T) {
	w := setup(t)
	defer w.begin("r", 2, true)()
	check := func(body string) map[string]any {
		t.Helper()
		st, out := w.call("POST", "/v1/sites/check", body, "W3P-Request-Id: r")
		if st != 200 {
			t.Fatalf("contrôle : %d %v", st, out)
		}
		return out["fields"].(map[string]any)
	}
	if f := check(newSite); len(f) != 0 {
		t.Errorf("site permis : %v", f)
	}
	if w.count(`SELECT (SELECT COUNT(*) FROM site) + (SELECT COUNT(*) FROM w3panel_extmodule_job) + (SELECT COUNT(*) FROM w3panel_extmodule_site)`) != 0 {
		t.Error("le contrôle a créé quelque chose")
	}
	job := w.open(1)
	w.createSite(job)
	if f := check(newSite); f["domainName"].([]any)[0] != "tr:This value already exists." || f["siteUser"] == nil {
		t.Errorf("domaine et compte pris : %v", f)
	}
	if f := check(strings.Replace(newSite, "8.3", "5.6", 1)); f["phpVersion"] == nil {
		t.Errorf("version de PHP : %v", f)
	}
}

// Échec annoncé par le module : site retiré, et lui seul.
func TestJobFailedUndone(t *testing.T) {
	w := setup(t)
	first := w.open(1)
	w.createSite(first)
	w.call("POST", "/v1/jobs/"+first+"/finish", `{}`)
	job := w.open(1)
	if st, out := w.call("POST", "/v1/sites", newSite, "W3P-Job-Id: "+job); st != 422 || code(out) != codeInvalid ||
		out["error"].(map[string]any)["fields"].(map[string]any)["domainName"].([]any)[0] != "tr:This value already exists." {
		t.Errorf("domaine pris : %d %v", st, out)
	}
	other := strings.NewReplacer("www.demo", "www.second", "demosite", "secondsite").Replace(newSite)
	if st, out := w.call("POST", "/v1/sites", strings.Replace(other, "Generic", "WordPress", 1), "W3P-Job-Id: "+job); st != 403 {
		t.Errorf("modèle hors du manifeste : %d %v", st, out)
	}
	if st, out := w.call("POST", "/v1/sites", other, "W3P-Job-Id: "+job); st != 200 {
		t.Fatalf("création : %d %v", st, out)
	}
	if st, _ := w.call("POST", "/v1/jobs/"+job+"/finish", `{"error":{"code":"ON_PURPOSE","text":"Raté"}}`); st != 200 {
		t.Fatalf("échec : %d", st)
	}
	if v := w.waitState(job, StateFailed); v.Text != "Raté" || v.Code != "ON_PURPOSE" || v.UndoFailed {
		t.Errorf("échec : %+v", v)
	}
	if w.count(`SELECT COUNT(*) FROM site`) != 1 || w.count(`SELECT COUNT(*) FROM site WHERE domain_name = 'www.demo.test'`) != 1 || w.count(`SELECT COUNT(*) FROM w3panel_extmodule_site`) != 1 {
		t.Error("mauvais site retiré")
	}
}

// Même site demandé deux fois (ARC2-136) : pendant que la création du module attend le verrou, une
// autre le crée. Celle du module est refusée avec les champs pris, et l'échec de sa tâche ne
// retire pas le site de l'autre.
func TestSiteTakenWhileWaiting(t *testing.T) {
	w := setup(t)
	job := w.open(1)
	unlock, err := system.LockFile(context.Background(), w.lock, true, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	type answer struct {
		status int
		out    map[string]any
	}
	got := make(chan answer, 1)
	go func() {
		st, out := w.call("POST", "/v1/sites", newSite, "W3P-Job-Id: "+job)
		got <- answer{st, out}
	}()
	for end := time.Now().Add(10 * time.Second); w.count(`SELECT COUNT(*) FROM w3panel_extmodule_site`) == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("création jamais commencée")
		}
	}
	// L'autre création, qui tient le verrou.
	cr := w.Creator()
	cr.LockFile = ""
	if _, err := cr.Create(context.Background(), &sitecreate.Request{Type: site.TypePHP, DomainName: "www.demo.test", SiteUser: "demosite", PHPVersion: "8.3", Application: "Generic"}); err != nil {
		t.Fatal(err)
	}
	unlock()
	a := <-got
	e, _ := a.out["error"].(map[string]any)
	f, _ := e["fields"].(map[string]any)
	if a.status != 422 || code(a.out) != codeInvalid || f["domainName"] == nil || f["siteUser"] == nil {
		t.Errorf("site pris : %d %v", a.status, a.out)
	}
	if n := w.count(`SELECT COUNT(*) FROM w3panel_extmodule_site`); n != 0 {
		t.Errorf("%d inscription gardée", n)
	}
	w.call("POST", "/v1/jobs/"+job+"/finish", `{"error":{"code":"X","text":"Raté"}}`)
	w.waitState(job, StateFailed)
	if w.count(`SELECT COUNT(*) FROM site WHERE domain_name = 'www.demo.test'`) != 1 || w.deleted.Load() != 0 {
		t.Error("le site de l'autre création a été retiré")
	}
}

// Durée dépassée, module arrêté, droits retirés, autre processus du module.
func TestJobLost(t *testing.T) {
	w := setup(t)
	job := w.open(1)
	w.createSite(job)
	w.peer.Store(Peer{"demo", 200})
	if _, out := w.call("POST", "/v1/jobs/"+job+"/finish", `{}`); code(out) != codeJobRequired {
		t.Errorf("autre processus : %v", out)
	}
	w.peer.Store(Peer{"autre", 100})
	if _, out := w.call("POST", "/v1/jobs/"+job+"/finish", `{}`); code(out) != codeDenied {
		t.Errorf("autre module : %v", out)
	}
	w.peer.Store(Peer{"demo", 100})
	w.DB.Exec(`UPDATE user SET role = ? WHERE id = 1`, account.RoleUser)
	if _, out := w.call("POST", "/v1/sites", newSite, "W3P-Job-Id: "+job); code(out) != codeDenied {
		t.Errorf("droits retirés : %v", out)
	}
	w.DB.Exec(`UPDATE user SET role = ? WHERE id = 1`, account.RoleAdmin)
	w.dead.Store(true)
	w.sweep(context.Background())
	if v := w.waitState(job, StateFailed); v.Code != FailStopped || w.count(`SELECT COUNT(*) FROM site`) != 0 {
		t.Errorf("module arrêté : %+v", v)
	}
	w.dead.Store(false)
	job = w.open(1)
	w.createSite(job)
	w.now.Add(int64(JobTimeout.Seconds()))
	w.sweep(context.Background())
	if v := w.waitState(job, StateFailed); v.Code != FailExpired || w.count(`SELECT COUNT(*) FROM site`) != 0 {
		t.Errorf("durée dépassée : %+v", v)
	}
}

// Redémarrage du panneau : tâche en échec, site retiré, même si l'arrêt a précédé la note de son
// identifiant ; un retrait impossible est réessayé une fois, puis laissé à un administrateur.
func TestRecover(t *testing.T) {
	w := setup(t)
	ctx := context.Background()
	job := w.open(1)
	w.createSite(job)
	w.DB.Exec(`UPDATE w3panel_extmodule_site SET site_id = NULL`)
	w.delErr.Store(true)
	restart := func() {
		w.mu.Lock()
		w.live = nil
		w.mu.Unlock()
		if err := w.recover(ctx); err != nil {
			t.Fatal(err)
		}
	}
	undo := func() (s string) {
		w.DB.QueryRow(`SELECT undo FROM w3panel_extmodule_job WHERE id = ?`, job).Scan(&s)
		return s
	}
	restart()
	if v := w.waitState(job, StateFailed); v.Code != FailRestarted || !v.UndoFailed || undo() != undoFailed {
		t.Errorf("retrait impossible : %+v %q", v, undo())
	}
	if w.count(`SELECT COUNT(*) FROM notification`) != 1 {
		t.Error("administrateur non prévenu")
	}
	restart()
	for i := 0; i < 500 && undo() == undoFailed; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if undo() != undoAbandoned {
		t.Errorf("second échec : %q", undo())
	}
	w.delErr.Store(false)
	restart()
	time.Sleep(50 * time.Millisecond)
	if w.deleted.Load() != 0 {
		t.Error("troisième essai")
	}
	// Retrait possible dès le premier redémarrage.
	w.DB.Exec(`UPDATE w3panel_extmodule_job SET state = 'running', undo = ''`)
	restart()
	w.waitState(job, StateFailed)
	if w.count(`SELECT COUNT(*) FROM site`) != 0 || w.count(`SELECT COUNT(*) FROM w3panel_extmodule_site`) != 0 {
		t.Error("site resté après le redémarrage")
	}
	// Un échec inscrit par tâche perdue (deux ici), pas par nouvel essai de retrait.
	if n := w.count(`SELECT COUNT(*) FROM event WHERE event_name = 'EXTMODULE_JOB_FAILED'`); n != 2 {
		t.Errorf("%d échecs au journal d'audit, attendu 2", n)
	}
}

// Un site plus ancien du même nom n'est jamais pris pour celui de la tâche.
func TestUndoKeepsOlderSite(t *testing.T) {
	w := setup(t)
	job := w.open(1)
	w.createSite(job)
	w.DB.Exec(`UPDATE w3panel_extmodule_site SET site_id = NULL`)
	w.DB.Exec(`UPDATE site SET created_at = '2020-01-01 00:00:00'`)
	w.call("POST", "/v1/jobs/"+job+"/finish", `{"error":{"code":"X","text":""}}`)
	w.waitState(job, StateFailed)
	if w.count(`SELECT COUNT(*) FROM site`) != 1 {
		t.Error("site plus ancien retiré")
	}
}

package console

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/websocket"

	"w3panel/internal/account"
	"w3panel/internal/auth"
	"w3panel/internal/module"
	"w3panel/internal/panel"
	"w3panel/internal/session"
	"w3panel/internal/store"
	"w3panel/internal/system"
	"w3panel/internal/view"
	"w3panel/internal/web"
)

// testSystem : exécuteur du panneau des essais. « w3panel-root module console open … » est
// remplacé par bash dans le terminal (sans root ni systemd) ; les autres opérations root du
// module (stop) passent par l'aiguillage réel de w3panel-root.
type testSystem struct {
	reg  *module.Registry
	host fakeHost
	mu   sync.Mutex
	open [][]string
	stop [][]string
}

func (s *testSystem) Run(_ context.Context, c system.Cmd) (system.Result, error) {
	if c.Program != system.ProgRoot || c.As != system.AsRoot || len(c.Args) < 3 || c.Args[0] != "module" {
		return system.Result{}, system.ErrNotAllowed
	}
	s.mu.Lock()
	s.stop = append(s.stop, c.Args[3:])
	s.mu.Unlock()
	code, err := module.RootDispatch(s.reg, s.host, c.Args[1:], nil, io.Discard, io.Discard)
	if err != nil || code != 0 {
		return system.Result{Code: code}, &system.Error{Name: c.Name, Code: code, Err: err}
	}
	return system.Result{}, nil
}

func (s *testSystem) Command(c system.Cmd) (*exec.Cmd, error) {
	if c.Program != system.ProgRoot || c.As != system.AsRoot || strings.Join(c.Args[:3], " ") != "module console open" {
		return nil, system.ErrNotAllowed
	}
	s.mu.Lock()
	s.open = append(s.open, c.Args[3:])
	s.mu.Unlock()
	cmd := exec.Command("/bin/bash", "--norc", "--noprofile", "-i")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "PS1=$ ", "TERM=dumb", "HOME=" + s.host.acct.Home}
	cmd.Dir = s.host.acct.Home
	return cmd, nil
}

type env struct {
	t    *testing.T
	srv  *httptest.Server
	c    *http.Client
	db   *store.DB
	sys  *testSystem
	mod  *Module
	site int64
}

const domain = "www.example.test"

func setup(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	v, err := view.New("1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	reg := &module.Registry{}
	mod := &Module{Run: func(argv, env []string) (int, error) { return 0, nil }}
	if err := reg.Add(mod); err != nil {
		t.Fatal(err)
	}
	sys := &testSystem{reg: reg, host: fakeHost{module.SiteAccount{Name: "example", UID: 1500, GID: 1500, Home: t.TempDir()}}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := &panel.Panel{DB: db, Sessions: session.NewStore(db), Accounts: &account.Service{DB: db, Limiter: auth.NewLimiter(), Now: time.Now},
		View: v, Log: log, TokenDir: t.TempDir(), Now: time.Now, System: sys, Modules: reg, ModuleExecutable: func(string) bool { return true }}
	srv := httptest.NewServer(web.New(web.Options{Log: log, Register: p.Register, Wrap: p.Handler}))
	t.Cleanup(srv.Close)
	res, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', ?, ?, 'example', 0, 'server { }', 0, 0)`, domain, domain)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, srv: srv, db: db, sys: sys, mod: mod}
	e.site, _ = res.LastInsertId()
	if _, err := db.Exec(`INSERT INTO php_settings (site_id, created_at, updated_at, php_version, pool_port, memory_limit, max_execution_time, max_input_time, max_input_vars, post_max_size, upload_max_file_size, additional_configuration)
		VALUES (?, '2024-01-01 00:00:00', '2024-01-01 00:00:00', '8.3', 17000, '512M', '60', '60', '10000', '64M', '64M', '')`, e.site); err != nil {
		t.Fatal(err)
	}
	for _, u := range []struct{ name, role, mfa string }{{"admin", account.RoleAdmin, "ABCDEFGHIJKLMNOP"}, {"client", account.RoleUser, "QRSTUVWXYZABCDEF"}} {
		h, _ := auth.HashPassword("admin123!")
		if _, err := db.Exec(`INSERT INTO user (timezone_id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
			VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', ?, 'A', 'B', ?, ?, ?, 0, ?, 1)`, u.name, u.name+"@example.test", h, u.role, u.mfa); err != nil {
			t.Fatal(err)
		}
	}
	// Sessions restées ouvertes à la fin d'un essai (TestConsoleKill en garde une) : fermées et
	// attendues avant le serveur et la base. Sans cela, leur goroutine survivait à l'essai, et un
	// essai suivant qui change tickEvery ou recheckEvery les réécrivait sans synchronisation
	// (course signalée par la CI de nuit du 4 déc. 2026 dans TestConsoleRecheck).
	t.Cleanup(func() {
		for _, s := range mod.Sessions().Site(e.site) {
			mod.Sessions().Close(s.ID, EndKilled)
		}
		e.waitSessions(0)
	})
	e.c = e.login("admin")
	return e
}

// login : client HTTP connecté sous le compte name.
func (e *env) login(name string) *http.Client {
	e.t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(e.srv.URL + "/login")
	if err != nil {
		e.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	tok := regexp.MustCompile(`name="_csrf_token"\s+value="([^"]+)"`).FindStringSubmatch(string(b))
	if tok == nil {
		e.t.Fatal("jeton CSRF absent")
	}
	resp, err = c.PostForm(e.srv.URL+"/login", url.Values{"userName": {name}, "password": {"admin123!"}, "_csrf_token": {tok[1]}})
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	return c
}

func (e *env) get(c *http.Client, path string) (int, string) {
	e.t.Helper()
	resp, err := c.Get(e.srv.URL + path)
	if err != nil {
		e.t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(b)
}

// enable : module activé et permis pour le site.
func (e *env) enable() {
	e.t.Helper()
	if _, err := (&module.Manager{DB: e.db, Registry: e.sys.reg, Executable: func(string) bool { return true }}).Enable(context.Background(), Name); err != nil {
		e.t.Fatal(err)
	}
	if err := module.SetSiteAllowed(context.Background(), e.db, Name, e.site, true, time.Now()); err != nil {
		e.t.Fatal(err)
	}
}

var tokenRe = regexp.MustCompile(`data-console-token="([^"]+)"`)

// token : jeton du WebSocket lu dans la page.
func (e *env) token(c *http.Client) string {
	e.t.Helper()
	code, body := e.get(c, tabURL(domain))
	m := tokenRe.FindStringSubmatch(body)
	if code != 200 || m == nil {
		e.t.Fatalf("page : %d", code)
	}
	return m[1]
}

// dial ouvre le WebSocket avec les cookies de c ; origin vide : celle du serveur.
func (e *env) dial(c *http.Client, token, origin string) (*websocket.Conn, error) {
	u, _ := url.Parse(e.srv.URL)
	if origin == "" {
		origin = e.srv.URL
	}
	cfg, err := websocket.NewConfig("ws://"+u.Host+tabURL(domain)+"/ws?cols=100&rows=30&token="+url.QueryEscape(token), origin)
	if err != nil {
		return nil, err
	}
	for _, ck := range c.Jar.Cookies(u) {
		cfg.Header.Add("Cookie", ck.Name+"="+ck.Value)
	}
	return websocket.DialConfig(cfg)
}

// client : côté navigateur d'une session.
type client struct {
	t   *testing.T
	ws  *websocket.Conn
	mu  sync.Mutex
	out bytes.Buffer
	msg []map[string]any
	end chan struct{}
}

func newClient(t *testing.T, ws *websocket.Conn) *client {
	c := &client{t: t, ws: ws, end: make(chan struct{})}
	go func() {
		defer close(c.end)
		for {
			var f frame
			if err := frameCodec.Receive(ws, &f); err != nil {
				return
			}
			c.mu.Lock()
			if f.text {
				var m map[string]any
				json.Unmarshal(f.data, &m)
				c.msg = append(c.msg, m)
			} else {
				c.out.Write(f.data)
			}
			c.mu.Unlock()
		}
	}()
	return c
}

func (c *client) send(s string) { frameCodec.Send(c.ws, frame{data: []byte(s)}) }
func (c *client) control(v any) {
	b, _ := json.Marshal(v)
	frameCodec.Send(c.ws, frame{text: true, data: b})
}

// waitOut attend want dans la sortie du terminal.
func (c *client) waitOut(want string) {
	c.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		ok := strings.Contains(c.out.String(), want)
		c.mu.Unlock()
		if ok {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t.Fatalf("%q absent de la sortie : %q", want, c.out.String())
}

// waitMsg attend un message de type typ ; le rend.
func (c *client) waitMsg(typ string) map[string]any {
	c.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		c.mu.Lock()
		for _, m := range c.msg {
			if m["type"] == typ {
				c.mu.Unlock()
				return m
			}
		}
		c.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	c.t.Fatalf("message %q absent : %v", typ, c.msg)
	return nil
}

// waitSessions attend n sessions ouvertes.
func (e *env) waitSessions(n int) {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for e.mod.Sessions().Count() != n {
		if time.Now().After(deadline) {
			e.t.Fatalf("%d sessions au lieu de %d", e.mod.Sessions().Count(), n)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (e *env) events(name string) []map[string]any {
	rows, err := e.db.Query(`SELECT event_data FROM event WHERE event_name = ? ORDER BY id`, name)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var raw string
		rows.Scan(&raw)
		var m map[string]any
		json.Unmarshal([]byte(raw), &m)
		out = append(out, m)
	}
	return out
}

// G-352 : onglet caché tant que le module n'est pas activé et permis pour le site ; page et
// WebSocket en 404.
func TestConsoleGuard(t *testing.T) {
	e := setup(t)
	if code, _ := e.get(e.c, tabURL(domain)); code != http.StatusNotFound {
		t.Fatalf("désactivé : %d", code)
	}
	if _, err := (&module.Manager{DB: e.db, Registry: e.sys.reg, Executable: func(string) bool { return true }}).Enable(context.Background(), Name); err != nil {
		t.Fatal(err)
	}
	if code, _ := e.get(e.c, tabURL(domain)); code != http.StatusNotFound {
		t.Fatalf("site non coché : %d", code)
	}
	if code, _ := e.get(e.c, tabURL(domain)+"/ws"); code != http.StatusNotFound {
		t.Fatalf("WebSocket, site non coché : %d", code)
	}
	if _, body := e.get(e.c, "/site/"+domain+"/settings"); strings.Contains(body, tabURL(domain)) {
		t.Fatal("onglet affiché sans la case")
	}
	module.SetSiteAllowed(context.Background(), e.db, Name, e.site, true, time.Now())
	code, body := e.get(e.c, tabURL(domain))
	if code != 200 || !strings.Contains(body, `href="/site/www.example.test/console" aria-current="page"`) || !strings.Contains(body, "data-console-socket=\"/site/www.example.test/console/ws\"") ||
		!strings.Contains(body, "/home/example/htdocs/www.example.test") || !strings.Contains(body, "No console session is open on this site.") {
		t.Fatalf("page : %d\n%s", code, body)
	}
}

// G-352 : WebSocket refusé sans jeton, avec un mauvais jeton, depuis une autre origine, sans
// session, et pour un client sans accès au site ; rien n'est lancé.
func TestConsoleSocketRefused(t *testing.T) {
	e := setup(t)
	e.enable()
	tok := e.token(e.c)
	for name, try := range map[string]func() error{
		"sans jeton":        func() error { _, err := e.dial(e.c, "", ""); return err },
		"mauvais jeton":     func() error { _, err := e.dial(e.c, tok+"x", ""); return err },
		"autre origine":     func() error { _, err := e.dial(e.c, tok, "https://evil.example"); return err },
		"origine sans hôte": func() error { _, err := e.dial(e.c, tok, "null"); return err },
		"sans session": func() error {
			jar, _ := cookiejar.New(nil)
			_, err := e.dial(&http.Client{Jar: jar}, tok, "")
			return err
		},
		"client sans accès": func() error { _, err := e.dial(e.login("client"), tok, ""); return err },
	} {
		if err := try(); err == nil {
			t.Errorf("%s : WebSocket ouvert", name)
		}
	}
	if len(e.sys.open) != 0 || e.mod.Sessions().Count() != 0 {
		t.Fatalf("lancé : %v", e.sys.open)
	}
}

// G-352 : session complète : arguments de « open » (compte, session, racine web, PHP du site,
// durée), échanges, taille, Ctrl+C, fermeture de l'onglet : terminal fermé, unité arrêtée,
// audit d'ouverture et de fermeture (sans frappes ni sorties).
func TestConsoleSession(t *testing.T) {
	e := setup(t)
	e.enable()
	ws, err := e.dial(e.c, e.token(e.c), "")
	if err != nil {
		t.Fatal(err)
	}
	c := newClient(t, ws)
	ready := c.waitMsg("ready")
	id, _ := ready["session"].(string)
	if !sessionRe.MatchString(id) || ready["user"] != "example" || ready["cwd"] != "/home/example/htdocs/www.example.test" {
		t.Fatalf("ready : %v", ready)
	}
	want := "example " + id + " htdocs/www.example.test 8.3 28860"
	if len(e.sys.open) != 1 || strings.Join(e.sys.open[0], " ") != want {
		t.Fatalf("open : %v, attendu %s", e.sys.open, want)
	}
	c.send("echo bon$((40+2))jour\n")
	c.waitOut("bon42jour")
	c.send("stty size\n")
	c.waitOut("30 100")
	c.control(map[string]any{"type": "resize", "cols": 132, "rows": 40})
	time.Sleep(100 * time.Millisecond)
	c.send("stty size\n")
	c.waitOut("40 132")
	c.control(map[string]any{"type": "resize", "cols": 99999, "rows": -3})
	time.Sleep(100 * time.Millisecond)
	c.send("stty size\n")
	c.waitOut("1 1000")
	c.send("sleep 30; echo pas-$((3+4))-interrompu\n")
	time.Sleep(300 * time.Millisecond)
	c.control(map[string]any{"type": "signal", "name": "INT"})
	c.send("echo apres-$((1+1))\n")
	c.waitOut("apres-2")
	c.control(map[string]any{"type": "ping"})
	c.waitMsg("pong")
	c.mu.Lock()
	interrupted := !strings.Contains(c.out.String(), "pas-7-interrompu")
	c.mu.Unlock()
	if !interrupted {
		t.Fatal("Ctrl+C sans effet")
	}
	if code, body := e.get(e.c, tabURL(domain)); code != 200 || !strings.Contains(body, `data-console-session="`+id+`"`) {
		t.Fatalf("session absente de la page : %d", code)
	}
	ws.Close()
	e.waitSessions(0)
	deadline := time.Now().Add(5 * time.Second)
	for len(e.events(EventClose)) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if len(e.sys.stop) != 1 || strings.Join(e.sys.stop[0], " ") != "example "+id {
		t.Fatalf("stop : %v", e.sys.stop)
	}
	open, closed := e.events(EventOpen), e.events(EventClose)
	if len(open) != 1 || open[0]["site"] != domain || open[0]["account"] != "example" || open[0]["session"] != id {
		t.Fatalf("audit d'ouverture : %v", open)
	}
	if len(closed) != 1 || closed[0]["reason"] != EndClosed || closed[0]["session"] != id {
		t.Fatalf("audit de fermeture : %v", closed)
	}
	raw, _ := json.Marshal([]any{open, closed})
	if strings.Contains(string(raw), "bon") || strings.Contains(string(raw), "stty") {
		t.Fatal("frappes ou sorties dans le journal")
	}
}

// G-352 : exit termine la session (motif exit) ; une trame trop grande la termine (motif
// error).
func TestConsoleExitAndFrameLimit(t *testing.T) {
	e := setup(t)
	e.enable()
	ws, err := e.dial(e.c, e.token(e.c), "")
	if err != nil {
		t.Fatal(err)
	}
	c := newClient(t, ws)
	c.waitMsg("ready")
	c.send("exit\n")
	if m := c.waitMsg("closed"); m["reason"] != EndExit {
		t.Fatalf("exit : %v", m)
	}
	e.waitSessions(0)

	ws, err = e.dial(e.c, e.token(e.c), "")
	if err != nil {
		t.Fatal(err)
	}
	c = newClient(t, ws)
	c.waitMsg("ready")
	c.send(strings.Repeat("x", DefaultLimits.MaxFrame+1))
	select {
	case <-c.end:
	case <-time.After(10 * time.Second):
		t.Fatal("trame trop grande acceptée")
	}
	e.waitSessions(0)
}

// G-352 : 2 sessions par site (décision 7) ; la 3e est refusée avec la liste des sessions
// ouvertes ; l'administrateur en ferme une depuis la page (motif killed), un client ne ferme
// que les siennes.
func TestConsoleSiteLimitAndClose(t *testing.T) {
	e := setup(t)
	e.enable()
	var clients []*client
	for i := 0; i < 2; i++ {
		ws, err := e.dial(e.c, e.token(e.c), "")
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, newClient(t, ws))
		clients[i].waitMsg("ready")
	}
	ws, err := e.dial(e.c, e.token(e.c), "")
	if err != nil {
		t.Fatal(err)
	}
	third := newClient(t, ws)
	refused := third.waitMsg("refused")
	if refused["reason"] != RefusedSite || len(refused["sessions"].([]any)) != 2 || refused["sessions"].([]any)[0].(map[string]any)["user"] != "admin" {
		t.Fatalf("refus : %v", refused)
	}
	if len(e.sys.open) != 2 {
		t.Fatalf("3e session lancée : %v", e.sys.open)
	}
	id := clients[0].waitMsg("ready")["session"].(string)
	_, body := e.get(e.c, tabURL(domain))
	closeTok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)
	if closeTok == nil {
		t.Fatal("formulaire de fermeture absent")
	}
	// Mauvais jeton : rien n'est fermé.
	resp, _ := e.c.PostForm(e.srv.URL+tabURL(domain)+"/sessions/"+id+"/close", url.Values{"_token": {"x"}})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || e.mod.Sessions().Count() != 2 {
		t.Fatalf("mauvais jeton : %d", resp.StatusCode)
	}
	resp, _ = e.c.PostForm(e.srv.URL+tabURL(domain)+"/sessions/"+id+"/close", url.Values{"_token": {closeTok[1]}})
	resp.Body.Close()
	if m := clients[0].waitMsg("closed"); m["reason"] != EndKilled {
		t.Fatalf("fermeture : %v", m)
	}
	e.waitSessions(1)
	if k := e.events(EventKill); len(k) != 1 || k[0]["session"] != id || k[0]["owner"] != "admin" {
		t.Fatalf("audit : %v", k)
	}
}

// G-352 : droits relus pendant la session : case du site retirée, puis déconnexion.
func TestConsoleRecheck(t *testing.T) {
	recheckEvery, tickEvery = 50*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { recheckEvery, tickEvery = 60*time.Second, 5*time.Second })
	e := setup(t)
	e.enable()
	ws, err := e.dial(e.c, e.token(e.c), "")
	if err != nil {
		t.Fatal(err)
	}
	c := newClient(t, ws)
	c.waitMsg("ready")
	module.SetSiteAllowed(context.Background(), e.db, Name, e.site, false, time.Now())
	if m := c.waitMsg("closed"); m["reason"] != EndAccess {
		t.Fatalf("case retirée : %v", m)
	}
	module.SetSiteAllowed(context.Background(), e.db, Name, e.site, true, time.Now())
	ws, err = e.dial(e.c, e.token(e.c), "")
	if err != nil {
		t.Fatal(err)
	}
	c = newClient(t, ws)
	c.waitMsg("ready")
	if _, err := e.db.Exec(`DELETE FROM w3panel_session`); err != nil {
		t.Fatal(err)
	}
	if m := c.waitMsg("closed"); m["reason"] != EndAccess {
		t.Fatalf("déconnexion : %v", m)
	}
	e.waitSessions(0)
}

// G-352 : inactivité (ni entrée ni sortie) : fin de la session.
func TestConsoleIdle(t *testing.T) {
	tickEvery = 20 * time.Millisecond
	limitsHook = func(l *Limits) { l.Idle = 300 * time.Millisecond }
	t.Cleanup(func() { tickEvery, limitsHook = 5*time.Second, nil })
	e := setup(t)
	e.enable()
	ws, err := e.dial(e.c, e.token(e.c), "")
	if err != nil {
		t.Fatal(err)
	}
	c := newClient(t, ws)
	c.waitMsg("ready")
	if m := c.waitMsg("closed"); m["reason"] != EndIdle {
		t.Fatalf("inactivité : %v", m)
	}
}

// G-352 : limites réglées dans la table config ; valeur hors bornes : valeur par défaut.
func TestReadLimits(t *testing.T) {
	e := setup(t)
	for k, v := range map[string]string{KeyPerSite: "3", KeyIdleMinutes: "5", KeyMaxHours: "99", KeyTotal: "x"} {
		e.db.Exec(`INSERT INTO config ("key", value) VALUES (?, ?)`, k, v)
	}
	lim, err := ReadLimits(context.Background(), e.db)
	if err != nil || lim.PerSite != 3 || lim.Idle != 5*time.Minute || lim.MaxDuration != DefaultLimits.MaxDuration || lim.Total != DefaultLimits.Total || lim.PerUser != 4 {
		t.Fatalf("%+v %v", lim, err)
	}
	if got := strings.Join(openArgs(module.SiteRef{User: "shop", RootDirectory: "shop.example.com/public", PHPVersion: "8.4"}, "0123456789abcdef", lim), " "); got != "shop 0123456789abcdef htdocs/shop.example.com/public 8.4 28860" {
		t.Fatal(got)
	}
	if got := strings.Join(openArgs(module.SiteRef{User: "app", PHPVersion: "x"}, "0123456789abcdef", Limits{MaxDuration: 24 * time.Hour}), " "); got != "app 0123456789abcdef . - 86400" {
		t.Fatal(got)
	}
	_ = os.Getpid
}

// G-353 : la page Console permet un nonce de style propre à la réponse (xterm.js), donné par
// <meta property="csp-nonce"> ; scripts toujours limités à 'self' ; les autres pages gardent
// le CSP strict.
func TestConsoleStyleNonce(t *testing.T) {
	e := setup(t)
	e.enable()
	nonces := map[string]bool{}
	for i := 0; i < 2; i++ {
		resp, err := e.c.Get(e.srv.URL + tabURL(domain))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		csp := resp.Header.Get("Content-Security-Policy")
		m := regexp.MustCompile(`style-src 'self' 'nonce-([A-Za-z0-9+/=]{24})';`).FindStringSubmatch(csp)
		if m == nil || !strings.Contains(csp, "script-src 'self';") || strings.Contains(csp, "unsafe-inline") {
			t.Fatalf("CSP : %s", csp)
		}
		if !strings.Contains(string(b), `<meta property="csp-nonce" nonce="`+m[1]+`">`) || !strings.Contains(string(b), `data-console-labels="{`) {
			t.Fatal("nonce ou libellés absents de la page")
		}
		nonces[m[1]] = true
	}
	if len(nonces) != 2 {
		t.Fatal("même nonce pour deux réponses")
	}
	resp, err := e.c.Get(e.srv.URL + "/site/" + domain + "/settings")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if csp := resp.Header.Get("Content-Security-Policy"); csp != panel.ModernCSP || strings.Contains(string(b), "csp-nonce") {
		t.Fatalf("autre page : %s", csp)
	}
}

// G-353 : réglages des limites (administrateur seulement, jeton, bornes, audit).
func TestConsoleSettings(t *testing.T) {
	e := setup(t)
	e.enable()
	// Client : refusé par la zone /admin du cœur (renvoi), et par le module.
	if code, body := e.get(e.login("client"), settingsPage); code == http.StatusOK || strings.Contains(body, "perSite") {
		t.Fatalf("client : %d", code)
	}
	code, body := e.get(e.c, settingsPage)
	tok := regexp.MustCompile(`name="_token" value="([^"]+)"`).FindStringSubmatch(body)
	if code != 200 || tok == nil || !strings.Contains(body, `name="perSite" value="2" min="1" max="10"`) {
		t.Fatalf("page : %d\n%s", code, body)
	}
	post := func(v url.Values) {
		resp, err := e.c.PostForm(e.srv.URL+settingsPage, v)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	good := url.Values{"_token": {tok[1]}, "perSite": {"3"}, "perUser": {"5"}, "total": {"30"}, "idleMinutes": {"15"}, "maxHours": {"4"}}
	bad := url.Values{"_token": {tok[1]}, "perSite": {"11"}, "perUser": {"5"}, "total": {"30"}, "idleMinutes": {"15"}, "maxHours": {"4"}}
	post(bad)
	if lim, _ := ReadLimits(context.Background(), e.db); lim != DefaultLimits {
		t.Fatalf("hors bornes enregistré : %+v", lim)
	}
	wrong := url.Values{}
	for k, v := range good {
		wrong[k] = v
	}
	wrong.Set("_token", "x")
	post(wrong)
	if lim, _ := ReadLimits(context.Background(), e.db); lim != DefaultLimits {
		t.Fatal("mauvais jeton accepté")
	}
	post(good)
	lim, _ := ReadLimits(context.Background(), e.db)
	if lim.PerSite != 3 || lim.PerUser != 5 || lim.Total != 30 || lim.Idle != 15*time.Minute || lim.MaxDuration != 4*time.Hour {
		t.Fatalf("%+v", lim)
	}
	if ev := e.events(EventSettings); len(ev) != 1 || ev[0]["perSite"] != float64(3) {
		t.Fatalf("audit : %v", ev)
	}
	if _, body := e.get(e.c, "/admin/modules"); !strings.Contains(body, settingsPage) {
		t.Fatal("lien des réglages absent de Paramètres > Modules")
	}
}

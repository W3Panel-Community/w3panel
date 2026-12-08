package uptime

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"w3panel/internal/store"
)

func newDB(t *testing.T, domains ...string) *store.DB {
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
	for i, d := range domains {
		if _, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
			VALUES ('2026-01-01 00:00:00', '2026-01-01 00:00:00', 'static', ?, '', ?, 0, 'Generic', 0, 0)`, d, "u"+string(rune('a'+i))); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

type notification struct {
	severity         int
	subject, message string
}

func notifications(t *testing.T, db *store.DB) []notification {
	t.Helper()
	rows, err := db.Query(`SELECT severity, subject, message FROM notification ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []notification
	for rows.Next() {
		var n notification
		rows.Scan(&n.severity, &n.subject, &n.message)
		out = append(out, n)
	}
	return out
}

// Contrat : en échec seulement sans réponse ou à partir de 500 ; 401, 403, 404 et redirections
// comptent le site en ligne.
func TestResultDown(t *testing.T) {
	for _, c := range []struct {
		r    Result
		down bool
	}{
		{Result{Code: 200}, false}, {Result{Code: 301}, false}, {Result{Code: 401}, false}, {Result{Code: 403}, false},
		{Result{Code: 404}, false}, {Result{Code: 499}, false}, {Result{Code: 500}, true}, {Result{Code: 502}, true},
		{Result{Code: 503}, true}, {Result{Err: errors.New("connection refused")}, true},
	} {
		if c.r.Down() != c.down {
			t.Errorf("%+v : en échec %v", c.r, c.r.Down())
		}
	}
}

// Contrat (G-306) : notification de panne au 5e échec de suite, une seule fois ; notification
// de retour au premier succès qui suit ; une série de moins de 5 échecs ne notifie rien ; état
// gardé par site ; un site supprimé perd son état.
func TestCheck(t *testing.T) {
	ctx := context.Background()
	db := newDB(t, "a.test", "b.test")
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	results := map[string]Result{"a.test": {Code: 200}, "b.test": {Code: 200}}
	c := &Checker{DB: db, Now: func() time.Time { return now }, Probe: func(_ context.Context, d string) Result {
		mu.Lock()
		defer mu.Unlock()
		return results[d]
	}}
	pass := func() Report {
		t.Helper()
		rep, err := c.Check(ctx)
		if err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Minute)
		return rep
	}
	if rep := pass(); rep.Sites != 2 || len(rep.Down) != 0 || len(rep.Notified) != 0 {
		t.Fatalf("%+v", rep)
	}
	// a.test : 4 échecs, puis un succès : rien de notifié.
	results["a.test"] = Result{Code: 502}
	for i := 0; i < FailThreshold-1; i++ {
		if rep := pass(); len(rep.Down) != 1 || len(rep.Notified) != 0 {
			t.Fatalf("échec %d : %+v", i+1, rep)
		}
	}
	var failures, alerted int
	db.QueryRow(`SELECT u.failures, u.alerted FROM w3panel_site_uptime u JOIN site s ON s.id = u.site_id WHERE s.domain_name = 'a.test'`).Scan(&failures, &alerted)
	if failures != FailThreshold-1 || alerted != 0 {
		t.Fatalf("état : %d échecs, alerte %d", failures, alerted)
	}
	results["a.test"] = Result{Code: 200}
	if rep := pass(); len(rep.Notified) != 0 || len(notifications(t, db)) != 0 {
		t.Fatalf("série courte notifiée : %+v", rep)
	}
	// a.test sans réponse : panne notifiée au 5e échec, une seule fois.
	results["a.test"] = Result{Err: errors.New("dial tcp 127.0.0.1:443: connect: connection refused")}
	start := now
	for i := 1; i <= FailThreshold+2; i++ {
		rep := pass()
		want := 0
		if i == FailThreshold {
			want = 1
		}
		if len(rep.Notified) != want {
			t.Fatalf("échec %d : %+v", i, rep)
		}
	}
	n := notifications(t, db)
	if len(n) != 1 || n[0].severity != 3 || n[0].subject != "Site down: a.test" ||
		!strings.Contains(n[0].message, "failed 5 checks in a row since "+start.Format("2006-01-02 15:04")+" UTC") ||
		!strings.Contains(n[0].message, "no response: dial tcp 127.0.0.1:443: connect: connection refused") {
		t.Fatalf("%+v", n)
	}
	var code int
	var reason string
	db.QueryRow(`SELECT u.up, u.last_code, u.last_error, u.alerted FROM w3panel_site_uptime u JOIN site s ON s.id = u.site_id WHERE s.domain_name = 'a.test'`).Scan(&failures, &code, &reason, &alerted)
	if failures != 0 || code != 0 || !strings.Contains(reason, "connection refused") || alerted != 1 {
		t.Fatalf("état en panne : up %d, code %d, %q, alerte %d", failures, code, reason, alerted)
	}
	// Retour : notification d'information avec la durée.
	results["a.test"] = Result{Code: 200}
	if rep := pass(); len(rep.Notified) != 1 || rep.Notified[0] != "up:a.test" {
		t.Fatalf("%+v", rep)
	}
	n = notifications(t, db)
	if len(n) != 2 || n[1].severity != 1 || n[1].subject != "Site back up: a.test" || !strings.Contains(n[1].message, "answers again (HTTP 200) after about 7 min") {
		t.Fatalf("%+v", n)
	}
	var downSince any
	db.QueryRow(`SELECT u.failures, u.alerted, u.down_since FROM w3panel_site_uptime u JOIN site s ON s.id = u.site_id WHERE s.domain_name = 'a.test'`).Scan(&failures, &alerted, &downSince)
	if failures != 0 || alerted != 0 || downSince != nil {
		t.Fatalf("état après le retour : %d, %d, %v", failures, alerted, downSince)
	}
	// b.test n'a jamais été touché.
	if pass(); len(notifications(t, db)) != 2 {
		t.Fatal("b.test notifié")
	}
	// Site supprimé : état retiré avec lui.
	db.Exec(`PRAGMA foreign_keys = ON`)
	db.Exec(`DELETE FROM site WHERE domain_name = 'b.test'`)
	var rowsLeft int
	db.QueryRow(`SELECT COUNT(*) FROM w3panel_site_uptime`).Scan(&rowsLeft)
	if rowsLeft != 1 {
		t.Fatalf("%d lignes d'état", rowsLeft)
	}
}

// Les sondes tournent en parallèle (Workers au plus) et chaque résultat va à son site.
func TestProbeAllParallel(t *testing.T) {
	domains := make([]string, 20)
	for i := range domains {
		domains[i] = string(rune('a'+i)) + ".test"
	}
	db := newDB(t, domains...)
	var mu sync.Mutex
	running, peak := 0, 0
	c := &Checker{DB: db, Probe: func(_ context.Context, d string) Result {
		mu.Lock()
		running++
		peak = max(peak, running)
		mu.Unlock()
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		running--
		mu.Unlock()
		if d == "c.test" {
			return Result{Code: 503}
		}
		return Result{Code: 200}
	}}
	rep, err := c.Check(context.Background())
	if err != nil || rep.Sites != 20 || len(rep.Down) != 1 || rep.Down[0] != "c.test" {
		t.Fatal(rep, err)
	}
	if peak < 2 || peak > Workers {
		t.Fatalf("sondes simultanées : %d", peak)
	}
}

// LocalProbe : SNI et Host au nom du site, en-têtes de la sonde, redirection non suivie,
// certificat autosigné accepté ; serveur absent : échec sans réponse.
func TestLocalProbeHeaders(t *testing.T) {
	var gotHost, gotSNI, gotUA string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost, gotUA = r.Host, r.UserAgent()
		http.Redirect(w, r, "https://"+r.Host+"/wp-login.php", http.StatusFound)
	}))
	srv.TLS = &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) { gotSNI = h.ServerName; return nil, nil }}
	srv.StartTLS()
	defer srv.Close()
	r := probeAt(context.Background(), srv.Listener.Addr().String(), "www.example.test")
	if r.Err != nil || r.Code != http.StatusFound || gotHost != "www.example.test" || gotSNI != "www.example.test" || gotUA != UserAgent {
		t.Fatalf("%+v host %q sni %q ua %q", r, gotHost, gotSNI, gotUA)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	l.Close()
	if r := probeAt(context.Background(), addr, "www.example.test"); r.Err == nil || !r.Down() {
		t.Fatalf("serveur absent : %+v", r)
	}
}

func TestHumanDuration(t *testing.T) {
	for d, want := range map[time.Duration]string{0: "1 min", 7 * time.Minute: "7 min", 95 * time.Minute: "1 h 35 min", 50 * time.Hour: "2 d 2 h"} {
		if got := humanDuration(d); got != want {
			t.Errorf("%v : %q, attendu %q", d, got, want)
		}
	}
}

// PERF-05 : un passage écrit tous les sites dans une seule transaction ; un site supprimé
// pendant la sonde ne fait pas échouer le passage, et rien n'est écrit pour lui.
func TestCheckSiteDeletedDuringProbe(t *testing.T) {
	ctx := context.Background()
	db := newDB(t, "a.test", "b.test", "c.test")
	c := &Checker{DB: db, Now: time.Now, Probe: func(_ context.Context, d string) Result {
		if d == "b.test" {
			if _, err := db.Exec(`DELETE FROM site WHERE domain_name = 'b.test'`); err != nil {
				t.Error(err)
			}
		}
		return Result{Code: 200}
	}}
	rep, err := c.Check(ctx)
	if err != nil || rep.Sites != 3 {
		t.Fatalf("%+v, %v", rep, err)
	}
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM w3panel_site_uptime u JOIN site s ON s.id = u.site_id WHERE s.domain_name IN ('a.test', 'c.test')`).Scan(&n)
	var all int
	db.QueryRow(`SELECT COUNT(*) FROM w3panel_site_uptime`).Scan(&all)
	if n != 2 || all != 2 {
		t.Fatalf("lignes écrites : %d sur 2 attendues (%d en tout)", n, all)
	}
}

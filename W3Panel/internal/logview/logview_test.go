package logview

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"w3panel/internal/logevents"
	"w3panel/internal/logread"
	"w3panel/internal/site"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

var base = time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

// machine : base de données, journaux et lecteur réel (logread) exécuté sans sudo.
type machine struct {
	*Service
	t    *testing.T
	dir  string
	mu   sync.Mutex
	runs []string // « identité mode »
	reqs []logread.Request
	fail map[string]error // par identité
	hook func()
}

func newMachine(t *testing.T) *machine {
	t.Helper()
	t.Parallel()
	ctx := context.Background()
	m := &machine{t: t, dir: t.TempDir(), fail: map[string]error{}}
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(m.dir, "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, base); err != nil {
		t.Fatal(err)
	}
	for _, x := range [][2]string{{"shop.test", "shop"}, {"blog.test", "blog"}} {
		if _, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
			VALUES ('2026-01-01 00:00:00', '2026-01-01 00:00:00', 'php', ?, '', ?, 0, 'Generic', 0, 0)`, x[0], x[1]); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(m.dir, "journalctl"), []byte("#!/bin/sh\nexit 0\n"), 0o755)
	m.Service = &Service{DB: db, Run: runner{m}, Now: func() time.Time { return base }}
	return m
}

// runner remplace sudo : w3panel-logread sur les journaux de l'essai.
type runner struct{ m *machine }

func (r runner) Run(ctx context.Context, c system.Cmd) (system.Result, error) {
	return system.Result{}, r.m.exec(ctx, c)
}

func (m *machine) exec(ctx context.Context, c system.Cmd) error {
	e := &logread.Env{LogDir: filepath.Join(m.dir, "log"), Journalctl: filepath.Join(m.dir, "journalctl"), Loc: time.UTC, Now: func() time.Time { return base }, Poll: 5 * time.Millisecond}
	if c.As != system.AsRoot {
		e.Account, e.Home = c.As, filepath.Join(m.dir, "home", c.As)
	}
	in := c.Input
	if in == nil {
		in = bytes.NewReader(c.Stdin)
	}
	br := bufio.NewReader(in)
	line, err := br.ReadBytes('\n')
	if err != nil {
		return err
	}
	var r logread.Request
	if err := json.Unmarshal(line, &r); err != nil {
		return err
	}
	m.mu.Lock()
	m.runs, m.reqs = append(m.runs, c.As+" "+c.Args[0]), append(m.reqs, r)
	fail, hook := m.fail[c.As], m.hook
	m.mu.Unlock()
	if hook != nil {
		hook()
	}
	if fail != nil {
		return fail
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if c.Args[0] == logread.ModeFollow {
		go func() { io.Copy(io.Discard, br); cancel() }()
	}
	err = logread.Run(ctx, e, c.Args[0], r, c.Output)
	if errors.Is(err, logread.ErrRequest) {
		return &system.Error{Code: 2, Stderr: err.Error()}
	}
	return err
}

func (m *machine) write(name, text string) {
	m.t.Helper()
	p := filepath.Join(m.dir, name)
	os.MkdirAll(filepath.Dir(p), 0o755)
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		m.t.Fatal(err)
	}
	defer f.Close()
	f.WriteString(text)
}

func (m *machine) nginx(at time.Time, level, msg, server string) {
	m.write("log/nginx/error.log", fmt.Sprintf("%s [%s] 1#1: *7 %s, client: 192.0.2.1, server: %s, request: \"GET / HTTP/1.1\"\n", at.Format("2006/01/02 15:04:05"), level, msg, server))
}

func (m *machine) php(account string, at time.Time, msg string) {
	m.write("home/"+account+"/logs/php/error.log", at.Format("[02-Jan-2006 15:04:05 UTC]")+" PHP Warning:  "+msg+" in /home/x/a.php on line 3\n")
}

func (m *machine) site(name string) *site.Site {
	m.t.Helper()
	x, err := m.SiteOf(context.Background(), name)
	if err != nil || x == nil {
		m.t.Fatalf("site %s : %v", name, err)
	}
	return x
}

// Un site vu par l'administrateur : root et le compte du site sont lus ensemble. Toutes les pages,
// bout à bout, rendent chaque événement une fois, dans l'ordre, même si des lignes arrivent
// entre-temps ; les autres sites n'y sont pas.
func TestQueryMergesRootAndSite(t *testing.T) {
	m := newMachine(t)
	want := []string{}
	for i := range 120 {
		at := base.Add(time.Duration(i-130) * time.Second)
		msg := fmt.Sprintf("n%03d", i)
		// Par paquets : une page peut ne garder que des événements d'une des deux lectures.
		if i/7%2 == 0 {
			m.nginx(at, "error", msg, []string{"shop.test", "www.shop.test"}[i%2])
		} else {
			m.php("shop", at, msg)
		}
		want = append(want, msg)
		m.nginx(at, "error", "autre", "blog.test")
	}
	slices.Reverse(want)
	f := Filter{Since: base.Add(-time.Hour), Limit: 9}
	var got []string
	for n := 0; ; n++ {
		p, err := m.Query(context.Background(), Scope{System: true, Site: m.site("shop.test")}, f)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range p.Events {
			if e.Site != "shop.test" && e.Site != "www.shop.test" {
				t.Fatalf("événement d'un autre site : %+v", e)
			}
			got = append(got, strings.Fields(e.Message)[0])
		}
		if p.Cursor == "" {
			break
		}
		if n > 40 {
			t.Fatal("pagination sans fin")
		}
		f.Cursor = p.Cursor
		m.nginx(base.Add(-time.Second), "error", "nouveau", "shop.test")
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("%d événements au lieu de %d :\n%v", len(got), len(want), got)
	}
}

// Sans droit sur le système, une seule lecture, sous le compte du site ; portée vide refusée.
func TestScope(t *testing.T) {
	m := newMachine(t)
	m.nginx(base.Add(-time.Minute), "error", "système", "shop.test")
	m.php("shop", base.Add(-time.Minute), "à_moi")
	m.php("blog", base.Add(-time.Minute), "à_un_autre")
	f := Filter{Since: base.Add(-time.Hour)}
	p, err := m.Query(context.Background(), Scope{Site: m.site("shop.test")}, f)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Events) != 1 || !strings.HasPrefix(p.Events[0].Message, "à_moi") || p.Events[0].Site != "shop.test" {
		t.Errorf("site seul : %+v", p.Events)
	}
	if !slices.Equal(m.runs, []string{"shop query"}) {
		t.Errorf("identités lancées : %v", m.runs)
	}
	m.runs = nil
	for name, call := range map[string]func() error{
		"page":   func() error { _, err := m.Query(context.Background(), Scope{}, f); return err },
		"export": func() error { _, err := m.Export(context.Background(), Scope{}, f); return err },
		"compte": func() error { _, err := m.Counts(context.Background(), Scope{}, f); return err },
		"suivi": func() error {
			return m.Follow(context.Background(), Scope{}, f, func(*logevents.Event, int) error { return nil })
		},
	} {
		if err := call(); !errors.Is(err, ErrFilter) {
			t.Errorf("portée vide, %s : %v", name, err)
		}
	}
	if len(m.runs) != 0 {
		t.Errorf("lecture lancée sans portée : %v", m.runs)
	}
}

// La position vient du navigateur : elle ne change ni l'identité ni la source lue.
func TestCursorCannotWidenScope(t *testing.T) {
	m := newMachine(t)
	m.php("shop", base.Add(-time.Minute), "a")
	forged := position{Since: base.Add(-time.Hour), Until: base, Cursors: map[string]map[string]string{"": {"nginx-log/error.log": "1:1:1"}, "blog": {"site-php-error/blog": "1:1:1"}}}
	if _, err := m.Query(context.Background(), Scope{Site: m.site("shop.test")}, Filter{Cursor: forged.encode()}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(m.runs, []string{"shop query"}) || len(m.reqs[0].Cursors) != 0 {
		t.Errorf("%v %v", m.runs, m.reqs)
	}
	bad := position{Since: base.Add(-time.Hour), Until: base, Cursors: map[string]map[string]string{"shop": {"journal": "x --file=/etc/passwd"}}}
	long := position{Since: base.Add(-30 * 24 * time.Hour), Until: base}
	for name, c := range map[string]string{"illisible": "%%%", "vide": "e30", "option de journalctl": bad.encode(), "période": long.encode(), "énorme": strings.Repeat("A", maxCursor+1)} {
		if _, err := m.Query(context.Background(), Scope{Site: m.site("shop.test")}, Filter{Cursor: c}); !errors.Is(err, ErrFilter) {
			t.Errorf("%s : %v", name, err)
		}
	}
}

func TestFilterLimits(t *testing.T) {
	m := newMachine(t)
	sc := Scope{System: true}
	for name, f := range map[string]Filter{
		"sans début":       {},
		"période inverse":  {Since: base.Add(time.Hour)},
		"plus de 7 jours":  {Since: base.Add(-8 * 24 * time.Hour)},
		"page trop grande": {Since: base.Add(-time.Hour), Limit: MaxPage + 1},
		"limite négative":  {Since: base.Add(-time.Hour), Limit: -1},
		"niveau inconnu":   {Since: base.Add(-time.Hour), Levels: []logevents.Level{"BAD"}},
		"recherche longue": {Since: base.Add(-time.Hour), Search: strings.Repeat("a", 500)},
	} {
		if _, err := m.Query(context.Background(), sc, f); !errors.Is(err, ErrFilter) {
			t.Errorf("%s : %v", name, err)
		}
	}
	if _, err := m.Export(context.Background(), sc, Filter{Since: base.Add(-time.Hour), Limit: MaxExport}); err != nil {
		t.Errorf("export : %v", err)
	}
}

// Compte absent de la machine : les journaux du système sont montrés, avec l'indication du manque.
// L'échec de root, lui, est une erreur.
func TestPartialFailure(t *testing.T) {
	m := newMachine(t)
	m.nginx(base.Add(-time.Minute), "error", "vu", "shop.test")
	sc, f := Scope{System: true, Site: m.site("shop.test")}, Filter{Since: base.Add(-time.Hour)}
	m.fail["shop"] = errors.New("compte absent")
	p, err := m.Query(context.Background(), sc, f)
	if err != nil || len(p.Events) != 1 || !slices.Equal(p.Failed, []string{"site-php-error"}) {
		t.Errorf("%+v %v", p, err)
	}
	m.fail = map[string]error{system.AsRoot: errors.New("refus")}
	if _, err := m.Query(context.Background(), sc, f); err == nil {
		t.Error("échec de root ignoré")
	}
}

// G-478 : un reverse proxy n'a pas de PHP : son compte n'est pas interrogé.
func TestReverseProxyHasNoPHPLog(t *testing.T) {
	m := newMachine(t)
	m.nginx(base.Add(-time.Minute), "error", "vu", "shop.test")
	x := m.site("shop.test")
	x.Type = site.TypeReverseProxy
	m.fail["shop"] = errors.New("compte interrogé")
	p, err := m.Query(context.Background(), Scope{System: true, Site: x}, Filter{Since: base.Add(-time.Hour)})
	if err != nil || len(p.Events) != 1 || len(p.Failed) != 0 {
		t.Errorf("%+v %v", p, err)
	}
}

// Compteurs : tous les niveaux quel que soit le filtre de niveau, repris pendant countTTL.
func TestCounts(t *testing.T) {
	m := newMachine(t)
	now := base
	m.Now = func() time.Time { return now }
	m.nginx(base.Add(-3*time.Minute), "error", "a", "shop.test")
	m.nginx(base.Add(-2*time.Minute), "warn", "b", "blog.test")
	m.php("shop", base.Add(-time.Minute), "c")
	sc := Scope{System: true, Site: m.site("shop.test")}
	f := Filter{Since: base.Add(-time.Hour), Levels: []logevents.Level{logevents.Critical}}
	c, err := m.Counts(context.Background(), sc, f)
	if err != nil || c.Levels[logevents.Error] != 1 || c.Levels[logevents.Warning] != 1 || c.Partial {
		t.Fatalf("%+v %v", c, err)
	}
	n := len(m.runs)
	f.Levels = nil
	if _, err := m.Counts(context.Background(), sc, f); err != nil || len(m.runs) != n {
		t.Errorf("compteur relu : %v %v", m.runs, err)
	}
	// Une autre portée ne reprend pas ce compteur.
	if c, _ := m.Counts(context.Background(), Scope{Site: sc.Site}, f); c.Levels[logevents.Error] != 0 || len(m.runs) != n+1 {
		t.Errorf("compteur d'une autre portée : %+v", c)
	}
	n = len(m.runs)
	now = now.Add(countTTL)
	if _, err := m.Counts(context.Background(), sc, f); err != nil || len(m.runs) == n {
		t.Errorf("compteur périmé repris : %v", err)
	}
}

// Suivi : les deux identités, noms de site posés, arrêt par annulation ou par une erreur d'emit.
func TestFollow(t *testing.T) {
	m := newMachine(t)
	m.nginx(base.Add(-time.Minute), "error", "ancien", "shop.test")
	m.php("shop", base.Add(-time.Minute), "ancien")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	started := make(chan struct{}, 4)
	m.hook = func() { started <- struct{}{} }
	got := make(chan string, 10)
	done := make(chan error, 1)
	sc := Scope{System: true, Site: m.site("shop.test")}
	go func() {
		done <- m.Follow(ctx, sc, Filter{Since: base.Add(-time.Second)}, func(e *logevents.Event, _ int) error {
			if e != nil {
				got <- strings.Fields(e.Message)[0] + " " + e.Site
			}
			return nil
		})
	}()
	<-started
	<-started
	m.nginx(base, "error", "n1", "shop.test")
	m.php("shop", base, "p1")
	seen := []string{<-got, <-got}
	slices.Sort(seen)
	if strings.Join(seen, ",") != "n1 shop.test,p1 shop.test" {
		t.Errorf("reçu : %v", seen)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("fin : %v", err)
	}
	stop := errors.New("navigateur parti")
	m.hook = nil
	err := m.Follow(context.Background(), sc, Filter{Since: base.Add(-time.Second)}, func(*logevents.Event, int) error { return stop })
	if !errors.Is(err, stop) {
		t.Errorf("erreur d'emit : %v", err)
	}
}

// MaxReads lectures à la fois ; une annulation rend la main, la place libérée resert.
func TestReadsBounded(t *testing.T) {
	m := newMachine(t)
	hold := make(chan struct{})
	started := make(chan struct{}, MaxReads+1)
	m.hook = func() { started <- struct{}{}; <-hold }
	f, sc := Filter{Since: base.Add(-time.Hour)}, Scope{System: true}
	done := make(chan error, MaxReads)
	for range MaxReads {
		go func() { _, err := m.Query(context.Background(), sc, f); done <- err }()
	}
	for range MaxReads {
		<-started
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := m.Query(ctx, sc, f); !errors.Is(err, context.DeadlineExceeded) || len(started) != 0 {
		t.Errorf("lecture de trop : %v", err)
	}
	close(hold)
	for range MaxReads {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	if _, err := m.Query(context.Background(), sc, f); err != nil {
		t.Error(err)
	}
}

// Sortie coupée au milieu d'une écriture, illisible ou interrompue.
func TestOutput(t *testing.T) {
	n := 0
	w := &lineWriter{line: func(l logread.Line, _ int) { n += l.Dropped }}
	for _, p := range []string{`{"drop`, `ped":2}` + "\n" + `{"dropped":3}`, "\n"} {
		if _, err := w.Write([]byte(p)); err != nil {
			t.Fatal(err)
		}
	}
	if n != 5 {
		t.Errorf("lignes : %d", n)
	}
	if _, err := w.Write([]byte("pas du JSON\n")); err == nil {
		t.Error("sortie illisible acceptée")
	}
	if _, err := (&lineWriter{}).Write(bytes.Repeat([]byte("x"), maxLine+1)); err == nil {
		t.Error("ligne sans fin acceptée")
	}
}

// Un export trop gros garde ses événements les plus récents et se dit partiel.
func TestExportBounded(t *testing.T) {
	m := newMachine(t)
	for i := range 50 {
		m.nginx(base.Add(time.Duration(i-60)*time.Second), "error", fmt.Sprintf("n%02d", i), "shop.test")
	}
	m.exportBytes = 4000
	p, err := m.Export(context.Background(), Scope{System: true}, Filter{Since: base.Add(-time.Hour), Limit: MaxExport})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Partial || len(p.Events) == 0 || len(p.Events) > 20 || !strings.HasPrefix(p.Events[0].Message, "n49") {
		t.Errorf("partiel %v, %d événements", p.Partial, len(p.Events))
	}
}

// Lecture du système arrêtée sur sa durée, celle du site finie : rien de plus ancien que ce que les
// deux ont lu n'est rendu, sinon la page suivante reviendrait en arrière.
func TestPartialReadKeepsOrder(t *testing.T) {
	m := newMachine(t)
	reached := base.Add(-10 * time.Minute)
	m.php("shop", base.Add(-20*time.Minute), "ancien")
	m.php("shop", base.Add(-5*time.Minute), "récent")
	m.nginx(base.Add(-15*time.Minute), "error", "milieu", "shop.test")
	slow := true
	m.Run = runFunc(func(ctx context.Context, c system.Cmd) (system.Result, error) {
		if c.As != system.AsRoot || !slow {
			return system.Result{}, m.exec(ctx, c)
		}
		return system.Result{}, json.NewEncoder(c.Output).Encode(logread.Line{End: &logread.End{Partial: true, More: true, Reached: reached}})
	})
	f := Filter{Since: base.Add(-time.Hour), Limit: 9}
	sc := Scope{System: true, Site: m.site("shop.test")}
	p, err := m.Query(context.Background(), sc, f)
	if err != nil || len(p.Events) != 1 || !strings.Contains(p.Events[0].Message, "récent") || !p.Partial || p.Cursor == "" {
		t.Fatalf("%+v %v", p, err)
	}
	slow, f.Cursor = false, p.Cursor
	p, err = m.Query(context.Background(), sc, f)
	if err != nil || len(p.Events) != 2 || !strings.Contains(p.Events[0].Message, "milieu") || !strings.Contains(p.Events[1].Message, "ancien") || p.Partial {
		t.Errorf("suite : %+v %v", p, err)
	}
}

type runFunc func(context.Context, system.Cmd) (system.Result, error)

func (f runFunc) Run(ctx context.Context, c system.Cmd) (system.Result, error) { return f(ctx, c) }

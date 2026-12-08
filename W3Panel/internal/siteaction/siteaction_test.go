package siteaction

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/siteshell"
	"w3panel/internal/store"
)

var ctx = context.Background()

func openDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	return db
}

func addSite(t *testing.T, db *store.DB, domain string) int64 {
	t.Helper()
	res, err := db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
		VALUES ('2026-12-05 00:00:00', '2026-12-05 00:00:00', 'php', ?, ?, ?, 0, '', 0, 0)`, domain, domain, strings.ReplaceAll(domain, ".", ""))
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return id
}

// G-404 : saisie d'un bouton : libellé de 1 à 40 caractères sans caractère de contrôle, dossier
// relatif sans « .. », commandes non vides et bornées.
func TestCheck(t *testing.T) {
	in, msg := Check("  Vider le cache  ", " /htdocs/app/ ", "php artisan cache:clear  \r\n")
	if msg != "" || in != (Input{Label: "Vider le cache", Dir: "htdocs/app", Commands: "php artisan cache:clear"}) {
		t.Fatalf("%+v %q", in, msg)
	}
	if _, msg := Check(strings.Repeat("é", MaxLabel), "", "ls"); msg != "" {
		t.Fatalf("40 caractères : %q", msg)
	}
	for _, tc := range []struct{ label, dir, cmds, want string }{
		{"", "", "ls", MsgLabel},
		{strings.Repeat("a", MaxLabel+1), "", "ls", MsgLabel},
		{"a\x07b", "", "ls", MsgLabel},
		{"ok", "../other", "ls", MsgDir},
		{"ok", "htdocs/../..", "ls", MsgDir},
		{"ok", "", "  \n ", MsgNoCommands},
		{"ok", "", strings.Repeat("a", siteshell.MaxScript+1), MsgTooLong},
		{"ok", "", strings.Repeat("a\n", siteshell.MaxLines+1), MsgLines},
		{"ok", "", "echo \x1b[31m", MsgControls},
	} {
		if _, msg := Check(tc.label, tc.dir, tc.cmds); msg != tc.want {
			t.Errorf("%q %q %q : %q, %q attendu", tc.label, tc.dir, tc.cmds[:min(len(tc.cmds), 10)], msg, tc.want)
		}
	}
}

// G-404 : boutons propres à leur site (lecture, modification et suppression refusées depuis un
// autre site), 20 au plus par site, retirés avec le site.
func TestStore(t *testing.T) {
	db := openDB(t)
	s := Store{DB: db}
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	a, b := addSite(t, db, "a.example.test"), addSite(t, db, "b.example.test")
	id, err := s.Create(ctx, a, Input{Label: "Cache", Commands: "ls"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, b, id, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("lu depuis un autre site : %v", err)
	}
	if err := s.Update(ctx, b, id, Input{Label: "X", Commands: "id"}, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("modifié depuis un autre site : %v", err)
	}
	if err := s.Delete(ctx, b, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("supprimé depuis un autre site : %v", err)
	}
	if err := s.Update(ctx, a, id, Input{Label: "Cache 2", Dir: "htdocs", Commands: "ls -l"}, now); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, a, id, now)
	if err != nil || got.Label != "Cache 2" || got.Dir != "htdocs" || got.Commands != "ls -l" || got.State != StateNone {
		t.Fatalf("%+v %v", got, err)
	}
	for i := 1; i < MaxPerSite; i++ {
		if _, err := s.Create(ctx, a, Input{Label: "n", Commands: "ls"}, now); err != nil {
			t.Fatal(i, err)
		}
	}
	if _, err := s.Create(ctx, a, Input{Label: "trop", Commands: "ls"}, now); !errors.Is(err, ErrTooMany) {
		t.Fatalf("21e bouton : %v", err)
	}
	if _, err := s.Create(ctx, b, Input{Label: "autre site", Commands: "ls"}, now); err != nil {
		t.Fatalf("borne comptée par site : %v", err)
	}
	if l, _ := s.List(ctx, a, now); len(l) != MaxPerSite || l[0].ID != id {
		t.Fatalf("liste : %d", len(l))
	}
	if _, err := db.Exec(`DELETE FROM site WHERE id = ?`, a); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.List(ctx, a, now); len(l) != 0 {
		t.Fatalf("boutons restés après le site : %d", len(l))
	}
}

// G-404 : une exécution à la fois par bouton ; fin inscrite seulement pour le lancement en
// cours ; « en cours » trop ancien (panneau redémarré) : interrompu, relançable.
func TestClaimFinish(t *testing.T) {
	db := openDB(t)
	s := Store{DB: db}
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	site := addSite(t, db, "a.example.test")
	id, _ := s.Create(ctx, site, Input{Label: "Cache", Commands: "ls"}, now)
	if ok, err := s.Claim(ctx, addSite(t, db, "b.example.test"), id, "bob", now); ok || err != nil {
		t.Fatalf("lancé depuis un autre site : %v %v", ok, err)
	}
	if ok, err := s.Claim(ctx, site, id, "bob", now); !ok || err != nil {
		t.Fatalf("premier lancement : %v %v", ok, err)
	}
	if ok, _ := s.Claim(ctx, site, id, "alice", now.Add(time.Minute)); ok {
		t.Fatal("second lancement pendant le premier")
	}
	a, _ := s.Get(ctx, site, id, now.Add(time.Minute))
	if a.State != StateRunning || a.User != "bob" || !a.Started.Equal(now) {
		t.Fatalf("%+v", a)
	}
	// Fin d'un lancement plus ancien : ignorée.
	_ = s.Finish(ctx, id, now.Add(-time.Hour), StateSuccess, "vieux", now)
	if a, _ = s.Get(ctx, site, id, now); a.State != StateRunning {
		t.Fatalf("fin d'un autre lancement inscrite : %+v", a)
	}
	if err := s.Finish(ctx, id, now, StateFailure, "exit code 1\nboom", now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if a, _ = s.Get(ctx, site, id, now); a.State != StateFailure || a.Output != "exit code 1\nboom" || !a.Finished.Equal(now.Add(2*time.Minute)) {
		t.Fatalf("%+v", a)
	}
	// Relancé, puis panneau arrêté : interrompu au-delà de la durée maximale et d'une marge.
	later := now.Add(time.Hour)
	if ok, _ := s.Claim(ctx, site, id, "bob", later); !ok {
		t.Fatal("relance après la fin")
	}
	if a, _ = s.Get(ctx, site, id, later.Add(Timeout)); a.State != StateRunning || a.Output != "" {
		t.Fatalf("encore en cours attendu : %+v", a)
	}
	if a, _ = s.Get(ctx, site, id, later.Add(stale+time.Second)); a.State != StateInterrupted {
		t.Fatalf("interrompu attendu : %+v", a)
	}
	if ok, _ := s.Claim(ctx, site, id, "bob", later.Add(stale+time.Second)); !ok {
		t.Fatal("relance après une interruption")
	}
}

// G-404 : demande passée à w3panel-root (compte, dossier, PHP, 10 minutes), réponse lue ;
// échec de root ou réponse illisible : échec, avec la cause.
func TestExecute(t *testing.T) {
	var got siteshell.Request
	root := func(_ context.Context, stdin []byte, timeout time.Duration) ([]byte, error) {
		if err := json.Unmarshal(stdin, &got); err != nil || timeout <= Timeout {
			t.Fatalf("demande %q, délai %v", stdin, timeout)
		}
		return json.Marshal(siteshell.Result{Code: 2, Output: "\x1b[31mrouge\x1b[0m\nprogress 10%\rprogress 100%\n"})
	}
	state, msg := Execute(ctx, root, "site1", "8.3", Action{Dir: "htdocs", Commands: "make"})
	if got != (siteshell.Request{Account: "site1", Dir: "htdocs", Commands: "make", PHP: "8.3", TimeoutSec: 600}) {
		t.Fatalf("demande : %+v", got)
	}
	if state != StateFailure || msg != "exit code 2\nrouge\nprogress 100%" {
		t.Fatalf("%s %q", state, msg)
	}
	got = siteshell.Request{}
	if _, _ = Execute(ctx, root, "site1", "8.3;id", Action{Commands: "make"}); got.PHP != "" {
		t.Fatalf("version de PHP douteuse transmise : %q", got.PHP)
	}
	ok := func(context.Context, []byte, time.Duration) ([]byte, error) {
		return json.Marshal(siteshell.Result{Output: "fini\n"})
	}
	if state, msg := Execute(ctx, ok, "site1", "", Action{Commands: "make"}); state != StateSuccess || msg != "fini" {
		t.Fatalf("%s %q", state, msg)
	}
	timedOut := func(context.Context, []byte, time.Duration) ([]byte, error) {
		return json.Marshal(siteshell.Result{Code: 1, TimedOut: true, Clipped: true, Output: "fin"})
	}
	if state, msg := Execute(ctx, timedOut, "site1", "", Action{Commands: "make"}); state != StateFailure || msg != "stopped after 10 minutes\n…\nfin" {
		t.Fatalf("%s %q", state, msg)
	}
	fail := func(context.Context, []byte, time.Duration) ([]byte, error) { return nil, errors.New("sudo : refusé") }
	if state, msg := Execute(ctx, fail, "site1", "", Action{Commands: "make"}); state != StateFailure || msg != "sudo : refusé" {
		t.Fatalf("%s %q", state, msg)
	}
	bad := func(context.Context, []byte, time.Duration) ([]byte, error) { return []byte("{"), nil }
	if state, _ := Execute(ctx, bad, "site1", "", Action{Commands: "make"}); state != StateFailure {
		t.Fatalf("réponse illisible : %s", state)
	}
}

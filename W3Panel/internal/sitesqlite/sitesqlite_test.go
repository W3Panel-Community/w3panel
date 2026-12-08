package sitesqlite

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"w3panel/internal/store"
	"w3panel/internal/system"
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

// Liaisons : une par fichier et par site, 20 au plus par site, retirées avec le site ; délier
// ne vise que les bases de ce site.
func TestStore(t *testing.T) {
	db := openDB(t)
	s := Store{DB: db}
	a, b := addSite(t, db, "a.test"), addSite(t, db, "b.test")
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	id, err := s.Create(ctx, a, "htdocs/app/data.sqlite", "admin", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(ctx, a, "htdocs/app/data.sqlite", "admin", now); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("doublon : %v", err)
	}
	// Même chemin dans un autre site : permis.
	if _, err := s.Create(ctx, b, "htdocs/app/data.sqlite", "client", now); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, a, id)
	if err != nil || got.Path != "htdocs/app/data.sqlite" || got.Name() != "data.sqlite" || got.CreatedBy != "admin" || !got.Created.Equal(now) ||
		got.Abs("asite") != "/home/asite/htdocs/app/data.sqlite" {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := s.Get(ctx, b, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("base d'un autre site : %v", err)
	}
	if err := s.Delete(ctx, b, id); !errors.Is(err, ErrNotFound) {
		t.Fatalf("délier depuis un autre site : %v", err)
	}
	for i := 1; i < MaxPerSite; i++ {
		if _, err := s.Create(ctx, a, "db"+strings.Repeat("x", i)+".db", "admin", now); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Create(ctx, a, "one-more.db", "admin", now); !errors.Is(err, ErrTooMany) {
		t.Fatalf("21e base : %v", err)
	}
	if n, _ := s.Count(ctx, a); n != MaxPerSite {
		t.Fatalf("%d bases", n)
	}
	if err := s.Delete(ctx, a, id); err != nil {
		t.Fatal(err)
	}
	if l, _ := s.List(ctx, a); len(l) != MaxPerSite-1 {
		t.Fatalf("%d bases après déliaison", len(l))
	}
	if _, err := db.Exec(`DELETE FROM site WHERE id = ?`, b); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.Count(ctx, b); n != 0 {
		t.Fatalf("bases d'un site supprimé : %d", n)
	}
}

func TestRelFromID(t *testing.T) {
	for id, want := range map[string]string{
		"/htdocs/app/data.sqlite":    "htdocs/app/data.sqlite",
		"/db.SQLITE3":                "db.SQLITE3",
		"/htdocs/a &amp; b/store.db": "htdocs/a & b/store.db",
	} {
		if got, ok := RelFromID(id); !ok || got != want {
			t.Errorf("%s : %q %v", id, got, ok)
		}
	}
	for _, id := range []string{"", "/", "/htdocs", "/htdocs/app.php", "/.db", "/../etc/x.db", "/htdocs/../../x.db", "/a\x00b.db"} {
		if got, ok := RelFromID(id); ok {
			t.Errorf("%q accepté : %q", id, got)
		}
	}
}

// local exécute la commande sous l'utilisateur courant (sans sudo) : le script de contrôle
// lui-même, sur de vrais fichiers.
type local struct{ calls []system.Cmd }

func (l *local) Run(ctx context.Context, c system.Cmd) (system.Result, error) {
	l.calls = append(l.calls, c)
	out, err := exec.CommandContext(ctx, c.Program, c.Args...).Output()
	return system.Result{Stdout: out}, err
}

// Contrôle sous le compte du site : base SQLite (lisible et modifiable, ou en lecture seule),
// fichier absent, autre contenu, fichier vide, dossier, lien vers l'extérieur, nom avec
// tabulation et saut de ligne ; un lien vers une base du site donne son chemin réel.
func TestInspectScript(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root lit et écrit tout : droits non vérifiables")
	}
	home := t.TempDir()
	header := append([]byte("SQLite format 3\x00"), make([]byte, 84)...)
	write := func(rel string, data []byte, mode os.FileMode) {
		p := filepath.Join(home, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, mode); err != nil {
			t.Fatal(err)
		}
	}
	write("htdocs/app/data.sqlite", header, 0o640)
	write("htdocs/ro.db", header, 0o440)
	write("htdocs/text.db", []byte("hello world, not sqlite"), 0o640)
	write("htdocs/empty.sqlite", nil, 0o640)
	write("htdocs/locked.db", header, 0o000)
	write("htdocs/a\tb\nc.db", header, 0o640)
	os.Mkdir(filepath.Join(home, "htdocs", "dir.db"), 0o755)
	outside := filepath.Join(t.TempDir(), "x.db")
	os.WriteFile(outside, header, 0o640)
	os.Symlink(outside, filepath.Join(home, "htdocs", "out.db"))
	os.Symlink("app/data.sqlite", filepath.Join(home, "htdocs", "link.db"))

	run := &local{}
	// Le dossier du site d'Inspect est /home/<compte> : le script est lancé ici directement
	// avec le dossier d'essai.
	rels := []string{"htdocs/app/data.sqlite", "htdocs/ro.db", "htdocs/none.db", "htdocs/text.db", "htdocs/empty.sqlite",
		"htdocs/locked.db", "htdocs/dir.db", "htdocs/out.db", "htdocs/link.db", "htdocs/a\tb\nc.db", "../" + filepath.Base(home) + "/htdocs/ro.db"}
	res, err := run.Run(ctx, system.Cmd{Program: "/usr/bin/bash", Args: append([]string{"-c", inspectScript, "x", home}, rels...)})
	if err != nil {
		t.Fatal(err)
	}
	got, err := parse(res.Stdout, len(rels))
	if err != nil {
		t.Fatal(err)
	}
	want := []Status{
		{StateOK, 100, "htdocs/app/data.sqlite"},
		{StateReadOnly, 100, "htdocs/ro.db"},
		{StateMissing, 0, ""},
		{StateNotSQLite, 23, ""},
		{StateNotSQLite, 0, ""},
		{StateUnreadable, 0, ""},
		{StateNotFile, 0, ""},
		{StateOutside, 0, ""},
		{StateOK, 100, "htdocs/app/data.sqlite"},
		{StateOK, 100, "htdocs/a\tb\nc.db"},
		{StateReadOnly, 100, "htdocs/ro.db"},
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%q : %+v, attendu %+v", rels[i], got[i], want[i])
		}
	}
	if got[0].Message() != "" || got[1].Message() != MsgReadOnly || got[3].Message() != MsgNotSQLite || !got[1].Usable() || got[2].Usable() {
		t.Error("messages ou usage des états")
	}
}

// Inspect : une seule commande, sous le compte du site, par bash ; compte refusé avant tout.
func TestInspectCommand(t *testing.T) {
	f := &system.Fake{Responses: map[string]system.FakeResponse{InspectCommand: {Result: system.Result{Stdout: []byte("ok\t100\thtdocs/a.db\x00missing\t0\t\x00")}}}}
	got, err := Inspect(ctx, f, "asite", []string{"htdocs/a.db", "b.db"})
	if err != nil || len(got) != 2 || got[0].Rel != "htdocs/a.db" || got[1].State != StateMissing {
		t.Fatalf("%+v %v", got, err)
	}
	calls := f.Snapshot()
	if len(calls) != 1 || calls[0].As != "asite" || calls[0].Program != system.ProgBash || calls[0].Args[3] != "/home/asite" ||
		strings.Join(calls[0].Args[4:], "|") != "htdocs/a.db|b.db" {
		t.Fatalf("%+v", calls)
	}
	if _, err := Inspect(ctx, f, "root", []string{"a.db"}); err == nil {
		t.Error("compte root accepté")
	}
	f.Responses[InspectCommand] = system.FakeResponse{Result: system.Result{Stdout: []byte("ok\t100\thtdocs/a.db\x00")}}
	if _, err := Inspect(ctx, f, "asite", []string{"a.db", "b.db"}); err == nil {
		t.Error("réponse incomplète acceptée")
	}
}

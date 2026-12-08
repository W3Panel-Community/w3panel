package leftovers

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"w3panel/internal/store"
)

// fakeHost : faux serveur pour Scan. Sites en base : alice (www.a.test, fichiers au nom du
// compte) et bob (b.test, fichiers encore au nom du domaine). Restes anciens de « ghost » (compte,
// vhost, fichier cron) et de « fresh » (création en cours : récents, jamais signalés).
func fakeHost(t *testing.T, now time.Time) (*store.DB, Paths) {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := store.Migrate(ctx, db, now); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO site (id, created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache) VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'www.a.test', 'public', 'alice', 0, '', 0, 0)`,
		`INSERT INTO site (id, created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache) VALUES (2, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'static', 'b.test', 'public', 'bob', 0, '', 0, 0)`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	root := t.TempDir()
	p := Paths{GroupFile: filepath.Join(root, "group"), HomeRoot: filepath.Join(root, "home"), VhostDir: filepath.Join(root, "sites-enabled"), CronDir: filepath.Join(root, "cron.d"), PanelGID: os.Getgid()}
	old, recent := now.Add(-2*time.Hour), now.Add(-time.Minute)
	write := func(path, content string, mtime time.Time) {
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
			t.Fatal(err)
		}
		os.Chtimes(path, mtime, mtime)
	}
	mkdir := func(path string, mtime time.Time) {
		os.MkdirAll(path, 0o755)
		os.Chtimes(path, mtime, mtime)
	}
	write(p.GroupFile, "root:x:0:\nwpanel:x:990:\nw3panel-sites:x:980:alice,bob,ghost,fresh,nohome\n", old)
	for _, u := range []string{"alice", "bob", "ghost"} {
		mkdir(filepath.Join(p.HomeRoot, u), old)
	}
	mkdir(filepath.Join(p.HomeRoot, "fresh"), recent)
	cron := "MAILTO=\"\"\n* * * * * x true\n"
	for name, mtime := range map[string]time.Time{
		"alice.conf": old, "b.test.conf": old, "ghost.conf": old, "old.example.test.conf": old, "fresh.conf": recent,
		"w3panel-panel-domain.conf": old, "custom-domain.conf": old, "default": old, "Notes.conf": old,
	} {
		write(filepath.Join(p.VhostDir, name), "server {}\n", mtime)
	}
	write(filepath.Join(p.CronDir, "alice"), cron, old)
	write(filepath.Join(p.CronDir, "ghost"), cron, old)
	write(filepath.Join(p.CronDir, "fresh"), cron, recent)
	write(filepath.Join(p.CronDir, "php"), "# /etc/cron.d/php\n09,39 * * * * root true\n", old)
	write(filepath.Join(p.CronDir, "e2scrub_all"), "30 3 * * 0 root true\n", old)
	return db, p
}

// OPS-01 (G-371) : comptes, vhosts et fichiers cron sans site signalés ; sites connus (sous
// leur compte comme sous leur domaine), vhosts du panneau, fichiers du système et éléments
// récents (création en cours) jamais signalés.
func TestScan(t *testing.T) {
	now := time.Now()
	db, p := fakeHost(t, now)
	r, err := Scan(context.Background(), db, p, now)
	if err != nil {
		t.Fatal(err)
	}
	want := Report{
		Accounts:  []string{"ghost", "nohome"},
		Vhosts:    []string{filepath.Join(p.VhostDir, "ghost.conf"), filepath.Join(p.VhostDir, "old.example.test.conf")},
		CronFiles: []string{filepath.Join(p.CronDir, "ghost")},
	}
	if !reflect.DeepEqual(r, want) {
		t.Fatalf("inventaire :\n%+v\nattendu :\n%+v", r, want)
	}
	if r.Empty() || r.String() == "" {
		t.Error("rapport vide")
	}

	// Vhost d'un autre groupe que wpanel : écrit par l'administrateur, pas signalé.
	p.PanelGID = os.Getgid() + 1
	if r, _ := Scan(context.Background(), db, p, now); len(r.Vhosts) != 0 {
		t.Errorf("vhosts d'un autre groupe signalés : %v", r.Vhosts)
	}
}

// Serveur propre : rien à signaler ; dossiers absents tolérés.
func TestScanClean(t *testing.T) {
	now := time.Now()
	db, p := fakeHost(t, now)
	os.WriteFile(p.GroupFile, []byte("w3panel-sites:x:980:alice,bob\n"), 0o644)
	p.VhostDir, p.CronDir = filepath.Join(t.TempDir(), "absent"), filepath.Join(t.TempDir(), "absent")
	r, err := Scan(context.Background(), db, p, now)
	if err != nil || !r.Empty() {
		t.Fatalf("%+v %v", r, err)
	}
}

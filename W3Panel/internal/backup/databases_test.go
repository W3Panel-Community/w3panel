package backup

import (
	"context"
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"w3panel/internal/databases"
	"w3panel/internal/mysqladmin"
	"w3panel/internal/secret"
	"w3panel/internal/store"
	"w3panel/internal/system"
)

func fixture(t *testing.T) (*Databases, *system.Fake) {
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
	c, _ := secret.New([]byte("app-secret"))
	enc, _ := c.Encrypt(`mot"de\passe`)
	for _, q := range []string{
		`INSERT INTO database_server (id, created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, port) VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 1, 1, 'MySQL', '8.0', '127.0.0.1', 'root', '` + enc + `', 3306)`,
		`INSERT INTO site (id, created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache) VALUES (1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'a.test', 'public', 'alice', 0, '', 0, 0)`,
		`INSERT INTO site (id, created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache) VALUES (2, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'php', 'b.test', 'public', 'bob', 0, '', 0, 0)`,
		`INSERT INTO "database" (site_id, database_server_id, created_at, updated_at, name) VALUES (1, 1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'shop')`,
		`INSERT INTO "database" (site_id, database_server_id, created_at, updated_at, name) VALUES (1, 1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'db1')`,
		`INSERT INTO "database" (site_id, database_server_id, created_at, updated_at, name) VALUES (2, 1, '2024-01-01 00:00:00', '2024-01-01 00:00:00', 'blog')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	fake := &system.Fake{}
	now := time.Date(2026, 11, 13, 3, 15, 0, 0, time.UTC)
	return &Databases{DB: db, Databases: &databases.Service{DB: db, Cipher: c, Now: time.Now}, Run: fake, Now: func() time.Time { return now }}, fake
}

func TestBackupDatabases(t *testing.T) {
	b, fake := fixture(t)
	res, err := b.Backup(context.Background(), []string{"db1", " ", ""}, 7)
	if err != nil || len(res.Failed) != 0 || strings.Join(res.Saved, ",") != "shop,blog" {
		t.Fatalf("résultat : %+v %v", res, err)
	}
	var dumps []system.Cmd
	for _, c := range fake.Snapshot() {
		switch c.Program {
		case system.ProgDBExport:
			dumps = append(dumps, c)
		case system.ProgInstall, system.ProgFind:
			if c.As == system.AsRoot {
				t.Fatalf("%s lancé en root", c.Name)
			}
		}
	}
	if len(dumps) != 2 {
		t.Fatalf("%d dumps", len(dumps))
	}
	d := dumps[0]
	wantFile := "/home/alice/backups/databases/shop/2026-11-13/shop_" + strconv.FormatInt(b.Now().Unix(), 10) + ".sql.gz"
	if d.As != system.AsRoot || strings.Join(d.Args, " ") != "shop "+wantFile+" alice gz" {
		t.Fatalf("dump : %v", d.Args)
	}
	if strings.Contains(strings.Join(d.Args, " "), "mot") || string(d.Stdin) != "[client]\nhost=\"127.0.0.1\"\nport=\"3306\"\nuser=\"root\"\npassword=\"mot\\\"de\\\\passe\"\n" {
		t.Fatalf("identifiants : %q", d.Stdin)
	}
	joined := ""
	for _, c := range fake.Snapshot() {
		if c.As == "alice" && c.Program == system.ProgFind {
			joined += strings.Join(c.Args, " ") + "\n"
		}
	}
	for _, want := range []string{"-type d -exec /usr/bin/chmod 750", "-type f -exec /usr/bin/chmod 640", "-mindepth 1 -maxdepth 2 -type d -mtime +7 -prune -exec /usr/bin/rm -rf --"} {
		if !strings.Contains(joined, want) {
			t.Errorf("commande absente : %s\n%s", want, joined)
		}
	}
}

func TestBackupContinuesAfterFailure(t *testing.T) {
	b, fake := fixture(t)
	fake.Responses = map[string]system.FakeResponse{"dump de shop": {Err: errors.New("exit status 2")}}
	res, err := b.Backup(context.Background(), nil, 7)
	if err != nil || res.Failed["shop"] == nil || strings.Join(res.Saved, ",") != "db1,blog" {
		t.Fatalf("résultat : %+v %v", res, err)
	}
}

func TestClientOptionsRejectsControlCharacters(t *testing.T) {
	if _, err := databases.ClientOptions(mysqladmin.Server{Host: "h", Port: 3306, User: "u", Password: "a\nhost=evil"}); err == nil {
		t.Fatal("saut de ligne accepté")
	}
}

// Sauvegarde d'un seul site (API des sauvegardes) : ses bases seulement ; une base en échec
// n'arrête pas les autres, mais l'erreur est rendue.
func TestBackupSite(t *testing.T) {
	b, fake := fixture(t)
	if err := b.BackupSite(context.Background(), "alice"); err != nil {
		t.Fatal(err)
	}
	var dumped []string
	for _, c := range fake.Snapshot() {
		if c.Program == system.ProgDBExport {
			dumped = append(dumped, c.Args[0]+"@"+c.Args[2])
		}
	}
	if strings.Join(dumped, ",") != "db1@alice,shop@alice" {
		t.Fatalf("bases sauvegardées : %v", dumped)
	}
	b, fake = fixture(t)
	fake.Responses = map[string]system.FakeResponse{"dump de shop": {Err: errors.New("exit status 2")}}
	if err := b.BackupSite(context.Background(), "alice"); err == nil || !strings.Contains(err.Error(), "shop") {
		t.Fatalf("échec non rendu : %v", err)
	}
	if err := b.BackupSite(context.Background(), "nobody-here"); err != nil {
		t.Fatalf("site sans base : %v", err)
	}
}

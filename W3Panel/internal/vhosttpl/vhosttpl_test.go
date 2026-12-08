package vhosttpl

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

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

func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, c := range files {
		full := filepath.Join(root, p)
		os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestParse(t *testing.T) {
	tp, _ := Parse("#{\"rootDirectory\":\"/public/\",\"phpVersion\":8.3,\"varnishCacheSettings\":{\"controller\":\"wordpress\",\"excludes\":[\"^/wp-admin/\"]}}\n\n  server { {{server_name}} }  \n")
	if tp.RootDirectory != "public" || tp.PHPVersion != "8.3" || tp.Template != "server { {{server_name}} }" ||
		tp.VarnishSettings != `{"controller":"wordpress","excludes":["^\/wp-admin\/"]}` {
		t.Fatalf("%+v", tp)
	}
	tp, _ = Parse("# pas du json\nserver {}")
	if tp.Template != "server {}" || tp.RootDirectory != "" {
		t.Fatalf("métadonnées illisibles : %+v", tp)
	}
	tp, _ = Parse("  server {}\n")
	if tp.Template != "server {}" {
		t.Fatalf("sans métadonnées : %+v", tp)
	}
	tp, _ = Parse("#{\"rootDirectory\":\"\",\"phpVersion\":\"0\",\"varnishCacheSettings\":[]}\nx")
	if tp.RootDirectory != "" || tp.PHPVersion != "" || tp.VarnishSettings != "" {
		t.Fatalf("valeurs vides : %+v", tp)
	}
}

func TestImport(t *testing.T) {
	db := openDB(t)
	dir := t.TempDir()
	write(t, dir, map[string]string{
		"wordpress/WordPress":    "#{\"phpVersion\":\"8.3\"}\nserver { wp }",
		"laravel/sub/Laravel 11": "#{\"rootDirectory\":\"public\"}\nserver { laravel }",
		"laravel/.hidden":        "server { caché }",
		"laravel/Empty":          "   ",
		".git/config":            "x",
		"static/Static":          "server { static }",
	})
	db.Exec(`INSERT INTO vhost_template (created_at, updated_at, name, template, type) VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'Old System', 'x', 1), ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 'Mine', 'x', 100)`)
	n, err := Import(ctx, db, dir, time.Now())
	if err != nil || n != 3 {
		t.Fatalf("%d %v", n, err)
	}
	list, _ := List(ctx, db)
	var names []string
	for _, l := range list {
		names = append(names, l.Name+":"+l.TypeLabel())
	}
	if got := join(names); got != "Laravel 11:System,Mine:Custom,Static:System,WordPress:System" {
		t.Fatalf("modèles : %s", got)
	}
	l, _ := Get(ctx, db, "Laravel 11")
	if l.RootDirectory != "public" || l.Template != "server { laravel }" {
		t.Fatalf("%+v", l)
	}
	// Un nom pris par un modèle personnalisé annule tout l'import.
	write(t, dir, map[string]string{"custom/Mine": "server {}"})
	if _, err := Import(ctx, db, dir, time.Now()); err == nil {
		t.Fatal("conflit avec un modèle personnalisé accepté")
	}
	if list2, _ := List(ctx, db); len(list2) != 4 {
		t.Fatalf("import partiel : %d modèles", len(list2))
	}
	os.Remove(filepath.Join(dir, "custom/Mine"))
	write(t, dir, map[string]string{"other/Static": "server {}"})
	if _, err := Import(ctx, db, dir, time.Now()); err == nil {
		t.Fatal("nom en double accepté")
	}
	var de ErrDirectory
	if _, err := Import(ctx, db, filepath.Join(dir, "nope"), time.Now()); !errors.As(err, &de) {
		t.Fatalf("dossier absent : %v", err)
	}
	if _, err := Import(ctx, db, t.TempDir(), time.Now()); !errors.Is(err, ErrNoTemplates) {
		t.Fatalf("dossier vide : %v", err)
	}
}

func join(s []string) string {
	out := ""
	for i, x := range s {
		if i > 0 {
			out += ","
		}
		out += x
	}
	return out
}

func TestAddDelete(t *testing.T) {
	db := openDB(t)
	now := time.Now()
	if err := Add(ctx, db, "App", "  ", now); !errors.Is(err, ErrEmpty) {
		t.Fatal(err)
	}
	if err := Add(ctx, db, "App", "server { {{root}} }", now); err == nil || err.Error() != `Placeholder "{{server_name}}" is required and missing.` {
		t.Fatal(err)
	}
	if err := Add(ctx, db, "App", "#{\"rootDirectory\":\"web\"}\nserver { {{server_name}} {{root}} }", now); err != nil {
		t.Fatal(err)
	}
	got, _ := Get(ctx, db, "App")
	if got.Type != TypeCustom || got.RootDirectory != "web" || got.Template != "server { {{server_name}} {{root}} }" {
		t.Fatalf("%+v", got)
	}
	if err := Add(ctx, db, "App", "server { {{server_name}} {{root}} }", now); err == nil || err.Error() != `Vhost Template "App" already exist.` {
		t.Fatal(err)
	}
	if err := Delete(ctx, db, "App"); err != nil {
		t.Fatal(err)
	}
	if err := Delete(ctx, db, "App"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
}

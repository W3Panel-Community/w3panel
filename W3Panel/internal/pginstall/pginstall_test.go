package pginstall

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"w3panel/internal/store"
	"w3panel/internal/system"
)

func newService(t *testing.T) (*Service, *system.Fake) {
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
	fake := &system.Fake{Responses: map[string]system.FakeResponse{}}
	return &Service{Run: fake, DB: db}, fake
}

func addServer(t *testing.T, s *Service, engine string, port int) {
	t.Helper()
	if _, err := s.DB.Exec(`INSERT INTO database_server (created_at, updated_at, is_active, is_default, engine, version, host, user_name, password, port)
		VALUES ('2024-01-01 00:00:00', '2024-01-01 00:00:00', 1, 1, ?, '1', 'db.example.test', 'admin', 'x', ?)`, engine, port); err != nil {
		t.Fatal(err)
	}
}

func starts(f *system.Fake) int {
	n := 0
	for _, c := range f.Calls {
		if c.Name == "postgresql install" {
			n++
		}
	}
	return n
}

// Lancement (G-064) : commande root fixe, sans argument venu de la requête ; refus si un serveur
// PostgreSQL est enregistré (même distant) ou si une installation tourne ; codes du script
// (3 : en cours, 4 : déjà enregistré) traduits en refus.
func TestStart(t *testing.T) {
	ctx := context.Background()
	s, fake := newService(t)
	addServer(t, s, "MySQL", 3306) // un serveur MariaDB ne compte pas
	if done, err := s.Registered(ctx); err != nil || done {
		t.Fatalf("enregistré : %v %v", done, err)
	}
	if err := s.Start(ctx); err != nil {
		t.Fatal(err)
	}
	c := fake.Calls[len(fake.Calls)-1]
	if c.Program != system.ProgPostgreSQL || !slices.Equal(c.Args, []string{"start", "install"}) || c.As != system.AsRoot {
		t.Fatalf("commande : %+v", c)
	}

	fake.Responses["postgresql status"] = system.FakeResponse{Result: system.Result{Stdout: []byte("action=install\nversion=18\nstatus=running\n--\n")}}
	if err := s.Start(ctx); !errors.Is(err, ErrBusy) {
		t.Errorf("installation en cours : %v", err)
	}
	delete(fake.Responses, "postgresql status")
	for code, want := range map[int]error{3: ErrBusy, 4: ErrInstalled} {
		fake.Responses["postgresql install"] = system.FakeResponse{Err: &system.Error{Name: "postgresql install", Code: code}}
		if err := s.Start(ctx); !errors.Is(err, want) || !Refusal(err) {
			t.Errorf("code %d : %v", code, err)
		}
	}
	fake.Responses["postgresql install"] = system.FakeResponse{Err: &system.Error{Name: "postgresql install", Code: 1}}
	if err := s.Start(ctx); err == nil || Refusal(err) {
		t.Errorf("panne prise pour un refus : %v", err)
	}
	delete(fake.Responses, "postgresql install")

	addServer(t, s, "PostgreSQL", 5432)
	n := starts(fake)
	if err := s.Start(ctx); !errors.Is(err, ErrInstalled) || starts(fake) != n {
		t.Errorf("serveur PostgreSQL enregistré : %v", err)
	}
}

// État : sortie du script lue comme celle des versions de PHP.
func TestStatus(t *testing.T) {
	s, fake := newService(t)
	if j, err := s.Status(context.Background()); err != nil || j.Status != "" {
		t.Fatalf("aucune installation : %+v %v", j, err)
	}
	fake.Responses["postgresql status"] = system.FakeResponse{Result: system.Result{Stdout: []byte("action=install\nversion=18\nstatus=failed\nmessage=paquets\n--\nE: erreur\n")}}
	j, err := s.Status(context.Background())
	if err != nil || j.Status != "failed" || j.Version != "18" || j.Message != "paquets" || j.Log != "E: erreur" || j.Running() {
		t.Errorf("état : %+v %v", j, err)
	}
}

// Outils manquants (G-065) : psql, pg_dump et pgsql de chaque PHP-FPM installé ; une version de
// PHP sans PHP-FPM ne compte pas.
func TestClientMissing(t *testing.T) {
	s, _ := newService(t)
	s.BinDir, s.PHPDir = t.TempDir(), t.TempDir()
	for _, v := range []string{"8.4", "8.3"} {
		os.MkdirAll(filepath.Join(s.PHPDir, v, "fpm"), 0o755)
	}
	os.MkdirAll(filepath.Join(s.PHPDir, "7.4", "cli"), 0o755) // sans PHP-FPM
	if got := s.ClientMissing(); !slices.Equal(got, []string{"psql", "pg_dump", "php8.4-pgsql", "php8.3-pgsql"}) {
		t.Fatalf("manquants : %v", got)
	}
	os.WriteFile(filepath.Join(s.BinDir, "psql"), []byte("#!/bin/true\n"), 0o755)
	os.WriteFile(filepath.Join(s.BinDir, "pg_dump"), []byte("x"), 0o644) // non exécutable
	os.MkdirAll(filepath.Join(s.PHPDir, "8.4", "mods-available"), 0o755)
	os.WriteFile(filepath.Join(s.PHPDir, "8.4", "mods-available", "pgsql.ini"), nil, 0o644)
	if got := s.ClientMissing(); !slices.Equal(got, []string{"pg_dump", "php8.3-pgsql"}) {
		t.Fatalf("manquants : %v", got)
	}
	os.Chmod(filepath.Join(s.BinDir, "pg_dump"), 0o755)
	os.MkdirAll(filepath.Join(s.PHPDir, "8.3", "mods-available"), 0o755)
	os.WriteFile(filepath.Join(s.PHPDir, "8.3", "mods-available", "pgsql.ini"), nil, 0o644)
	if got := s.ClientMissing(); len(got) != 0 {
		t.Fatalf("manquants : %v", got)
	}
}

// Lancement des outils seuls : serveur PostgreSQL enregistré exigé, outils absents exigés,
// commande « start client » ; code 4 du script traduit en « déjà installés ».
func TestStartClient(t *testing.T) {
	ctx := context.Background()
	s, fake := newService(t)
	s.BinDir, s.PHPDir = t.TempDir(), t.TempDir()
	if err := s.StartClient(ctx); !errors.Is(err, ErrNoServer) || !Refusal(err) {
		t.Fatalf("sans serveur : %v", err)
	}
	addServer(t, s, "PostgreSQL", 5432)
	if err := s.StartClient(ctx); err != nil {
		t.Fatal(err)
	}
	if c := fake.Calls[len(fake.Calls)-1]; c.Program != system.ProgPostgreSQL || !slices.Equal(c.Args, []string{"start", "client"}) || c.As != system.AsRoot {
		t.Fatalf("commande : %+v", c)
	}
	fake.Responses["postgresql client"] = system.FakeResponse{Err: &system.Error{Name: "postgresql client", Code: 4}}
	if err := s.StartClient(ctx); !errors.Is(err, ErrClientInstalled) {
		t.Errorf("code 4 : %v", err)
	}
	delete(fake.Responses, "postgresql client")
	for _, tool := range []string{"psql", "pg_dump"} {
		os.WriteFile(filepath.Join(s.BinDir, tool), []byte("#!/bin/true\n"), 0o755)
	}
	n := len(fake.Calls)
	if err := s.StartClient(ctx); !errors.Is(err, ErrClientInstalled) || len(fake.Calls) != n {
		t.Errorf("outils présents : %v", err)
	}
	if _, err := system.PostgreSQLInstallStart("purge"); err == nil {
		t.Error("action hors liste acceptée")
	}
}

package store

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"
)

// w3panel db backup : copie lisible et complète, 0600, rotation limitée aux copies.
func TestBackupCopiesAndRotates(t *testing.T) {
	ctx := context.Background()
	db, err := Open(ctx, Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := Migrate(ctx, db, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO instance_cpu (created_at, value) VALUES ('2026-11-13 10:00:00', 7)`); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "backups")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "notes.txt") // jamais supprimé
	_ = os.WriteFile(other, []byte("x"), 0o644)

	base := time.Date(2026, 11, 13, 4, 15, 0, 0, time.UTC)
	var last string
	for i := 0; i < 5; i++ {
		last, err = Backup(ctx, db, dir, 3, base.Add(time.Duration(i)*24*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
	}
	if filepath.Base(last) != "db-20261117-041500.sq3" {
		t.Fatal(last)
	}
	st, _ := os.Stat(last)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
	entries, _ := os.ReadDir(dir)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	want := []string{"db-20261115-041500.sq3", "db-20261116-041500.sq3", "db-20261117-041500.sq3", "notes.txt"}
	if len(names) != len(want) {
		t.Fatalf("%v", names)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("%v", names)
		}
	}
	copyDB, err := Open(ctx, Options{Path: last, ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer copyDB.Close()
	var v int
	if err := copyDB.QueryRow(`SELECT value FROM instance_cpu`).Scan(&v); err != nil || v != 7 {
		t.Fatal(v, err)
	}
	if _, err := Backup(ctx, db, dir, 3, base.Add(4*24*time.Hour)); err == nil {
		t.Error("copie existante écrasée")
	}
	if _, err := Backup(ctx, db, dir, 0, base.Add(9*24*time.Hour)); err == nil {
		t.Error("keep 0 accepté")
	}
}

// AM-15 : copie cohérente d'une base ouverte en lecture seule, en 0600 ; destination existante
// refusée.
func TestSnapshot(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	src := filepath.Join(dir, "db.sq3")
	rw, err := Open(ctx, Options{Path: src, Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	rw.ExecContext(ctx, `CREATE TABLE t (v TEXT)`)
	rw.ExecContext(ctx, `INSERT INTO t VALUES ('a'), ('b')`)
	rw.Close()
	ro, err := Open(ctx, Options{Path: src, ReadOnly: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	dest := filepath.Join(t.TempDir(), "db.sq3")
	if err := Snapshot(ctx, ro, dest); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(dest); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("copie : %v %v", st, err)
	}
	cp, err := Open(ctx, Options{Path: dest, ReadOnly: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer cp.Close()
	var n int
	if cp.QueryRowContext(ctx, `SELECT COUNT(*) FROM t`).Scan(&n); n != 2 {
		t.Fatalf("copie incomplète : %d", n)
	}
	if err := Snapshot(ctx, ro, dest); err == nil {
		t.Fatal("destination existante écrasée")
	}
	for _, f := range []string{src + "-journal", src + "-wal"} {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("%s créé par la copie en lecture seule", f)
		}
	}
}

package uiskin

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"w3panel/internal/store"
)

func testDB(t *testing.T) *store.DB {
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
	return db
}

// Thème du compte : liste fermée de 8 thèmes, défaut sans choix, choix propre à chaque compte,
// défaut qui retire la ligne, thème inconnu refusé, ligne supprimée avec le compte.
func TestSkinPerAccount(t *testing.T) {
	ctx := context.Background()
	db := testDB(t)
	if len(Skins) != 8 || !Valid("ocean") || Valid("") || Valid("../x") {
		t.Fatal("liste des thèmes")
	}
	for _, u := range []int64{1, 2} {
		if _, err := db.ExecContext(ctx, `INSERT INTO user (id, created_at, updated_at, user_name, first_name, last_name, email, password, role, mfa, mfa_secret, status)
			VALUES (?, '2026-01-01 00:00:00', '2026-01-01 00:00:00', ?, 'a', 'b', ?, 'x', 'ROLE_USER', 0, ?, 1)`, u, fmt.Sprint("u", u), fmt.Sprint("u", u, "@example.com"), fmt.Sprint("MFA", u)); err != nil {
			t.Fatal(err)
		}
	}
	if Get(ctx, db, 1) != Default {
		t.Fatal("défaut attendu")
	}
	if err := Set(ctx, db, 1, "amethyst", time.Now()); err != nil || Get(ctx, db, 1) != "amethyst" || Get(ctx, db, 2) != Default {
		t.Fatalf("choix du compte : %v", err)
	}
	if err := Set(ctx, db, 1, "inconnu", time.Now()); err != ErrUnknown || Get(ctx, db, 1) != "amethyst" {
		t.Fatal("thème inconnu accepté")
	}
	db.ExecContext(ctx, `UPDATE w3panel_user_skin SET skin = 'retire' WHERE user_id = 1`)
	if Get(ctx, db, 1) != Default {
		t.Fatal("valeur enregistrée qui n'est plus proposée")
	}
	Set(ctx, db, 1, Default, time.Now())
	var n int
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM w3panel_user_skin`).Scan(&n)
	if n != 0 {
		t.Fatal("défaut gardé en base")
	}
	Set(ctx, db, 2, "ocean", time.Now())
	db.ExecContext(ctx, `DELETE FROM user WHERE id = 2`)
	db.QueryRowContext(ctx, `SELECT COUNT(*) FROM w3panel_user_skin`).Scan(&n)
	if n != 0 {
		t.Fatal("thème gardé après la suppression du compte")
	}
}

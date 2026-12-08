package account

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"testing"
)

// Lectures utilisées par l'API (sorties de ses gestionnaires, audit de l'API, API-7).
func TestTimezoneNameAndLastActiveAdmin(t *testing.T) {
	s, _ := setup(t)
	repo := Repo{DB: s.DB}
	id, err := repo.TimezoneID(ctx, "Europe/Paris")
	if err != nil || id == 0 {
		t.Fatal(id, err)
	}
	if name, err := repo.TimezoneName(ctx, id); err != nil || name != "Europe/Paris" {
		t.Fatalf("%q %v", name, err)
	}
	if name, err := repo.TimezoneName(ctx, 999999); err != nil || name != "" {
		t.Fatalf("fuseau inconnu : %q %v", name, err)
	}

	// Suppression qui garde un administrateur actif (AX-17) : le seul administrateur actif ne
	// part pas ; un Utilisateur, un administrateur désactivé ou un administrateur parmi deux, si.
	adminID := addUser(t, s, "ada", "x", RoleAdmin, false, true, "SECRETADA")
	userID := addUser(t, s, "bob", "x", RoleUser, false, true, "SECRETBOB")
	offID := addUser(t, s, "eve", "x", RoleAdmin, false, false, "SECRETEVE")
	if err := repo.DeleteKeepingAdmin(ctx, adminID); !errors.Is(err, ErrLastAdmin) {
		t.Fatalf("dernier administrateur actif supprimé : %v", err)
	}
	for _, id := range []int64{userID, offID} {
		if err := repo.DeleteKeepingAdmin(ctx, id); err != nil {
			t.Fatalf("compte %d : %v", id, err)
		}
	}
	if err := repo.DeleteKeepingAdmin(ctx, 999999); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("compte inconnu : %v", err)
	}
	// Deux administrateurs actifs supprimés en même temps : un seul part.
	otherID := addUser(t, s, "zoe", "x", RoleAdmin, false, true, "SECRETZOE")
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, id := range []int64{adminID, otherID} {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = repo.DeleteKeepingAdmin(ctx, id) }()
	}
	wg.Wait()
	var admins int
	s.DB.QueryRow(`SELECT COUNT(*) FROM user WHERE role = ? AND status = 1`, RoleAdmin).Scan(&admins)
	if admins != 1 || (errs[0] == nil) == (errs[1] == nil) {
		t.Fatalf("suppressions simultanées : %d administrateur(s) actif(s), erreurs %v", admins, errs)
	}
}

// fakeKeys compte les révocations demandées (G-211).
type fakeKeys struct {
	ids []int64
	err error
}

func (k *fakeKeys) RevokeUser(_ context.Context, id int64) (int64, error) {
	k.ids = append(k.ids, id)
	return 2, k.err
}

// Suppression commune au panneau, à l'API et à wpanelctl (G-211, AG-62) : dernier
// administrateur actif refusé sans rien révoquer ; sinon sessions du compte fermées (celles
// des autres gardées) et clés d'API révoquées ; échec de la révocation rendu à part, le
// compte étant supprimé.
func TestDeleteUserKeepsAdminClosesSessionsRevokesKeys(t *testing.T) {
	s, _ := setup(t)
	repo := Repo{DB: s.DB}
	adaID := addUser(t, s, "ada", "x", RoleAdmin, false, true, "SECRETADA")
	keys := &fakeKeys{}
	if _, err := repo.DeleteUser(ctx, adaID, keys); !errors.Is(err, ErrLastAdmin) || len(keys.ids) != 0 {
		t.Fatalf("dernier administrateur : %v, révocations %v", err, keys.ids)
	}
	bobID := addUser(t, s, "bob", "x", RoleUser, false, true, "SECRETBOB")
	for i, uid := range []int64{bobID, bobID, adaID} {
		if _, err := s.DB.ExecContext(ctx, `INSERT INTO w3panel_session (id_hash, data, created_at, last_seen_at) VALUES (?, ?, 0, 0)`,
			fmt.Sprintf("h%d", i), fmt.Sprintf(`{"uid":%d}`, uid)); err != nil {
			t.Fatal(err)
		}
	}
	res, err := repo.DeleteUser(ctx, bobID, keys)
	if err != nil || res.RevokedKeys != 2 || res.KeysErr != nil || len(keys.ids) != 1 || keys.ids[0] != bobID {
		t.Fatalf("suppression : %+v %v %v", res, err, keys.ids)
	}
	var left int
	s.DB.QueryRow(`SELECT COUNT(*) FROM w3panel_session`).Scan(&left)
	if left != 1 {
		t.Fatalf("sessions restantes : %d (1 attendue, celle d'ada)", left)
	}
	if u, _ := repo.ByID(ctx, bobID); u != nil {
		t.Fatal("compte non supprimé")
	}
	// Base de l'API illisible : compte supprimé, erreur rendue à part ; keys nil : rien.
	eveID := addUser(t, s, "eve", "x", RoleUser, false, true, "SECRETEVE")
	keys.err = errors.New("base de l'API illisible")
	if res, err := repo.DeleteUser(ctx, eveID, keys); err != nil || res.KeysErr == nil {
		t.Fatalf("révocation en échec : %+v %v", res, err)
	}
	zoeID := addUser(t, s, "zoe", "x", RoleUser, false, true, "SECRETZOE")
	if res, err := repo.DeleteUser(ctx, zoeID, nil); err != nil || res.RevokedKeys != 0 || res.KeysErr != nil {
		t.Fatalf("sans base de l'API : %+v %v", res, err)
	}
}

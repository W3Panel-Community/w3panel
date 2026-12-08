package databases

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"w3panel/internal/mysqladmin"
)

// limitingAdmin : fakeAdmin qui sait plafonner les connexions (comme mysqladmin.Admin).
type limitingAdmin struct {
	*fakeAdmin
	max    int
	limits []string
}

func (l *limitingAdmin) SetMaxUserConnections(n int) { l.max = n }
func (l *limitingAdmin) LimitUserConnections(_ context.Context, u string, n int) error {
	l.limits = append(l.limits, u+"="+strconv.Itoa(n))
	return nil
}

// ARC-17 (audit du 3 déc. 2026) : plafond par défaut de 30 connexions, réglable ; posé sur les
// utilisateurs créés (SetMaxUserConnections à l'ouverture) et réappliqué à tous les existants.
func TestMaxUserConnections(t *testing.T) {
	s, fa, _ := setup(t)
	la := &limitingAdmin{fakeAdmin: fa}
	s.Open = func(context.Context, mysqladmin.Server) (Admin, error) { return la, nil }
	if n := s.MaxUserConnections(ctx); n != 30 {
		t.Fatalf("défaut : %d", n)
	}
	if _, err := s.AddDatabase(ctx, 1, "shopdb", "shopuser", "secret123456"); err != nil {
		t.Fatal(err)
	}
	if la.max != 30 {
		t.Fatalf("plafond donné au moteur à la création : %d", la.max)
	}
	n, err := s.SetMaxUserConnections(ctx, 45)
	if err != nil || n != 1 || strings.Join(la.limits, ",") != "shopuser=45" || s.MaxUserConnections(ctx) != 45 {
		t.Fatalf("réglage : %d %v %v", n, err, la.limits)
	}
	for _, bad := range []int{-1, mysqladmin.MaxUserConnectionsLimit + 1} {
		if _, err := s.SetMaxUserConnections(ctx, bad); err == nil || s.MaxUserConnections(ctx) != 45 {
			t.Errorf("%d accepté", bad)
		}
	}
	// Valeur illisible dans la base : retour au défaut.
	s.DB.Exec(`UPDATE config SET value = 'x' WHERE "key" = ?`, ConfigMaxUserConnections)
	if n := s.MaxUserConnections(ctx); n != 30 {
		t.Fatalf("valeur illisible : %d", n)
	}
}

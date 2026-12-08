//go:build timing

package account

import (
	"testing"
	"time"

	"w3panel/internal/auth"
)

// TestDummyHashTiming (AF-20) : comparer l'empreinte factice prend le même temps qu'un vrai mot
// de passe (mesuré, à 25 % près). Hors de « make test » (G-275, LP-AUDIT-175 : échecs
// intermittents sur les machines de CI chargées, sans différence réelle) ; à lancer sur une
// machine au repos : go test -tags timing ./internal/account/.
func TestDummyHashTiming(t *testing.T) {
	real, err := auth.HashPassword("mot de passe réel")
	if err != nil {
		t.Fatal(err)
	}
	// Mesures alternées entre les deux empreintes, après un calcul de chauffe : mesurer l'une puis
	// l'autre faisait payer le premier calcul (à froid) à la première.
	auth.VerifyPassword(real, "essai")
	d, r := time.Hour, time.Hour
	for range 5 {
		for _, m := range []struct {
			h    string
			best *time.Duration
		}{{dummyHash, &d}, {real, &r}} {
			start := time.Now()
			auth.VerifyPassword(m.h, "essai")
			*m.best = min(*m.best, time.Since(start))
		}
	}
	if d > r*5/4 || r > d*5/4 {
		t.Fatalf("durées : compte inconnu %v, compte réel %v", d, r)
	}
}

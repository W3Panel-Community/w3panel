package auth

import (
	"strings"
	"testing"
	"time"
)

// Seuils changés à chaud (G-397) : nouveau seuil et nouvelle durée appliqués aux échecs
// suivants ; liste des blocages (début, fin) ; effacement sélectif.
func TestLimiterPolicyBlocksClear(t *testing.T) {
	l := NewLimiter()
	now := time.Unix(1_800_000_000, 0)
	l.SetPolicy(3, 10*time.Minute, time.Hour)
	if l.BlockDuration() != time.Hour {
		t.Fatalf("durée : %v", l.BlockDuration())
	}
	for i := 0; i < 3; i++ {
		if !l.Reserve(now, Key{Name: "login-ip:203.0.113.5"}) {
			t.Fatalf("essai %d refusé avant le seuil", i+1)
		}
	}
	if l.Reserve(now.Add(59*time.Minute), Key{Name: "login-ip:203.0.113.5"}) {
		t.Fatal("adresse non bloquée pendant l'heure")
	}
	l.Reserve(now, Key{Name: "login-ip:198.51.100.7"}) // un seul échec : pas bloquée
	bl := l.Blocks(now.Add(time.Minute))
	if len(bl) != 1 || bl[0].Key != "login-ip:203.0.113.5" || !bl[0].Since.Equal(now) || !bl[0].Until.Equal(now.Add(time.Hour)) {
		t.Fatalf("blocages : %+v", bl)
	}
	if got := l.Blocks(now.Add(time.Hour)); len(got) != 0 {
		t.Fatalf("blocage expiré encore listé : %+v", got)
	}
	if n := l.Clear(func(k string) bool { return strings.HasSuffix(k, "203.0.113.5") }); n != 1 {
		t.Fatalf("effacées : %d", n)
	}
	if !l.Reserve(now.Add(2*time.Minute), Key{Name: "login-ip:203.0.113.5"}) {
		t.Fatal("adresse toujours bloquée après effacement")
	}
	if len(l.Blocks(now)) != 0 {
		t.Fatal("blocage resté après effacement")
	}
}

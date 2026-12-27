package auth

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Seuils changés à chaud (G-397) : nouveau seuil et nouvelle durée appliqués aux échecs
// suivants ; liste des blocages (début, fin) ; effacement sélectif.
// La table d'un limiteur est plafonnée sans perdre ce qui protège : un blocage en cours et un
// compte déjà visé par plusieurs échecs survivent à une table remplie par des essais isolés.
func TestLimiterTableIsCapped(t *testing.T) {
	l := NewLimiter()
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	for range l.Max {
		l.Fail(now, "bloquee")
	}
	l.Reserve(now, Key{Name: "compte", Max: 50})
	l.Reserve(now, Key{Name: "compte", Max: 50})
	largest := 0
	for i := range maxLimiterKeys + 20 {
		now = now.Add(time.Millisecond)
		if i%2 == 0 {
			l.Fail(now, fmt.Sprint("essai-", i))
		} else {
			l.Reserve(now, Key{Name: fmt.Sprint("essai-", i)})
		}
		largest = max(largest, len(l.entries))
	}
	if largest > maxLimiterKeys {
		t.Fatalf("table de %d clés, plafond %d", largest, maxLimiterKeys)
	}
	if !l.Blocked(now, "bloquee") {
		t.Error("blocage perdu en remplissant la table")
	}
	if e := l.entries["compte"]; e == nil || len(e.failures) != 2 {
		t.Errorf("échecs du compte visé perdus : %+v", e)
	}
	if l.entries["essai-0"] != nil || l.entries[fmt.Sprint("essai-", maxLimiterKeys+19)] == nil {
		t.Error("les essais isolés les plus anciens doivent partir d'abord")
	}
}

// Table remplie de clés toutes bloquées : le plafond tient, et les blocages qui finissent le plus
// tard restent.
func TestLimiterTableCappedWhenAllBlocked(t *testing.T) {
	l := NewLimiter()
	l.Max = 1
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	for i := range maxLimiterKeys + 1 {
		now = now.Add(time.Millisecond)
		l.Fail(now, fmt.Sprint("b-", i))
	}
	if n := len(l.entries); n != maxLimiterKeys*9/10 {
		t.Fatalf("%d clés", n)
	}
	if l.Blocked(now, "b-0") || !l.Blocked(now, fmt.Sprint("b-", maxLimiterKeys)) {
		t.Error("les blocages les plus récents doivent rester")
	}
}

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

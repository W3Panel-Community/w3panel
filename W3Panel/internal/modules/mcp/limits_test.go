package mcp

import (
	"fmt"
	"testing"
	"time"
)

// Jetons refusés : une adresse IPv6 compte pour son /64 ; failuresMax refus depuis autant
// d'adresses d'un même /64 le bloquent en entier, un autre /64 passe.
func TestFailuresPerIPv6Network(t *testing.T) {
	var l limiter
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < failuresMax; i++ {
		ip := fmt.Sprintf("2001:db8:0:1::%x", i+1)
		if b, _ := l.blocked(client{ip: ip}, now); b {
			t.Fatalf("bloquée au refus %d", i+1)
		}
		if got := l.fail(client{ip: ip}, now); got != (i == failuresMax-1) {
			t.Fatalf("refus %d : blocage annoncé %v", i+1, got)
		}
	}
	if b, wait := l.blocked(client{ip: "2001:db8:0:1::ffff"}, now); !b || wait != blockFor {
		t.Errorf("même /64 : bloquée %v, attente %v", b, wait)
	}
	if b, _ := l.blocked(client{ip: "2001:db8:0:2::1"}, now); b {
		t.Error("autre /64 bloqué")
	}
}

// La table des adresses refusées est plafonnée, et une adresse bloquée le reste quand d'autres la
// remplissent.
func TestFailedAddressesAreCapped(t *testing.T) {
	l := &limiter{}
	now := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	for range failuresMax {
		l.fail(client{ip: "192.0.2.1"}, now)
	}
	largest := 0
	for i := range maxFailedAddrs + 20 {
		l.fail(client{ip: fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255)}, now)
		largest = max(largest, len(l.fails))
	}
	if largest > maxFailedAddrs {
		t.Fatalf("table de %d adresses, plafond %d", largest, maxFailedAddrs)
	}
	if ok, _ := l.blocked(client{ip: "192.0.2.1"}, now); !ok {
		t.Error("blocage perdu en remplissant la table")
	}
	// Table remplie d'adresses toutes bloquées : elle repart de zéro, l'adresse en cours comprise.
	for i := range maxFailedAddrs {
		l.fails[fmt.Sprint(i)] = &failures{start: now, blockedUntil: now.Add(blockFor)}
	}
	l.fail(client{ip: "198.51.100.7"}, now)
	if len(l.fails) != 1 || l.fails["198.51.100.7"] == nil {
		t.Errorf("%d adresses après une table de blocages pleine", len(l.fails))
	}
}

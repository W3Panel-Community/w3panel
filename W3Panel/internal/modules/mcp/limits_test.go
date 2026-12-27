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
		if b, _ := l.blocked(ip, now); b {
			t.Fatalf("bloquée au refus %d", i+1)
		}
		if got := l.fail(ip, now); got != (i == failuresMax-1) {
			t.Fatalf("refus %d : blocage annoncé %v", i+1, got)
		}
	}
	if b, wait := l.blocked("2001:db8:0:1::ffff", now); !b || wait != blockFor {
		t.Errorf("même /64 : bloquée %v, attente %v", b, wait)
	}
	if b, _ := l.blocked("2001:db8:0:2::1", now); b {
		t.Error("autre /64 bloqué")
	}
}

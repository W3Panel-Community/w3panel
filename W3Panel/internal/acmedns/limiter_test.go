package acmedns

import (
	"fmt"
	"net/netip"
	"testing"
	"time"
)

// G-203 (AG-16) : table du limiteur bornée. Au-delà de maxBuckets sources récentes, une source
// nouvelle est refusée (les sources connues gardent leur seau) ; une minute plus tard, les
// sources inactives sont retirées et une nouvelle passe. Une adresse IPv6 compte pour son /64 :
// une machine qui change d'adresse dans son /64 n'obtient pas de seau neuf.
func TestLimiterBounded(t *testing.T) {
	var l limiter
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	for i := 0; i < maxBuckets; i++ {
		a := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		if !l.allow(a, now) {
			t.Fatalf("source %d refusée avant la borne", i)
		}
	}
	if len(l.buckets) != maxBuckets {
		t.Fatalf("table : %d", len(l.buckets))
	}
	if l.allow(netip.MustParseAddr("192.0.2.1"), now) {
		t.Fatal("source nouvelle acceptée au-delà de la borne")
	}
	if !l.allow(netip.AddrFrom4([4]byte{10, 0, 0, 1}), now) {
		t.Fatal("source connue refusée")
	}
	if !l.allow(netip.MustParseAddr("192.0.2.1"), now.Add(61*time.Second)) || len(l.buckets) > 2 {
		t.Fatalf("après une minute : %d sources gardées", len(l.buckets))
	}

	// /64 commun : le seau est partagé ; un autre /64 a le sien.
	var v6 limiter
	for i := 0; i < udpBurst; i++ {
		if !v6.allow(netip.MustParseAddr(fmt.Sprintf("2001:db8:1:2::%x", i+1)), now) {
			t.Fatalf("question %d refusée", i)
		}
	}
	if v6.allow(netip.MustParseAddr("2001:db8:1:2:ffff::1"), now) {
		t.Fatal("même /64, adresse nouvelle : seau neuf")
	}
	if !v6.allow(netip.MustParseAddr("2001:db8:1:3::1"), now) {
		t.Fatal("autre /64 refusé")
	}
	// IPv4 en forme IPv6 (::ffff:a.b.c.d) : même source que l'adresse IPv4.
	if limiterKey(netip.MustParseAddr("::ffff:192.0.2.7")) != limiterKey(netip.MustParseAddr("192.0.2.7")) {
		t.Fatal("adresse IPv4 en forme IPv6 comptée à part")
	}
}

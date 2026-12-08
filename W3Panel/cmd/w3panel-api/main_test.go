package main

import (
	"testing"
	"time"
)

// Durée de validité d'une clé (« keys create|renew --expires-in ») : jours ou heures ; vide :
// la clé n'expire pas ; toute autre forme est refusée.
func TestParseExpiresIn(t *testing.T) {
	now := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	for _, in := range []string{"", "never", " never "} {
		if got, err := parseExpiresIn(in, now); err != nil || got != nil {
			t.Fatalf("%q : %v %v", in, got, err)
		}
	}
	for in, want := range map[string]time.Time{"90d": now.AddDate(0, 0, 90), " 12h ": now.Add(12 * time.Hour), "1d": now.Add(24 * time.Hour)} {
		if got, err := parseExpiresIn(in, now); err != nil || got == nil || !got.Equal(want) {
			t.Errorf("%q : %v %v", in, got, err)
		}
	}
	for _, in := range []string{"90", "d", "0d", "-1d", "1.5d", "3w", "90 d", "h", "999999999d", "jamais"} {
		if got, err := parseExpiresIn(in, now); err == nil {
			t.Errorf("%q accepté : %v", in, got)
		}
	}
}

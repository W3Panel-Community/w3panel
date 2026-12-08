package sitesecurity

import (
	"net/netip"
	"sync"
	"testing"
	"time"
)

// C3 : plages relues au plus une fois par période, de nouveau si l'horloge recule ; appels
// concurrents sans course (go test -race).
func TestRangesCache(t *testing.T) {
	reads := 0
	want := []netip.Prefix{netip.MustParsePrefix("162.158.0.0/15")}
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	c := &RangesCache{Source: func() []netip.Prefix { reads++; return want }, TTL: time.Minute, Now: func() time.Time { return now }}
	if got := c.Ranges(); len(got) != 1 || got[0] != want[0] || reads != 1 {
		t.Fatalf("première lecture : %v, %d lectures", got, reads)
	}
	now = now.Add(59 * time.Second)
	c.Ranges()
	if reads != 1 {
		t.Fatalf("relu avant la fin de la période : %d", reads)
	}
	now = now.Add(time.Second)
	c.Ranges()
	if reads != 2 {
		t.Fatalf("pas relu après la période : %d", reads)
	}
	now = now.Add(-time.Hour)
	c.Ranges()
	if reads != 3 {
		t.Fatalf("pas relu après un recul de l'horloge : %d", reads)
	}

	live := &RangesCache{Source: func() []netip.Prefix { return want }, TTL: time.Nanosecond}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				live.Ranges()
			}
		}()
	}
	wg.Wait()
}

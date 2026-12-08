package dashboard

import (
	"testing"
	"time"
)

func TestParseRange(t *testing.T) {
	for in, want := range map[string]int{"": 1, "1": 1, "3": 3, "5": 5, "6": 1, "0": 1, "2abc": 1, " 2": 1} {
		if got := ParseRange(in); got != want {
			t.Errorf("%q : %d", in, got)
		}
	}
}

func TestNewWindow(t *testing.T) {
	at := func(h, m, s int) time.Time { return time.Date(2026, 11, 13, h, m, s, 0, time.UTC) }
	cases := []struct {
		now        time.Time
		rng        int
		start, end time.Time
		points     int
	}{
		{at(10, 2, 10), LastThirtyMinutes, at(9, 30, 0), at(10, 0, 0), 7},
		{at(10, 2, 30), LastHour, at(9, 0, 0), at(10, 0, 0), 7},
		// Seules les minutes comptent : 57 min 59 s donne 55 ; 58 passe à l'heure suivante
		// (setTime(H, 60) du PHP).
		{at(10, 57, 59), LastThirtyMinutes, at(10, 25, 0), at(10, 55, 0), 7},
		{at(10, 58, 0), LastThirtyMinutes, at(10, 30, 0), at(11, 0, 0), 7},
		{at(10, 13, 0), LastThirtyMinutes, at(9, 45, 0), at(10, 15, 0), 7},
		{at(10, 3, 0), LastThreeHours, at(7, 5, 0), at(10, 5, 0), 7},
		{at(10, 3, 0), LastSixHours, at(4, 5, 0), at(10, 5, 0), 7},
		{at(10, 3, 0), LastTwelveHours, at(22, 5, 0).Add(-24 * time.Hour), at(10, 5, 0), 7},
	}
	for _, c := range cases {
		w := NewWindow(c.rng, c.now)
		if !w.Start.Equal(c.start) || !w.End.Equal(c.end) || len(w.points()) != c.points {
			t.Errorf("%v plage %d : %v → %v, %d points", c.now, c.rng, w.Start, w.End, len(w.points()))
		}
	}
	paris, _ := time.LoadLocation("Europe/Paris")
	if got := NewWindow(LastThirtyMinutes, at(10, 2, 0)).Categories(paris); got[0] != "10:30" || got[6] != "11:00" {
		t.Errorf("catégories : %v", got)
	}
}

func TestGreatestLoad(t *testing.T) {
	s := Series{Load: map[int][]float64{1: {0.2, 1.5}, 5: {2.25}, 15: {0}}}
	if s.GreatestLoad() != 2.25 {
		t.Fatal(s.GreatestLoad())
	}
	if (Series{}).GreatestLoad() != 0 {
		t.Fatal("séries vides")
	}
}

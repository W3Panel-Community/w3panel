package appversions

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"w3panel/internal/system"
)

// Sorties réelles de « systemctl show » (AptDailyTimer) sous le compte du panneau, relevées le
// 21 nov. 2026 : systemd 257 (Debian 13) écrit les dates en clair malgré --timestamp=unix,
// systemd 259 (Ubuntu 26.04) en secondes ; l'ordre des propriétés diffère.
const (
	timerDebian = `TimersCalendar={ OnCalendar=*-*-* 06,18:00:00 ; next_elapse=@1795197600 }
NextElapseUSecRealtime=Sat 2026-11-21 01:27:00 UTC
LastTriggerUSec=Fri 2026-11-20 09:26:27 UTC
RandomizedDelayUSec=12h
ActiveState=active
UnitFileState=enabled
`
	timerUbuntu = `ActiveState=active
UnitFileState=enabled
TimersCalendar={ OnCalendar=*-*-* 06,18:00:00 ; next_elapse=@1795197600 }
NextElapseUSecRealtime=@1795227867
LastTriggerUSec=@1795155802
RandomizedDelayUSec=12h
`
	// Unité absente (même relevé, autre nom d'unité).
	timerMissing = "LastTriggerUSec=\nActiveState=inactive\nUnitFileState=\n"
)

func TestParseTimer(t *testing.T) {
	deb := ParseTimer(timerDebian, time.UTC)
	if !deb.TimerKnown || deb.TimerState != TimerActive || !deb.TimerEnabled || deb.Calendar != "*-*-* 06,18:00:00" || deb.RandomDelay != "12h" ||
		!deb.LastRun.Equal(time.Date(2026, 11, 20, 9, 26, 27, 0, time.UTC)) || !deb.NextRun.Equal(time.Date(2026, 11, 21, 1, 27, 0, 0, time.UTC)) {
		t.Errorf("Debian : %+v", deb)
	}
	ubu := ParseTimer(timerUbuntu, time.UTC)
	if !ubu.TimerKnown || ubu.TimerState != TimerActive || !ubu.TimerEnabled || ubu.Calendar != "*-*-* 06,18:00:00" ||
		!ubu.LastRun.Equal(time.Unix(1795155802, 0)) || !ubu.NextRun.Equal(time.Unix(1795227867, 0)) {
		t.Errorf("Ubuntu : %+v", ubu)
	}
	// Date en clair dans le fuseau du serveur (les commandes tournent sans TZ).
	paris, err := time.LoadLocation("Europe/Paris")
	if err == nil {
		got := ParseTimer("ActiveState=active\nUnitFileState=enabled\nLastTriggerUSec=Fri 2026-11-20 10:26:27 CET\n", paris)
		if !got.LastRun.Equal(time.Date(2026, 11, 20, 9, 26, 27, 0, time.UTC)) {
			t.Errorf("CET : %v", got.LastRun)
		}
	}
	if m := ParseTimer(timerMissing, time.UTC); !m.TimerKnown || m.TimerState != TimerMissing || m.TimerEnabled || !m.LastRun.IsZero() || m.Working() {
		t.Errorf("absent : %+v", m)
	}
	if m := ParseTimer("ActiveState=inactive\nUnitFileState=masked\n", time.UTC); m.TimerState != TimerMasked || m.Working() {
		t.Errorf("masqué : %+v", m)
	}
	if m := ParseTimer("ActiveState=inactive\nUnitFileState=disabled\nLastTriggerUSec=n/a\n", time.UTC); m.TimerState != TimerInactive || !m.LastRun.IsZero() {
		t.Errorf("arrêté : %+v", m)
	}
	if m := ParseTimer("", time.UTC); m.TimerKnown {
		t.Errorf("sortie vide : %+v", m)
	}
}

func TestParsePeriodic(t *testing.T) {
	for out, want := range map[string]string{"UPDATE='1'\n": "1", "UPDATE='0'\n": "0", "UPDATE='always'\n": "always", "": "", "OTHER='1'\n": ""} {
		if got := ParsePeriodic(out); got != want {
			t.Errorf("%q : %q, attendu %q", out, got, want)
		}
	}
	for _, tc := range []struct {
		interval string
		enabled  bool
		days     int
	}{{"1", true, 1}, {"7", true, 7}, {"0", false, 0}, {"", false, 0}, {"always", true, 0}} {
		r := ListsRefresh{IntervalKnown: true, Interval: tc.interval}
		if r.IntervalEnabled() != tc.enabled || r.IntervalDays() != tc.days {
			t.Errorf("%q : %v %d", tc.interval, r.IntervalEnabled(), r.IntervalDays())
		}
	}
}

// Working : minuteur actif et option réglée ; une lecture impossible ne fait pas d'alerte.
func TestListsRefreshWorking(t *testing.T) {
	for _, tc := range []struct {
		r    ListsRefresh
		want bool
	}{
		{ListsRefresh{TimerKnown: true, TimerState: TimerActive, IntervalKnown: true, Interval: "1"}, true},
		{ListsRefresh{TimerKnown: true, TimerState: TimerInactive, IntervalKnown: true, Interval: "1"}, false},
		{ListsRefresh{TimerKnown: true, TimerState: TimerActive, IntervalKnown: true, Interval: "0"}, false},
		{ListsRefresh{TimerKnown: true, TimerState: TimerActive, IntervalKnown: true}, false},
		{ListsRefresh{}, true},
	} {
		if got := tc.r.Working(); got != tc.want {
			t.Errorf("%+v : %v", tc.r, got)
		}
	}
}

// Les deux commandes passent sans sudo ; un échec laisse la partie inconnue.
func TestServiceListsRefresh(t *testing.T) {
	run := &system.Fake{Responses: map[string]system.FakeResponse{
		"systemctl show apt-daily.timer": {Result: system.Result{Stdout: []byte(timerUbuntu)}},
		"apt-config periodic":            {Result: system.Result{Stdout: []byte("UPDATE='1'\n")}},
	}}
	got := (&Service{Run: run}).ListsRefresh(context.Background())
	if !got.TimerKnown || got.TimerState != TimerActive || got.Interval != "1" || !got.Working() {
		t.Errorf("%+v", got)
	}
	for _, c := range run.Snapshot() {
		if c.As != system.AsPanel {
			t.Errorf("%s : %q", c.Name, c.As)
		}
	}
	fail := &system.Fake{Responses: map[string]system.FakeResponse{
		"systemctl show apt-daily.timer": {Err: errors.New("dbus")},
		"apt-config periodic":            {Err: errors.New("absent")},
	}}
	if got := (&Service{Run: fail}).ListsRefresh(context.Background()); got.TimerKnown || got.IntervalKnown || !got.Working() {
		t.Errorf("échec : %+v", got)
	}
}

// Date des listes : la plus récente des marques d'apt (manuelle ou du minuteur), sinon le
// dossier des listes ; avertissement au-delà de 48 h ou si la date est inconnue.
func TestListsUpdatedAtAndStale(t *testing.T) {
	dir := t.TempDir()
	touch := func(name string, when time.Time) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, when, when); err != nil {
			t.Fatal(err)
		}
		return p
	}
	old := time.Date(2026, 11, 18, 9, 0, 0, 0, time.UTC)
	recent := time.Date(2026, 11, 20, 9, 26, 31, 0, time.UTC)
	lists := filepath.Join(dir, "lists")
	if err := os.Mkdir(lists, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(lists, old, old); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "absent")
	success, timer := touch("update-success-stamp", old), touch("update-stamp", recent)
	if got := listsUpdatedAt(lists, success, timer); !got.Equal(recent) {
		t.Errorf("plus récente : %v", got)
	}
	if got := listsUpdatedAt(lists, missing, timer); !got.Equal(recent) {
		t.Errorf("Debian sans crochet : %v", got)
	}
	if got := listsUpdatedAt(lists, missing, missing); !got.Equal(old) {
		t.Errorf("repli sur le dossier : %v", got)
	}
	if got := listsUpdatedAt(missing, missing); !got.IsZero() {
		t.Errorf("rien : %v", got)
	}
	inv := Inventory{ListsUpdatedAt: recent}
	if inv.ListsStale(recent.Add(StaleAfter)) || !inv.ListsStale(recent.Add(StaleAfter+time.Minute)) || !(Inventory{}).ListsStale(recent) {
		t.Error("seuil de 48 h")
	}
}

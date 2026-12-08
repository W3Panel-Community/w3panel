package diskquota

import (
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"w3panel/internal/store"
	"w3panel/internal/system"
)

func TestLevel(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		u    Usage
		want int
	}{
		{Usage{UsedKiB: 900}, LevelOK},                               // illimité
		{Usage{UsedKiB: 899, SoftKiB: 1000, HardKiB: 1500}, LevelOK}, // sous 90 %
		{Usage{UsedKiB: 900, SoftKiB: 1000, HardKiB: 1500}, LevelNear},
		{Usage{UsedKiB: 1000, SoftKiB: 1000, HardKiB: 1500}, LevelNear}, // pile au seuil : pas dépassé
		{Usage{UsedKiB: 1001, SoftKiB: 1000, HardKiB: 1500, GraceUntil: now.Add(time.Hour)}, LevelOver},
		{Usage{UsedKiB: 1001, SoftKiB: 1000, HardKiB: 1500, GraceUntil: now}, LevelFull}, // marge écoulée
		{Usage{UsedKiB: 1500, SoftKiB: 1000, HardKiB: 1500, GraceUntil: now.Add(time.Hour)}, LevelFull},
	} {
		if got := Level(c.u, now); got != c.want {
			t.Errorf("%+v : %d, %d attendu", c.u, got, c.want)
		}
	}
}

func TestParseReport(t *testing.T) {
	if active, u := ParseReport("inactive\n"); active || u != nil {
		t.Fatal("inactive lu comme actif")
	}
	active, u := ParseReport("a 10 0 0 0\nb 300 200 400 1796494634\nabîmée\nc x 1 2 3\n")
	if !active || len(u) != 2 || u[1].User != "b" || u[1].GraceUntil.Unix() != 1796494634 || !u[0].GraceUntil.IsZero() {
		t.Fatalf("%v %+v", active, u)
	}
}

// Relevé : état gardé, échantillon de disque, notification à chaque montée de niveau et une
// seule fois par niveau ; après une baisse, une nouvelle montée est notifiée ; quotas
// inactifs : table vidée.
func TestCheck(t *testing.T) {
	ctx := context.Background()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	store.Migrate(ctx, db, time.Now())
	for _, s := range [][2]string{{"a.test", "aaa"}, {"b.test", "bbb"}} {
		db.Exec(`INSERT INTO site (created_at, updated_at, type, domain_name, root_directory, user, page_speed_enabled, vhost_template, allow_traffic_from_cloudflare_only, varnish_cache)
			VALUES ('2026-01-01 00:00:00', '2026-01-01 00:00:00', 'static', ?, '', ?, 0, 'Generic', 0, 0)`, s[0], s[1])
	}
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	report := ""
	fake := &system.Fake{}
	fake.OnRun = func(system.Cmd) {
		fake.Responses = map[string]system.FakeResponse{system.QuotaReport().Name: {Result: system.Result{Stdout: []byte(report)}}}
	}
	c := &Checker{DB: db, Run: fake, Now: func() time.Time { return now }}
	grace := now.Add(7 * 24 * time.Hour).Unix()
	notifications := func() []string {
		rows, _ := db.Query(`SELECT subject FROM notification ORDER BY id`)
		defer rows.Close()
		var out []string
		for rows.Next() {
			var s string
			rows.Scan(&s)
			out = append(out, s)
		}
		return out
	}
	run := func(r string) CheckReport {
		t.Helper()
		report = r
		rep, err := c.Check(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return rep
	}

	rep := run("aaa 950 1000 1256 0\nbbb 10 0 0 0\nroot 99 0 0 0\n")
	if !rep.Active || rep.Sites != 2 || strings.Join(rep.Notified, ",") != "a.test" {
		t.Fatalf("relevé : %+v", rep)
	}
	var samples int
	db.QueryRow(`SELECT COUNT(*) FROM w3panel_site_disk_usage WHERE value = 950 * 1024`).Scan(&samples)
	if samples != 1 {
		t.Fatal("échantillon de disque absent")
	}
	// Même niveau : rien de plus, même après lecture de la notification.
	db.Exec(`UPDATE notification SET is_read = 1`)
	if rep = run("aaa 960 1000 1256 0\nbbb 10 0 0 0\n"); len(rep.Notified) != 0 {
		t.Fatalf("niveau inchangé notifié : %+v", rep)
	}
	// Seuil dépassé, puis plein.
	run("aaa 1100 1000 1256 " + itoa(grace) + "\nbbb 10 0 0 0\n")
	run("aaa 1256 1000 1256 " + itoa(grace) + "\nbbb 10 0 0 0\n")
	got := notifications()
	if len(got) != 3 || got[0] != "Disk space of a.test at 90 % of its limit" || got[1] != "Disk limit exceeded by a.test" || got[2] != "Disk full for a.test" {
		t.Fatalf("notifications : %q", got)
	}
	var msg string
	db.QueryRow(`SELECT message FROM notification WHERE subject = 'Disk limit exceeded by a.test'`).Scan(&msg)
	if !strings.Contains(msg, "from 2026-12-05 12:00 UTC") {
		t.Fatalf("fin de la marge absente : %s", msg)
	}
	states, _ := SiteStates(ctx, db, []int64{1, 2})
	if len(states) != 1 || states[1].Level != LevelFull || states[1].HardKiB != 1256 {
		t.Fatalf("états : %+v", states)
	}
	// Retour sous le seuil, puis nouvelle montée : de nouveau notifiée.
	db.Exec(`UPDATE notification SET is_read = 1`)
	run("aaa 100 1000 1256 0\nbbb 10 0 0 0\n")
	if states, _ := SiteStates(ctx, db, []int64{1}); len(states) != 0 {
		t.Fatalf("bandeau après retour sous le seuil : %+v", states)
	}
	if rep = run("aaa 1256 1000 1256 0\nbbb 10 0 0 0\n"); strings.Join(rep.Notified, ",") != "a.test" {
		t.Fatalf("nouvelle montée : %+v", rep)
	}
	// Quotas inactifs : table vidée.
	if rep = run("inactive\n"); rep.Active {
		t.Fatal("actif")
	}
	var n int
	db.QueryRow(`SELECT COUNT(*) FROM w3panel_site_disk_quota`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d état(s) gardé(s), quotas inactifs", n)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

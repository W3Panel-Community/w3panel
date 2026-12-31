package logwatch

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"w3panel/internal/alerts"
	"w3panel/internal/logevents"
	"w3panel/internal/logread"
	"w3panel/internal/store"
)

var ctx = context.Background()

type fakeReader struct {
	events []logevents.Event
	end    logread.End
	err    error
	reqs   []logread.Request
}

func (f *fakeReader) Since(_ context.Context, r logread.Request) ([]logevents.Event, logread.End, error) {
	f.reqs = append(f.reqs, r)
	if f.err != nil {
		return nil, logread.End{}, f.err
	}
	var out []logevents.Event
	for _, e := range f.events {
		if slices.Contains(r.Levels, e.Level) {
			out = append(out, e)
		}
	}
	return out, f.end, nil
}

func setup(t *testing.T) (*Watcher, *fakeReader, *time.Time) {
	t.Helper()
	t.Parallel()
	db, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "db.sq3"), Create: true, BusyTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	if _, err := store.Migrate(ctx, db, now); err != nil {
		t.Fatal(err)
	}
	f := &fakeReader{end: logread.End{Cursors: map[string]string{"journal": "s=1"}}}
	return &Watcher{DB: db, Logs: f, Now: func() time.Time { return now }}, f, &now
}

func events(service string, level logevents.Level, n int, from time.Time, step time.Duration) []logevents.Event {
	var out []logevents.Event
	for i := range n {
		out = append(out, logevents.Event{Timestamp: from.Add(time.Duration(i) * step), Level: level, Service: service, Message: fmt.Sprintf("m%d\nsuite", i)})
	}
	return out
}

type row struct {
	severity           int
	subject, msg, link string
}

func rows(t *testing.T, w *Watcher) []row {
	t.Helper()
	r, err := w.DB.Query(`SELECT severity, subject, message, COALESCE(url, '') FROM notification ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var out []row
	for r.Next() {
		var x row
		if err := r.Scan(&x.severity, &x.subject, &x.msg, &x.link); err != nil {
			t.Fatal(err)
		}
		out = append(out, x)
	}
	return out
}

// Un CRITICAL prévient aussitôt ; dix erreurs d'un service en 5 minutes aussi, si c'est demandé ;
// une notification par service, avec un lien vers la page Logs filtrée.
func TestLevelsAndGrouping(t *testing.T) {
	w, f, now := setup(t)
	at := now.Add(-4 * time.Minute)
	f.events = slices.Concat(events("mariadb", logevents.Critical, 3, at, time.Second), events("nginx", logevents.Error, 10, at, 20*time.Second), events("php-fpm", logevents.Error, 9, at, time.Second), events("cron", logevents.Warning, 50, at, time.Second))
	got, err := w.Check(ctx, alerts.LogEventsCritical)
	if err != nil || !slices.Equal(got, []string{"Critical log events: mariadb"}) {
		t.Fatalf("CRITICAL seul : %v %v", got, err)
	}
	n := rows(t, w)[0]
	if n.severity != 3 || !strings.HasPrefix(n.msg, "3 event(s) between 2026-12-31 11:56:00 and 11:56:02 (UTC).") || !strings.HasSuffix(n.msg, "Latest: m2 suite") {
		t.Errorf("notification : %+v", n)
	}
	if n.link != "/admin/logs?end=1798718162&level=critical&service=mariadb&start=1798718160" {
		t.Errorf("lien : %s", n.link)
	}
	got, err = w.Check(ctx, alerts.LogEventsError)
	// mariadb : même sujet dans l'intervalle de rappel, pas répété.
	if err != nil || !slices.Equal(got, []string{"Repeated log errors: nginx"}) || rows(t, w)[1].severity != 2 {
		t.Errorf("erreurs répétées : %v %v", got, err)
	}
	// Dix erreurs, mais étalées sur plus de 5 minutes.
	f.events = events("redis", logevents.Error, 12, now.Add(-time.Hour), 4*time.Minute)
	if got, err := w.Check(ctx, alerts.LogEventsError); err != nil || len(got) != 0 {
		t.Errorf("erreurs espacées : %v %v", got, err)
	}
}

// Premier passage : 5 minutes. Ensuite : positions gardées, une heure de retard au plus. Échec :
// positions inchangées. Désactivée : rien n'est lu, positions oubliées.
func TestPositions(t *testing.T) {
	w, f, now := setup(t)
	check := func(mode string) error { _, err := w.Check(ctx, mode); return err }
	if err := check(alerts.LogEventsCritical); err != nil {
		t.Fatal(err)
	}
	if r := f.reqs[0]; !r.Since.Equal(now.Add(-Window)) || len(r.Cursors) != 0 || len(r.Levels) != 1 || slices.Contains(r.Sources, "ssh") || !slices.Contains(r.Sources, "nginx-log") || slices.Contains(r.Sources, "site-php-error") {
		t.Errorf("premier passage : %+v", r)
	}
	*now = now.Add(5 * time.Minute)
	f.err = errors.New("panne")
	if check(alerts.LogEventsCritical) == nil {
		t.Error("échec ignoré")
	}
	f.err = nil
	f.end.Cursors = map[string]string{"journal": "s=2"}
	*now = now.Add(5 * time.Minute)
	if err := check(alerts.LogEventsCritical); err != nil {
		t.Fatal(err)
	}
	if r := f.reqs[2]; r.Cursors["journal"] != "s=1" || !r.Since.Equal(now.Add(-15*time.Minute)) {
		t.Errorf("reprise après un échec : %+v", r)
	}
	*now = now.Add(48 * time.Hour)
	if err := check(alerts.LogEventsCritical); err != nil {
		t.Fatal(err)
	}
	if r := f.reqs[3]; r.Cursors["journal"] != "s=2" || !r.Since.Equal(now.Add(-MaxGap)) {
		t.Errorf("long arrêt : %+v", r)
	}
	if err := check(alerts.LogEventsOff); err != nil || len(f.reqs) != 4 {
		t.Errorf("désactivée : %v, %d lectures", err, len(f.reqs))
	}
	if err := check(alerts.LogEventsCritical); err != nil || len(f.reqs[4].Cursors) != 0 || !f.reqs[4].Since.Equal(now.Add(-Window)) {
		t.Errorf("remise en marche : %+v %v", f.reqs[4], err)
	}
	// État illisible ou venu du futur : comme un premier passage.
	for _, v := range []string{"pas du JSON", `{"at":"2099-01-01T00:00:00Z"}`} {
		w.DB.Exec(`UPDATE config SET value = ? WHERE "key" = ?`, v, StateKey)
		if err := check(alerts.LogEventsCritical); err != nil || !f.reqs[len(f.reqs)-1].Since.Equal(now.Add(-Window)) {
			t.Errorf("%s : %v", v, err)
		}
	}
}

// Ce qui ne doit jamais prévenir, lu par les vrais analyseurs : comptes ordinaires (un client écrirait
// à l'administrateur), SSH, requêtes fausses d'un client SQL, envoi des alertes lui-même.
func TestIgnored(t *testing.T) {
	t.Parallel()
	journal := func(id, unit, identifier, text string, uid, priority int) logevents.Event {
		raw := logevents.Raw{Journal: true, Time: time.Now(), Unit: unit, Identifier: identifier, Text: text, UID: uid, Priority: priority, PID: 1}
		s := logevents.ForJournal(raw)
		if s.ID != id {
			t.Fatalf("source %s au lieu de %s", s.ID, id)
		}
		e, ok := s.Event(raw)
		if !ok {
			t.Fatalf("illisible : %s", text)
		}
		return e
	}
	var line strings.Builder
	slog.New(slog.NewTextHandler(&line, nil)).With("composant", alerts.LogComponent).Error("alertes abandonnées", "canal", "email")
	pg, _ := logevents.ByID("postgresql-log")
	pgEvent := func(level string) logevents.Event {
		e, ok := pg.Event(logevents.Raw{Text: "2026-12-31 12:00:00.000 UTC [7] a@b " + level + ":  oups"})
		if !ok {
			t.Fatal(level)
		}
		return e
	}
	for name, e := range map[string]logevents.Event{
		"compte ordinaire":    journal("linux", "user@1001.service", "nginx", "panne", 1001, 2),
		"sshd":                journal("ssh", "ssh.service", "sshd", "error: kex", 0, 3),
		"envoi des alertes":   journal("panel", "w3panel.service", "w3panel", strings.TrimSpace(line.String()), 998, 6),
		"requête SQL fausse":  pgEvent("ERROR"),
		"signal de vie":       journal("panel-cron", "cron.service", "w3panel-cron", "heartbeat: refused", 998, 3),
		"cette surveillance":  journal("panel-cron", "cron.service", "w3panel-cron", Prefix+"refused", 998, 3),
		"alertes par le cron": journal("panel-cron", "cron.service", "w3panel-cron", "alerts: refused", 998, 3),
	} {
		if !Ignored(&e) {
			t.Errorf("%s : non ignoré : %+v", name, e)
		}
	}
	for name, e := range map[string]logevents.Event{
		"noyau":            journal("linux", "", "kernel", "Out of memory", 0, 2),
		"PostgreSQL PANIC": pgEvent("PANIC"),
	} {
		if Ignored(&e) {
			t.Errorf("%s ignoré", name)
		}
	}
}
